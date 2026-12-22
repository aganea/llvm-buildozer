//! Where `main` is, in *this* process.
//!
//! The host leaves a handshake in the worker's environment, `main`'s RVA and its
//! first bytes ([`DISPATCH_RVA`], [`DISPATCH_PROLOGUE`]); this module reads it and
//! turns it into a verified address.
//!
//! The worker cannot find `main` itself — that analysis is a walk of the C runtime's
//! startup code from the entry point, and it belongs in the host, once per binary
//! (`buildozer detect`, cached by image hash). What the worker
//! does is turn that result into an address it can patch, which takes two things
//! the host cannot know:
//!
//! * **The observed image base.** The host reports an RVA, because ASLR relocates
//!   the mapping and the `OptionalHeader.ImageBase` in the file is only a
//!   preference. `GetModuleHandleW(NULL)` is the base this process actually got.
//! * **Confirmation that the RVA still points at what the host analyzed.** The
//!   host also hands over the function's first bytes as they appear in the file;
//!   if the mapped bytes differ, something is wrong — a stale cache, the wrong
//!   image, an already-patched page — and patching anyway would corrupt code at an
//!   arbitrary address in an 83 MB binary. Comparing is sound because x64 code is
//!   position-independent: rip-relative operands need no base relocation, so a
//!   prologue reads identically on disk and in memory.
//!
//! The handshake arrives as environment variables rather than over the pipe
//! because it is needed *before* the process runs a single instruction of its own
//! code, while the only thing alive is this DLL under the loader lock.

use buildozer_common::env::{DISPATCH_PROLOGUE, DISPATCH_RVA};
use windows_sys::Win32::System::Environment::GetEnvironmentVariableW;
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Memory::{
    VirtualQuery, MEMORY_BASIC_INFORMATION, MEM_COMMIT, PAGE_EXECUTE, PAGE_EXECUTE_READ,
    PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY,
};

use crate::log::Line;

/// Bytes overwritten to seize `main`: `jmp qword [rip+0]` + an absolute
/// 8-byte target. Chosen over `mov rax, imm64; jmp rax` (12 bytes) because it
/// clobbers no register, which keeps the patched entry ABI-transparent.
pub const PATCH_LEN: usize = 14;

/// A verified, patchable address of `main` in this process.
pub struct Target {
    /// Absolute address of `main` in the mapped image.
    pub addr: *mut u8,
    /// Image base this process actually got, for logging.
    pub base: usize,
    /// RVA the host resolved, for logging.
    pub rva: u32,
}

/// Resolve and verify the address of `main`, or explain why not.
///
/// Returns `None` on any problem, after logging it. Refusing to patch leaves the
/// image to run its launch command line as an ordinary process, which never tells
/// the host it is ready: that, and the absent "armed" line, is how the host learns
/// the patch was not taken.
pub fn resolve() -> Option<Target> {
    let mut buf = [0u16; 256];

    let rva = match read_env(DISPATCH_RVA, &mut buf).and_then(parse_hex_u32) {
        Some(v) if v != 0 => v,
        _ => {
            // Not an error in itself: the DLL may be loaded into a process the host
            // did not prepare. Say so plainly and stand down.
            log!(s "no ", s DISPATCH_RVA, s " in the environment - not arming the dispatch");
            return None;
        }
    };

    let mut expected = [0u8; PATCH_LEN];
    let n = read_env(DISPATCH_PROLOGUE, &mut buf).and_then(|s| parse_hex_bytes(s, &mut expected));
    if n != Some(PATCH_LEN) {
        log!(
            s "expected ", dec PATCH_LEN, s " prologue bytes in ", s DISPATCH_PROLOGUE,
            s ", got ", dec n.unwrap_or(0), s " - not arming the dispatch",
        );
        return None;
    }

    // NULL asks for the base of the process image itself — the `llvm.exe` mapping,
    // not this DLL's.
    let base = unsafe { GetModuleHandleW(core::ptr::null()) } as usize;
    if base == 0 {
        log!(s "GetModuleHandleW(NULL) failed - cannot resolve the dispatch");
        return None;
    }
    let addr = (base + rva as usize) as *mut u8;

    // Before reading it, establish that the address *is* executable code with room
    // for the patch. A stale or corrupt RVA can point anywhere in a 64-bit address
    // space, and this check exists to fail loudly — faulting inside `DllMain` would
    // instead kill the worker with a bare access violation and no explanation.
    if !is_patchable_code(addr) {
        log!(
            s "dispatch RVA ", hex rva as u64, s " resolves to ", hex addr as u64,
            s ", which is not committed executable code - refusing to patch",
        );
        return None;
    }

    let actual = unsafe { core::slice::from_raw_parts(addr as *const u8, PATCH_LEN) };
    if actual != expected {
        let mut l = Line::new();
        l.str("dispatch prologue mismatch at ").hex(addr as u64);
        l.str(" (base ").hex(base as u64).str(" + rva ").hex(rva as u64).str("): expected ");
        for b in expected {
            l.byte(b);
        }
        l.str(", got ");
        for &b in actual {
            l.byte(b);
        }
        l.str(" - refusing to patch; stale cache or wrong image?");
        drop(l);
        return None;
    }

    Some(Target { addr, base, rva })
}

/// Whether `addr` begins [`PATCH_LEN`] bytes of committed, executable memory.
///
/// Both halves matter. "Committed" is what makes the subsequent read safe;
/// "executable" is what makes a wrong answer *implausible* rather than merely
/// survivable — a stale RVA that happens to land in `.data` would otherwise pass a
/// liveness check and be patched. The region must also extend far enough that the
/// patch cannot straddle into a differently-protected neighbour.
fn is_patchable_code(addr: *mut u8) -> bool {
    let mut mbi: MEMORY_BASIC_INFORMATION = unsafe { core::mem::zeroed() };
    let size = core::mem::size_of::<MEMORY_BASIC_INFORMATION>();
    if unsafe { VirtualQuery(addr as *const core::ffi::c_void, &mut mbi, size) } != size {
        return false;
    }
    if mbi.State != MEM_COMMIT {
        return false;
    }
    let executable = matches!(
        mbi.Protect,
        PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY
    );
    if !executable {
        return false;
    }
    // Bytes left in this region from `addr` onward.
    let remaining = (mbi.BaseAddress as usize + mbi.RegionSize).saturating_sub(addr as usize);
    remaining >= PATCH_LEN
}

/// Read an environment variable into `buf`, returning the value as UTF-16 units.
///
/// `GetEnvironmentVariableW` rather than `std::env` on purpose: this runs under the
/// loader lock, and reading the PEB's environment block is the one operation here
/// that is unambiguously safe there.
pub(crate) fn read_env<'a>(name: &str, buf: &'a mut [u16]) -> Option<&'a [u16]> {
    // Names are short ASCII constants; widen on the stack.
    let mut wname = [0u16; 64];
    let b = name.as_bytes();
    if b.len() >= wname.len() {
        return None;
    }
    for (i, &c) in b.iter().enumerate() {
        wname[i] = c as u16;
    }

    let n = unsafe { GetEnvironmentVariableW(wname.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
    // 0 means unset; >= len means the value was truncated, which for a value this
    // code is about to patch memory with must be treated as absent, not clipped.
    if n == 0 || n as usize >= buf.len() {
        return None;
    }
    Some(&buf[..n as usize])
}

fn hex_digit(c: u16) -> Option<u8> {
    match c {
        0x30..=0x39 => Some((c - 0x30) as u8),      // 0-9
        0x41..=0x46 => Some((c - 0x41 + 10) as u8), // A-F
        0x61..=0x66 => Some((c - 0x61 + 10) as u8), // a-f
        _ => None,
    }
}

fn parse_hex_u32(s: &[u16]) -> Option<u32> {
    if s.is_empty() || s.len() > 8 {
        return None;
    }
    let mut v: u32 = 0;
    for &c in s {
        v = (v << 4) | hex_digit(c)? as u32;
    }
    Some(v)
}

/// Parse `s` as hex byte pairs into `out`, returning how many bytes were written.
///
/// Rejects an odd length or a short/long value outright: a partially decoded
/// prologue would silently weaken the check it exists to perform.
fn parse_hex_bytes(s: &[u16], out: &mut [u8]) -> Option<usize> {
    if !s.len().is_multiple_of(2) || s.len() / 2 != out.len() {
        return None;
    }
    for (i, pair) in s.chunks(2).enumerate() {
        out[i] = (hex_digit(pair[0])? << 4) | hex_digit(pair[1])?;
    }
    Some(out.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn w(s: &str) -> Vec<u16> {
        s.encode_utf16().collect()
    }

    #[test]
    fn parses_an_rva() {
        assert_eq!(parse_hex_u32(&w("878E10")), Some(0x878E10));
        assert_eq!(parse_hex_u32(&w("878e10")), Some(0x878E10), "case-insensitive");
        assert_eq!(parse_hex_u32(&w("FFFFFFFF")), Some(u32::MAX));
    }

    #[test]
    fn rejects_rvas_that_are_not_rvas() {
        assert_eq!(parse_hex_u32(&w("")), None);
        assert_eq!(parse_hex_u32(&w("100000000")), None, "wider than u32");
        assert_eq!(parse_hex_u32(&w("0x878E10")), None, "no 0x prefix accepted");
        assert_eq!(parse_hex_u32(&w("87 8E10")), None);
    }

    #[test]
    fn parses_a_full_prologue() {
        let mut out = [0u8; 7];
        assert_eq!(parse_hex_bytes(&w("48895C24084889"), &mut out), Some(7));
        assert_eq!(out, [0x48, 0x89, 0x5C, 0x24, 0x08, 0x48, 0x89]);
    }

    #[test]
    fn refuses_a_partial_prologue() {
        // The check is only worth having if it covers every byte it will overwrite,
        // so a short, long, odd or malformed value must fail rather than truncate.
        let mut out = [0u8; 4];
        assert_eq!(parse_hex_bytes(&w("48895C"), &mut out), None, "too short");
        assert_eq!(parse_hex_bytes(&w("48895C2408"), &mut out), None, "too long");
        assert_eq!(parse_hex_bytes(&w("48895C240"), &mut out), None, "odd length");
        assert_eq!(parse_hex_bytes(&w("48895C24zz"), &mut out), None, "not hex");
    }
}
