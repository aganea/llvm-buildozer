//! Checking, when the patch fires, that the patched function is being called as
//! `main(argc, argv, envp)` — before a single job is sent through it.
//!
//! The host finds `main` by walking the CRT's startup code ([`crate`] docs, and the
//! host's `entry.rs`), and a worker calls the function again for every job, with
//! arguments it builds itself. If the RVA were wrong — a CRT shape the walk misread,
//! `wmain` instead of `main`, a stale cache that still passed the prologue check —
//! the first job would call some other function with three made-up arguments. So
//! the call the CRT makes is inspected first, and a worker that does not see
//! `main`'s arguments refuses to serve.
//!
//! # What `main(argc, argv, envp)` looks like from inside the call
//!
//! * `argc` is at least 1 and no more than a command line can hold, and `argv` is
//!   an array of exactly `argc` readable, NUL-terminated strings followed by NULL.
//! * `envp` is a NULL-terminated array of `NAME=value` strings, and it is the
//!   process's **narrow** environment as the CRT copied it at startup — so it holds
//!   [`DISPATCH_RVA`], which the host put in the worker's environment block and
//!   which [`crate::handshake`] read in `DllMain`. A third argument that is not an
//!   array, an array of something else, or `wmain`'s array of UTF-16 strings, does
//!   not hold it.
//!
//! Every pointer is checked with `VirtualQuery` before it is read: the point is to
//! find out that the arguments are not what was hoped, and finding out must not
//! itself fault.

use buildozer_common::env::DISPATCH_RVA;
use windows_sys::Win32::System::Memory::{
    VirtualQuery, MEMORY_BASIC_INFORMATION, MEM_COMMIT, PAGE_EXECUTE, PAGE_GUARD, PAGE_NOACCESS,
};

/// Longest string accepted: a Windows command line, or one environment entry, is
/// at most 32767 characters.
const MAX_STRING: usize = 32 * 1024;
/// More arguments than a 32767-character command line can separate.
const MAX_ARGC: i32 = 16 * 1024;
/// Generous: an environment block is at most 32 MB, and real ones hold hundreds.
const MAX_ENV_ENTRIES: usize = 64 * 1024;

/// Whether `argc`/`argv` are a C program's arguments.
///
/// # Safety
///
/// None beyond the caller's: every read is preceded by a check that it is readable.
pub unsafe fn check_argv(argc: i32, argv: *const *const u8) -> Result<(), String> {
    if !(1..=MAX_ARGC).contains(&argc) {
        return Err(format!("argc is {argc}"));
    }
    let n = argc as usize;
    if argv.is_null() || !(argv as usize).is_multiple_of(8) || !readable(argv as usize, (n + 1) * 8) {
        return Err(format!("argv {:#x} is not a readable array of {} pointers", argv as usize, n + 1));
    }
    if !unsafe { *argv.add(n) }.is_null() {
        return Err(format!("argv[{n}] is not NULL"));
    }
    for i in 0..n {
        if unsafe { string_len(*argv.add(i)) }.is_none() {
            return Err(format!("argv[{i}] is not a readable string"));
        }
    }
    Ok(())
}

/// Whether `envp` is the CRT's narrow environment of this process.
///
/// # Safety
///
/// As [`check_argv`].
pub unsafe fn check_envp(envp: *const *const u8) -> Result<(), String> {
    if envp.is_null() || !(envp as usize).is_multiple_of(8) {
        return Err(format!("the third argument {:#x} is not an array", envp as usize));
    }
    let want = {
        let mut w = DISPATCH_RVA.as_bytes().to_vec();
        w.push(b'=');
        w
    };
    let mut found = false;
    for i in 0..MAX_ENV_ENTRIES {
        let slot = envp as usize + i * 8;
        if !readable(slot, 8) {
            return Err(format!("envp[{i}] is not readable"));
        }
        let entry = unsafe { *(slot as *const *const u8) };
        if entry.is_null() {
            return match found {
                true => Ok(()),
                false => Err(format!(
                    "the third argument is a NULL-terminated array of {i} strings, but none \
                     is {DISPATCH_RVA}, which this process's environment holds - not main's \
                     narrow envp (wmain's would be UTF-16)"
                )),
            };
        }
        let Some(len) = (unsafe { string_len(entry) }) else {
            return Err(format!("envp[{i}] is not a readable string"));
        };
        let text = unsafe { core::slice::from_raw_parts(entry, len) };
        // `=C:=C:\dir` style entries start with `=`; every entry has one somewhere.
        if !text.contains(&b'=') {
            return Err(format!("envp[{i}] is not NAME=value"));
        }
        found |= text.starts_with(&want);
    }
    Err(format!("envp has more than {MAX_ENV_ENTRIES} entries"))
}

/// Length of the NUL-terminated string at `p`, if all of it is readable and it is
/// no longer than [`MAX_STRING`].
unsafe fn string_len(p: *const u8) -> Option<usize> {
    if p.is_null() {
        return None;
    }
    let start = p as usize;
    for n in 0..MAX_STRING {
        let at = start + n;
        // Check each page once, as the scan enters it.
        if (n == 0 || at.is_multiple_of(4096)) && !readable(at, 1) {
            return None;
        }
        if unsafe { *(at as *const u8) } == 0 {
            return Some(n);
        }
    }
    None
}

/// Whether `[at, at + len)` is committed memory that may be read.
pub(crate) fn readable(at: usize, len: usize) -> bool {
    let Some(end) = at.checked_add(len) else {
        return false;
    };
    let mut cur = at;
    while cur < end {
        let mut mbi: MEMORY_BASIC_INFORMATION = unsafe { core::mem::zeroed() };
        let size = core::mem::size_of::<MEMORY_BASIC_INFORMATION>();
        if unsafe { VirtualQuery(cur as *const core::ffi::c_void, &mut mbi, size) } != size {
            return false;
        }
        let p = mbi.Protect;
        if mbi.State != MEM_COMMIT || p == 0 || p & (PAGE_NOACCESS | PAGE_GUARD) != 0 || p == PAGE_EXECUTE
        {
            return false;
        }
        let next = mbi.BaseAddress as usize + mbi.RegionSize;
        if next <= cur {
            return false;
        }
        cur = next;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ptrs(strings: &[&[u8]]) -> Vec<*const u8> {
        let mut v: Vec<*const u8> = strings.iter().map(|s| s.as_ptr()).collect();
        v.push(core::ptr::null());
        v
    }

    #[test]
    fn a_c_programs_arguments_pass() {
        let argv = ptrs(&[b"C:\\t\\bin\\opt.exe\0", b"--buildozer-serve\0"]);
        assert_eq!(unsafe { check_argv(2, argv.as_ptr()) }, Ok(()));
    }

    #[test]
    fn arguments_that_are_not_argv_fail_without_faulting() {
        let argv = ptrs(&[b"x\0"]);
        assert!(unsafe { check_argv(0, argv.as_ptr()) }.is_err(), "argc 0");
        assert!(unsafe { check_argv(2, argv.as_ptr()) }.is_err(), "argv[argc] is not NULL");
        assert!(unsafe { check_argv(1, core::ptr::null()) }.is_err(), "null argv");
        // A small integer, as a register holding something else would be.
        assert!(unsafe { check_argv(1, 0x1000 as *const *const u8) }.is_err());
        let bogus = [0x10usize as *const u8, core::ptr::null()];
        assert!(unsafe { check_argv(1, bogus.as_ptr()) }.is_err(), "argv[0] unreadable");
    }

    #[test]
    fn envp_must_be_narrow_and_hold_the_hosts_variable() {
        let mine = format!("{DISPATCH_RVA}=48EB40\0");
        let envp = ptrs(&[b"=C:=C:\\x\0", b"PATH=C:\\w\0", mine.as_bytes()]);
        assert_eq!(unsafe { check_envp(envp.as_ptr()) }, Ok(()));

        let without = ptrs(&[b"PATH=C:\\w\0"]);
        let err = unsafe { check_envp(without.as_ptr()) }.unwrap_err();
        assert!(err.contains(DISPATCH_RVA), "{err}");

        // wmain's envp: the same variable, as UTF-16, reads as the one-byte string "B".
        let wide: Vec<u16> = mine.encode_utf16().collect();
        let envp = [wide.as_ptr() as *const u8, core::ptr::null()];
        assert!(unsafe { check_envp(envp.as_ptr()) }.is_err());

        assert!(unsafe { check_envp(core::ptr::null()) }.is_err());
        assert!(unsafe { check_envp(0x1000 as *const *const u8) }.is_err());
    }
}
