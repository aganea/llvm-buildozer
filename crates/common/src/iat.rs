//! Redirecting an imported function, by name, in the main image's import table.
//!
//! The one interception primitive both injected DLLs use: the worker's bootstrap
//! (`ExitProcess`, `CreateProcessW`, `VirtualAlloc`, `CloseHandle`, ...) and the
//! hook `buildozer ninja` loads into `ninja.exe` (`CreateProcessA` and the four calls
//! ninja makes on a process handle). Shared so that the two cannot disagree about
//! where a slot is. It reports what it did rather than logging it; the bootstrap's
//! `iat` module does the logging.
//!
//! # Why the IAT and not the function itself
//!
//! Patching `kernel32!ExitProcess`'s prologue would redirect *every* module in the
//! process, including the DLL doing it and the CRT it is linked against, which is how
//! a hook ends up calling itself. Rewriting a slot in the main image's import table
//! redirects exactly one module's calls and leaves ours alone.
//!
//! It also leaves `.text` untouched, so the image's code stays byte-identical to
//! what shipped. The IAT lives in a *writable* section instead, which has a
//! consequence for the worker's snapshot: install hooks **before** it is taken, or
//! the restore will undo them.
//!
//! # Every slot, or none
//!
//! An import can have more than one slot: the same function taken from
//! `kernel32.dll` and from an API set (`api-ms-win-core-*.dll`), which is what a
//! static library built against the API-set import libraries adds to a link. So
//! [`hook_in`] redirects **every** by-name slot of the import, and if one of them
//! cannot be redirected it puts the others back and reports a failure: `Ok` means
//! the image has no path to that API through its import tables that does not come
//! to the replacement.
//!
//! One kind of slot cannot be redirected by storing a pointer: a **delay-loaded**
//! import's. Its slot starts out pointing at a thunk in the image, and the delay-load
//! helper overwrites it with the resolved address the first time it is called —
//! which would undo a patch made here. An import that is delay-loaded is therefore
//! reported as present ([`is_imported_in`]) and refused by [`hook_in`].
//!
//! # Why the PE walk is hand-rolled
//!
//! Only five `u32`s are needed from the import directory and the offsets are
//! frozen by the file format. A crate for that is a dependency in someone else's
//! address space for no code saved. The header validation is shared with the
//! snapshot via [`crate::image`], so the two cannot disagree about where anything is.
//! Allocation-free, because it runs from `DllMain`.

use core::ffi::c_void;

use windows_sys::Win32::System::Diagnostics::Debug::FlushInstructionCache;
use windows_sys::Win32::System::Memory::{VirtualProtect, PAGE_PROTECTION_FLAGS, PAGE_READWRITE};
use windows_sys::Win32::System::Threading::GetCurrentProcess;

use crate::image;

/// High bit of a thunk: the import is by ordinal, so it has no name to match.
const IMAGE_ORDINAL_FLAG64: u64 = 1 << 63;

/// One `IMAGE_IMPORT_DESCRIPTOR`, 20 bytes of RVAs.
#[repr(C)]
struct ImportDescriptor {
    original_first_thunk: u32,
    time_date_stamp: u32,
    forwarder_chain: u32,
    name: u32,
    first_thunk: u32,
}

/// Most slots one import may have. One is the rule, two is the same function taken
/// from `kernel32.dll` and from an API set; past this the image is not one this
/// module understands, and the import is left alone.
pub const MAX_SLOTS: usize = 8;

/// What [`hook_in`] did: the addresses the slots held before, first one first.
///
/// `previous[0]` is the real API, to call through to; [`restore_in`] puts every slot
/// back.
#[derive(Clone, Copy, Debug)]
pub struct Hooked {
    pub previous: [*const c_void; MAX_SLOTS],
    pub slots: usize,
}

/// Why [`hook_in`] left an import alone. In every case no slot is redirected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HookError {
    /// Every descriptor was read and none imports it by name.
    NotFound,
    /// It cannot be hooked as it is, for this reason.
    Refused(&'static str),
    /// A slot could not be made writable (`VirtualProtect` failed).
    NotWritable,
}

/// Point every import of `name` in the main image at `replacement`.
///
/// # Safety
///
/// `replacement` must be callable with the exact ABI and signature of the API
/// being replaced. Nothing here can check that, and a mismatch corrupts the stack
/// of code that has no idea it was redirected.
pub unsafe fn hook(name: &[u8], replacement: *const c_void) -> Result<Hooked, HookError> {
    unsafe { hook_in(image::base(), name, replacement) }
}

/// [`hook`], in the image mapped at `base`.
///
/// # Safety
///
/// As for [`hook`], and `base` must be a mapped PE image's base (or null).
pub unsafe fn hook_in(base: *const u8, name: &[u8], replacement: *const c_void) -> Result<Hooked, HookError> {
    let mut slots = [core::ptr::null_mut::<*const c_void>(); MAX_SLOTS];
    let mut n = 0usize;
    let complete = unsafe {
        scan(base, name, &mut |slot| {
            if n < MAX_SLOTS {
                slots[n] = slot;
            }
            n += 1;
            true
        })
    }
    .map_err(HookError::Refused)?;
    if unsafe { delay_imported(base, name) } {
        return Err(HookError::Refused("it is delay-loaded, and the delay-load helper rewrites that slot"));
    }
    if n == 0 {
        if !complete {
            return Err(HookError::Refused("a descriptor has no name table, so the import may be there unnamed"));
        }
        return Err(HookError::NotFound);
    }
    if n > MAX_SLOTS {
        return Err(HookError::Refused("it is imported through more slots than this handles"));
    }

    let mut previous = [core::ptr::null::<c_void>(); MAX_SLOTS];
    for i in 0..n {
        match unsafe { store(slots[i], replacement) } {
            Some(p) => previous[i] = p,
            None => {
                // Every slot or none: a hook that sees only some of the calls is worse
                // than no hook, because its caller would believe it sees them all.
                for j in 0..i {
                    unsafe { store(slots[j], previous[j]) };
                }
                return Err(HookError::NotWritable);
            }
        }
    }
    Ok(Hooked { previous, slots: n })
}

/// Put back what [`hook_in`] replaced for `name`, slot by slot. False if the slots are
/// not the ones it found (another hook since, or the directory unreadable), in which
/// case as many as could be were restored.
///
/// # Safety
///
/// `hooked` must be what [`hook_in`] returned for `name` in the image at `base`.
pub unsafe fn restore_in(base: *const u8, name: &[u8], hooked: &Hooked) -> bool {
    let mut i = 0usize;
    let scanned = unsafe {
        scan(base, name, &mut |slot| {
            if i < hooked.slots {
                store(slot, hooked.previous[i]);
            }
            i += 1;
            true
        })
    };
    scanned.is_ok() && i == hooked.slots
}

/// Write `value` into an IAT slot, returning what it held; `None` if the slot could
/// not be made writable, in which case it is unchanged.
unsafe fn store(slot: *mut *const c_void, value: *const c_void) -> Option<*const c_void> {
    // The IAT is in a writable section, but the loader write-protects it after
    // binding on some configurations, so ask rather than assume.
    let mut old: PAGE_PROTECTION_FLAGS = 0;
    let size = core::mem::size_of::<*const c_void>();
    if unsafe { VirtualProtect(slot as *mut c_void, size, PAGE_READWRITE, &mut old) } == 0 {
        return None;
    }
    let previous = unsafe { *slot };
    unsafe { *slot = value };
    let mut ignored: PAGE_PROTECTION_FLAGS = 0;
    unsafe { VirtualProtect(slot as *mut c_void, size, old, &mut ignored) };
    // Documented contract rather than a real need on x64.
    unsafe {
        FlushInstructionCache(GetCurrentProcess(), slot as *const c_void, size);
    }
    Some(previous)
}

/// Whether the image at `base` imports `name` by name, from any module, delay-loaded
/// ones included.
///
/// Three answers, because the third is real: `Some(false)` means every import
/// descriptor was read and none names it, while `None` means that could not be
/// established — no readable headers, or a descriptor without the name table that
/// [`scan`] skips. A caller that draws a conclusion from an absence must treat `None`
/// as "it may be there".
///
/// # Safety
///
/// `base` must be a mapped PE image's base (or null).
pub unsafe fn is_imported_in(base: *const u8, name: &[u8]) -> Option<bool> {
    match unsafe { import_count_in(base, name) } {
        Some(n) => Some(n != 0),
        // Found is found, whatever else could not be read.
        None if unsafe { lookup(base, name) || delay_imported(base, name) } => Some(true),
        None => None,
    }
}

/// How many slots of the image at `base` import `name` by name, from any module: those
/// of the import directory, and one more if it is delay-loaded as well. `None` when
/// the directory could not be read in full, as for [`is_imported_in`].
///
/// # Safety
///
/// `base` must be a mapped PE image's base (or null).
pub unsafe fn import_count_in(base: *const u8, name: &[u8]) -> Option<usize> {
    let mut n = 0usize;
    match unsafe {
        scan(base, name, &mut |_| {
            n += 1;
            true
        })
    } {
        Ok(true) => Some(n + usize::from(unsafe { delay_imported(base, name) })),
        _ => None,
    }
}

/// Call `visit` with the name of every by-name import of the image at `base`, those of
/// the import directory and then the delay-loaded ones, with whether it is delay-loaded.
///
/// `Ok(true)` when every descriptor could be read by name, `Ok(false)` when one could
/// not (an import may then be missing from the walk: see [`is_imported_in`]), `Err`
/// when there is no import directory. Allocation-free, for `DllMain`.
///
/// # Safety
///
/// `base` must be a mapped PE image's base (or null).
pub unsafe fn for_each_import_name_in(
    base: *const u8,
    visit: &mut dyn FnMut(&[u8], bool),
) -> Result<bool, &'static str> {
    let nt = unsafe { image::nt_headers(base) }?;
    let (import_rva, _) = unsafe { image::data_directory(nt, image::DIR_IMPORT) };
    if import_rva == 0 {
        return Err("the image has no import directory");
    }
    let mut complete = true;
    let mut desc = unsafe { base.add(import_rva as usize) } as *const ImportDescriptor;
    loop {
        let d = unsafe { &*desc };
        if d.name == 0 && d.first_thunk == 0 {
            break;
        }
        if d.original_first_thunk == 0 {
            complete = false;
        } else {
            unsafe { visit_names(base, d.original_first_thunk, false, visit) };
        }
        desc = unsafe { desc.add(1) };
    }
    if unsafe { image::directory_count(nt) } > image::DIR_DELAY_IMPORT {
        let (rva, _) = unsafe { image::data_directory(nt, image::DIR_DELAY_IMPORT) };
        if rva != 0 {
            let mut desc = unsafe { base.add(rva as usize) } as *const DelayDescriptor;
            loop {
                let d = unsafe { core::ptr::read_unaligned(desc) };
                if d.name == 0 {
                    break;
                }
                if d.attributes & DELAY_RVA != 0 && d.names != 0 {
                    unsafe { visit_names(base, d.names, true, visit) };
                } else {
                    complete = false;
                }
                desc = unsafe { desc.add(1) };
            }
        }
    }
    Ok(complete)
}

/// The by-name entries of one import name table at `names`, an RVA.
unsafe fn visit_names(base: *const u8, names: u32, delayed: bool, visit: &mut dyn FnMut(&[u8], bool)) {
    let table = unsafe { base.add(names as usize) };
    let mut i = 0usize;
    loop {
        let thunk = unsafe { image::read_u64(table.add(i * 8)) };
        if thunk == 0 {
            return;
        }
        if thunk & IMAGE_ORDINAL_FLAG64 == 0 {
            let p = unsafe { base.add(thunk as usize + 2) };
            let mut n = 0usize;
            // Import names are short; the bound only keeps a corrupt table finite.
            while n < 4096 && unsafe { *p.add(n) } != 0 {
                n += 1;
            }
            visit(unsafe { core::slice::from_raw_parts(p, n) }, delayed);
        }
        i += 1;
    }
}

/// Whether the import directory has a by-name slot for `name`.
unsafe fn lookup(base: *const u8, name: &[u8]) -> bool {
    let mut found = false;
    let _ = unsafe {
        scan(base, name, &mut |_| {
            found = true;
            false
        })
    };
    found
}

/// One `ImgDelayDescr`, 32 bytes. With [`DELAY_RVA`] set, every address in it is an
/// RVA, which is the only form a 64-bit image has.
#[repr(C)]
struct DelayDescriptor {
    attributes: u32,
    name: u32,
    module_handle: u32,
    iat: u32,
    /// The import name table: as [`ImportDescriptor::original_first_thunk`].
    names: u32,
    bound_iat: u32,
    unload_iat: u32,
    time_date_stamp: u32,
}

/// `dlattrRva`.
const DELAY_RVA: u32 = 1;

/// Whether `name` is in the image's delay-import directory, by name.
///
/// Only asked whether, not where: such a slot cannot be redirected (see the module
/// docs), so all that matters is to know one exists.
unsafe fn delay_imported(base: *const u8, name: &[u8]) -> bool {
    let Ok(nt) = (unsafe { image::nt_headers(base) }) else {
        return false;
    };
    if unsafe { image::directory_count(nt) } <= image::DIR_DELAY_IMPORT {
        return false;
    }
    let (rva, _) = unsafe { image::data_directory(nt, image::DIR_DELAY_IMPORT) };
    if rva == 0 {
        return false;
    }
    let mut desc = unsafe { base.add(rva as usize) } as *const DelayDescriptor;
    loop {
        let d = unsafe { core::ptr::read_unaligned(desc) };
        // A zeroed descriptor terminates the array.
        if d.name == 0 {
            return false;
        }
        if d.attributes & DELAY_RVA != 0 && d.names != 0 {
            let names = unsafe { base.add(d.names as usize) };
            let mut i = 0usize;
            loop {
                let thunk = unsafe { image::read_u64(names.add(i * 8)) };
                if thunk == 0 {
                    break;
                }
                if thunk & IMAGE_ORDINAL_FLAG64 == 0 && unsafe { cstr_eq(base.add(thunk as usize + 2), name) } {
                    return true;
                }
                i += 1;
            }
        }
        desc = unsafe { desc.add(1) };
    }
}

/// Call `visit` with the IAT slot of every import of `name` by name, in directory
/// order, until it returns false.
///
/// `Ok(complete)`: whether every descriptor could be searched by name (one without a
/// name table cannot). `Err` when there is no directory to search at all.
unsafe fn scan(
    base: *const u8,
    name: &[u8],
    visit: &mut dyn FnMut(*mut *const c_void) -> bool,
) -> Result<bool, &'static str> {
    let nt = unsafe { image::nt_headers(base) }?;

    let (import_rva, _) = unsafe { image::data_directory(nt, image::DIR_IMPORT) };
    if import_rva == 0 {
        return Err("the image has no import directory");
    }

    // Set when a descriptor had to be skipped, which turns "not found" into "not
    // known": the import may sit in the part that could not be read by name.
    let mut incomplete = false;
    let mut desc = unsafe { base.add(import_rva as usize) } as *const ImportDescriptor;
    loop {
        let d = unsafe { &*desc };
        // A zeroed descriptor terminates the array.
        if d.name == 0 && d.first_thunk == 0 {
            break;
        }

        // `OriginalFirstThunk` keeps the *names*; `FirstThunk` is the same array
        // with the loader's resolved addresses written over it, which is the array
        // to patch. Some linkers omit the former, in which case FirstThunk still
        // held names at load time but no longer does — nothing to match against,
        // so skip rather than guess.
        if d.original_first_thunk != 0 {
            let names = unsafe { base.add(d.original_first_thunk as usize) } as *const u64;
            let addrs = unsafe { base.add(d.first_thunk as usize) } as *mut *const c_void;
            let mut i = 0usize;
            loop {
                let thunk = unsafe { *names.add(i) };
                if thunk == 0 {
                    break;
                }
                if thunk & IMAGE_ORDINAL_FLAG64 == 0 {
                    // IMAGE_IMPORT_BY_NAME: u16 Hint, then a NUL-terminated name.
                    let by_name = unsafe { base.add(thunk as usize + 2) };
                    if unsafe { cstr_eq(by_name, name) } && !visit(unsafe { addrs.add(i) }) {
                        return Ok(!incomplete);
                    }
                }
                i += 1;
            }
        } else {
            incomplete = true;
        }

        desc = unsafe { desc.add(1) };
    }

    Ok(!incomplete)
}

/// Whether the NUL-terminated string at `p` equals `want` exactly.
///
/// Case-sensitive on purpose: import names are, and a case-insensitive match here
/// would let `writefile` silently stand in for `WriteFile`.
unsafe fn cstr_eq(p: *const u8, want: &[u8]) -> bool {
    for (i, &w) in want.iter().enumerate() {
        if unsafe { *p.add(i) } != w {
            return false;
        }
    }
    // And the imported name ends where `want` does, so `WriteFileEx` cannot match
    // a request for `WriteFile`.
    let terminator = unsafe { *p.add(want.len()) };
    terminator == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::System::Memory::{
        VirtualAlloc, VirtualFree, MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_NOACCESS,
    };

    const A1: u64 = 0x7FF8_1111_0000;
    const A2: u64 = 0x7FF8_2222_0000;
    const B1: u64 = 0x7FF8_3333_0000;
    const HOOK: *const c_void = 0x1234_5678 as *const c_void;

    /// RVAs of the three slots [`Fake`] has in its import directory.
    const SLOT_ALLOC: usize = 0x340;
    const SLOT_WRITE: usize = 0x348;
    const SLOT_ALLOC_AGAIN: usize = 0x3C0;

    /// A mapped image reduced to what this module reads: the headers, an import
    /// directory whose two descriptors both import `VirtualAlloc` (the first also
    /// `WriteFile`), and a delay-import directory with `ExitProcess`. Two pages are
    /// reserved and only the first is committed, so an RVA in the second names a slot
    /// that cannot be made writable.
    struct Fake(*mut u8);

    impl Fake {
        fn new(second_slot: usize) -> Fake {
            // Reason: a private reservation this test owns, released in `Drop`.
            let base = unsafe {
                let p = VirtualAlloc(core::ptr::null(), 0x2000, MEM_RESERVE, PAGE_NOACCESS);
                assert!(!p.is_null());
                assert!(!VirtualAlloc(p, 0x1000, MEM_COMMIT, PAGE_READWRITE).is_null());
                p as *mut u8
            };
            let f = Fake(base);
            const NT: usize = 0x40;
            f.put16(0, 0x5A4D);
            f.put32(0x3C, NT as u32);
            f.put32(NT, 0x4550);
            f.put16(NT + 0x18, 0x20B);
            f.put32(NT + 0x18 + 0x6C, 16);
            let directory = NT + 0x18 + 0x70;
            f.put32(directory + image::DIR_IMPORT * 8, 0x200);
            f.put32(directory + image::DIR_DELAY_IMPORT * 8, 0x500);

            // Two import descriptors and the terminator: names, DLL name, addresses.
            for (i, d) in [[0x300u32, 0, 0, 0x280, SLOT_ALLOC as u32], [0x380, 0, 0, 0x290, second_slot as u32]]
                .iter()
                .enumerate()
            {
                for (j, v) in d.iter().enumerate() {
                    f.put32(0x200 + i * 20 + j * 4, *v);
                }
            }
            f.put64(0x300, 0x400);
            f.put64(0x308, 0x420);
            f.put64(SLOT_ALLOC, A1);
            f.put64(SLOT_WRITE, A2);
            f.put64(0x380, 0x400);
            if second_slot < 0x1000 {
                f.put64(second_slot, B1);
            }
            // IMAGE_IMPORT_BY_NAME: a two-byte hint, then the name.
            f.put_name(0x400, b"VirtualAlloc");
            f.put_name(0x420, b"WriteFile");
            f.put_name(0x440, b"ExitProcess");

            // One delay descriptor: attributes, DLL name, and the name table.
            f.put32(0x500, DELAY_RVA);
            f.put32(0x504, 0x2A0);
            f.put32(0x510, 0x5C0);
            f.put64(0x5C0, 0x440);
            f
        }

        fn base(&self) -> *const u8 {
            self.0
        }
        fn put16(&self, at: usize, v: u16) {
            unsafe { core::ptr::write_unaligned(self.0.add(at) as *mut u16, v) }
        }
        fn put32(&self, at: usize, v: u32) {
            unsafe { core::ptr::write_unaligned(self.0.add(at) as *mut u32, v) }
        }
        fn put64(&self, at: usize, v: u64) {
            unsafe { core::ptr::write_unaligned(self.0.add(at) as *mut u64, v) }
        }
        fn put_name(&self, at: usize, name: &[u8]) {
            unsafe { core::ptr::copy_nonoverlapping(name.as_ptr(), self.0.add(at + 2), name.len()) }
        }
        fn slot(&self, at: usize) -> u64 {
            unsafe { image::read_u64(self.0.add(at)) }
        }
    }

    impl Drop for Fake {
        fn drop(&mut self) {
            unsafe { VirtualFree(self.0 as *mut c_void, 0, MEM_RELEASE) };
        }
    }

    #[test]
    fn every_slot_of_an_import_is_redirected() {
        let f = Fake::new(SLOT_ALLOC_AGAIN);
        assert_eq!(unsafe { import_count_in(f.base(), b"VirtualAlloc") }, Some(2));
        let real = unsafe { hook_in(f.base(), b"VirtualAlloc", HOOK) }.unwrap();
        assert_eq!(real.previous[0] as u64, A1, "the first slot's address is the real API");
        assert_eq!(real.slots, 2);
        assert_eq!(f.slot(SLOT_ALLOC), HOOK as u64);
        assert_eq!(f.slot(SLOT_ALLOC_AGAIN), HOOK as u64, "the second descriptor's slot too");
        assert_eq!(f.slot(SLOT_WRITE), A2, "and nothing else");
    }

    #[test]
    fn a_slot_that_cannot_be_written_leaves_none_redirected() {
        // The second slot is in the page that was never committed.
        let f = Fake::new(0x1000);
        assert_eq!(unsafe { hook_in(f.base(), b"VirtualAlloc", HOOK) }.unwrap_err(), HookError::NotWritable);
        assert_eq!(f.slot(SLOT_ALLOC), A1, "the slot already redirected was put back");
        // An import with one slot, all of them writable, is still hooked.
        assert_eq!(unsafe { hook_in(f.base(), b"WriteFile", HOOK) }.unwrap().previous[0] as u64, A2);
        assert_eq!(f.slot(SLOT_WRITE), HOOK as u64);
    }

    #[test]
    fn a_delay_loaded_import_is_there_and_is_not_hooked() {
        let f = Fake::new(SLOT_ALLOC_AGAIN);
        assert_eq!(unsafe { is_imported_in(f.base(), b"ExitProcess") }, Some(true));
        assert_eq!(unsafe { import_count_in(f.base(), b"ExitProcess") }, Some(1));
        assert!(matches!(unsafe { hook_in(f.base(), b"ExitProcess", HOOK) }, Err(HookError::Refused(_))));

        assert_eq!(unsafe { is_imported_in(f.base(), b"ExitThread") }, Some(false));
        assert_eq!(unsafe { import_count_in(f.base(), b"ExitThread") }, Some(0));
        assert_eq!(unsafe { hook_in(f.base(), b"ExitThread", HOOK) }.unwrap_err(), HookError::NotFound);
        // A prefix or a longer name is another import.
        assert_eq!(unsafe { is_imported_in(f.base(), b"ExitProces") }, Some(false));
        assert_eq!(unsafe { is_imported_in(f.base(), b"WriteFileEx") }, Some(false));
    }

    #[test]
    fn every_import_name_is_visited_with_where_it_comes_from() {
        let f = Fake::new(SLOT_ALLOC_AGAIN);
        let mut seen: Vec<(Vec<u8>, bool)> = Vec::new();
        let complete = unsafe { for_each_import_name_in(f.base(), &mut |n, delayed| seen.push((n.to_vec(), delayed))) };
        assert_eq!(complete, Ok(true));
        let want: Vec<(Vec<u8>, bool)> = vec![
            (b"VirtualAlloc".to_vec(), false),
            (b"WriteFile".to_vec(), false),
            (b"VirtualAlloc".to_vec(), false),
            (b"ExitProcess".to_vec(), true),
        ];
        assert_eq!(seen, want);
    }

    #[test]
    fn a_hook_is_undone_slot_by_slot() {
        let f = Fake::new(SLOT_ALLOC_AGAIN);
        let hooked = unsafe { hook_in(f.base(), b"VirtualAlloc", HOOK) }.unwrap();
        assert!(unsafe { restore_in(f.base(), b"VirtualAlloc", &hooked) });
        assert_eq!(f.slot(SLOT_ALLOC), A1);
        assert_eq!(f.slot(SLOT_ALLOC_AGAIN), B1, "each slot gets its own address back, not the first one's");
    }
}
