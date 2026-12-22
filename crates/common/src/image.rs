//! Reading the *mapped* main image's own PE headers, from inside the process.
//!
//! Shared by the two DLLs that patch an image they are loaded into: the worker's
//! bootstrap (import hooks, the snapshot's section table, the TLS directory) and the
//! hook `buildozer ninja` loads into `ninja.exe` (its import table). An RVA *is* an
//! offset from the module base once mapped, which is the one simplification that
//! makes this module trivial: no file I/O, no RVA-to-file-offset translation.
//!
//! Everything here is allocation-free and formatting-free, because it is reached
//! from `DllMain` under the loader lock. It says why it refuses rather than logging
//! it: each DLL has its own way to report, and the bootstrap's log must not be pulled
//! into a process that has no use for it.
//!
//! # Why this is hand-rolled
//!
//! Six `u32`s and a `u16`, at offsets frozen by the file format since 1993. A
//! crate for that would be a dependency living inside someone else's process for
//! no code saved, and `crates/host/src/image/pe.rs` already reads PE structures by
//! hand on the file side.

use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;

/// Field offsets in the PE headers. Named rather than inlined because a wrong
/// constant here is a silent read of the wrong `u32`, not a compile error.
mod off {
    /// `IMAGE_DOS_HEADER::e_lfanew` — file offset of the NT headers.
    pub const E_LFANEW: usize = 0x3C;
    /// `IMAGE_FILE_HEADER::NumberOfSections`, from the NT headers' start.
    pub const NUMBER_OF_SECTIONS: usize = 0x06;
    /// `IMAGE_FILE_HEADER::SizeOfOptionalHeader`.
    pub const SIZE_OF_OPTIONAL_HEADER: usize = 0x14;
    /// `IMAGE_NT_HEADERS::OptionalHeader`, past Signature (4) + FileHeader (20).
    pub const OPTIONAL_HEADER: usize = 0x18;
    /// `IMAGE_OPTIONAL_HEADER64::NumberOfRvaAndSizes`.
    pub const NUMBER_OF_RVA_AND_SIZES: usize = OPTIONAL_HEADER + 0x6C;
    /// `IMAGE_OPTIONAL_HEADER64::DataDirectory`.
    pub const DATA_DIRECTORY: usize = OPTIONAL_HEADER + 0x70;
}

const DOS_MAGIC: u16 = 0x5A4D; // "MZ"
const NT_MAGIC: u32 = 0x0000_4550; // "PE\0\0"
const PE32PLUS_MAGIC: u16 = 0x20B;

/// `IMAGE_DIRECTORY_ENTRY_IMPORT`.
pub const DIR_IMPORT: usize = 1;
/// `IMAGE_DIRECTORY_ENTRY_TLS`.
pub const DIR_TLS: usize = 9;
/// `IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT`.
pub const DIR_DELAY_IMPORT: usize = 13;

/// `IMAGE_SCN_MEM_WRITE` — the bit that decides whether a section is part of the
/// worker's snapshot. `.text` and `.rdata` do not have it, which is what keeps our
/// own entry patch and IAT hooks out of the restore's way.
pub const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;

/// One entry of the section table, as the parts of it anyone here needs.
#[derive(Clone, Copy)]
pub struct Section {
    /// The 8-byte name field, NUL-padded, exactly as it appears in the file.
    pub name: [u8; 8],
    /// Start of the section in the mapped image.
    pub addr: *mut u8,
    /// `VirtualSize`, *not* `SizeOfRawData`.
    ///
    /// Load-bearing: the linker folds BSS into `.data`, so `VirtualSize`
    /// exceeds `SizeOfRawData`. Sizing the snapshot by the raw size would silently
    /// omit every zero-initialized global — which is most of the mutable state worth
    /// restoring.
    pub size: usize,
    pub characteristics: u32,
}

impl Section {
    pub fn is_writable(&self) -> bool {
        self.characteristics & IMAGE_SCN_MEM_WRITE != 0
    }

    /// The name without its NUL padding.
    pub fn name_bytes(&self) -> &[u8] {
        let n = self.name.iter().position(|&c| c == 0).unwrap_or(self.name.len());
        &self.name[..n]
    }
}

/// The base address the process image was actually mapped at.
///
/// `NULL` asks for the process image itself — the `llvm.exe` (or `ninja.exe`)
/// mapping, not this DLL's. ASLR means the `OptionalHeader.ImageBase` in the file is
/// only a preference, so nothing may be computed from it.
pub fn base() -> *const u8 {
    unsafe { GetModuleHandleW(core::ptr::null()) as *const u8 }
}

/// Validate enough of the headers to trust the offsets that follow, or say why not.
///
/// A bad read here would be an arbitrary pointer walk, so the two magics and the
/// PE32+ check are not ceremony: they are what makes every other function in this
/// module sound on this process's own image.
///
/// # Safety
///
/// `base` must be null or a mapped PE image's base address.
pub unsafe fn nt_headers(base: *const u8) -> Result<*const u8, &'static str> {
    if base.is_null() {
        return Err("GetModuleHandleW(NULL) failed - cannot read the image headers");
    }
    if unsafe { read_u16(base) } != DOS_MAGIC {
        return Err("the image does not start with MZ - refusing to read its headers");
    }
    let nt = unsafe { base.add(read_u32(base.add(off::E_LFANEW)) as usize) };
    if unsafe { read_u32(nt) } != NT_MAGIC {
        return Err("no PE signature at e_lfanew - refusing to read the headers");
    }
    if unsafe { read_u16(nt.add(off::OPTIONAL_HEADER)) } != PE32PLUS_MAGIC {
        return Err("the image is not PE32+ - refusing to read the headers");
    }
    Ok(nt)
}

/// `DataDirectory[which]`, as `(rva, size)`. `(0, 0)` means the image has no such
/// directory, which every caller must treat as "the feature is absent" rather
/// than as an error.
///
/// # Safety
///
/// `nt` must be a pointer returned by [`nt_headers`].
pub unsafe fn data_directory(nt: *const u8, which: usize) -> (u32, u32) {
    let entry = unsafe { nt.add(off::DATA_DIRECTORY + which * 8) };
    (unsafe { read_u32(entry) }, unsafe { read_u32(entry.add(4)) })
}

/// How many entries `DataDirectory` has. Sixteen in every image a current linker
/// writes, but declared rather than fixed: a directory past the count is not there,
/// and [`data_directory`] would read the section table in its place.
///
/// # Safety
///
/// `nt` must be a pointer returned by [`nt_headers`].
pub unsafe fn directory_count(nt: *const u8) -> usize {
    unsafe { read_u32(nt.add(off::NUMBER_OF_RVA_AND_SIZES)) as usize }
}

/// Call `f` for each section of the mapped image.
///
/// A callback rather than an iterator because this is reachable from `DllMain`,
/// where a `Vec` is not, and because both call sites want a simple scan.
///
/// # Safety
///
/// `base` must be a mapped PE image's base and `nt` its [`nt_headers`].
pub unsafe fn for_each_section(base: *const u8, nt: *const u8, mut f: impl FnMut(Section)) {
    let count = unsafe { read_u16(nt.add(off::NUMBER_OF_SECTIONS)) } as usize;
    let optional = unsafe { read_u16(nt.add(off::SIZE_OF_OPTIONAL_HEADER)) } as usize;
    // The section table follows the optional header, whose size is declared
    // rather than fixed — an image with a shorter or longer one is legal.
    let mut p = unsafe { nt.add(off::OPTIONAL_HEADER + optional) };

    for _ in 0..count {
        let mut name = [0u8; 8];
        for (i, b) in name.iter_mut().enumerate() {
            *b = unsafe { *p.add(i) };
        }
        let virtual_size = unsafe { read_u32(p.add(8)) } as usize;
        let virtual_address = unsafe { read_u32(p.add(12)) } as usize;
        let characteristics = unsafe { read_u32(p.add(36)) };
        f(Section {
            name,
            addr: unsafe { base.add(virtual_address) } as *mut u8,
            size: virtual_size,
            characteristics,
        });
        p = unsafe { p.add(40) }; // sizeof(IMAGE_SECTION_HEADER)
    }
}

/// # Safety
/// `p` must be readable for 2 bytes.
pub unsafe fn read_u16(p: *const u8) -> u16 {
    unsafe { core::ptr::read_unaligned(p as *const u16) }
}

/// # Safety
/// `p` must be readable for 4 bytes.
pub unsafe fn read_u32(p: *const u8) -> u32 {
    unsafe { core::ptr::read_unaligned(p as *const u32) }
}

/// # Safety
/// `p` must be readable for 8 bytes.
pub unsafe fn read_u64(p: *const u8) -> u64 {
    unsafe { core::ptr::read_unaligned(p as *const u64) }
}
