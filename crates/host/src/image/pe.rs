//! Minimal PE32+ reader: just enough to find code, read-only data, and the
//! function boundaries an installed image always carries.
//!
//! Deliberately hand-rolled and read-only. The three things needed downstream are
//! the section table (to map RVA <-> file offset), the exception directory, and
//! raw section bytes.
//!
//! The exception directory is the interesting one: on x64 every non-leaf function
//! must have a `RUNTIME_FUNCTION` record for SEH unwinding, so `.pdata` yields a
//! complete table of function `[begin, end)` boundaries even in a fully stripped
//! image with no PDB and no exports. Names are what's missing, not extents.

use anyhow::{bail, Context, Result};

/// One PE section header (only the fields used here).
#[derive(Debug, Clone)]
pub struct Section {
    pub vaddr: u32,
    pub vsize: u32,
    pub raw_ptr: u32,
    pub raw_size: u32,
    /// `IMAGE_SCN_*` flags; only [`SCN_MEM_EXECUTE`] is read.
    pub characteristics: u32,
}

/// `IMAGE_SCN_MEM_EXECUTE`: the section is mapped executable.
pub const SCN_MEM_EXECUTE: u32 = 0x2000_0000;

/// A `RUNTIME_FUNCTION` record: one function's extent, in RVAs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Function {
    pub begin: u32,
    pub end: u32,
}

pub struct Image {
    pub bytes: Vec<u8>,
    /// Preferred load address. Only a default — ASLR relocates the real mapping,
    /// so anything runtime must add the observed base to an RVA, never this.
    pub image_base: u64,
    pub sections: Vec<Section>,
    /// Data directory entries as (rva, size); index 3 is the exception directory.
    pub directories: Vec<(u32, u32)>,
    /// `AddressOfEntryPoint`: for an executable, the CRT's startup routine. 0 if
    /// the image has none.
    pub entry_rva: u32,
    /// COFF `Characteristics`; [`Image::is_dll`] reads it.
    pub characteristics: u16,
}

/// `IMAGE_FILE_DLL`.
const FILE_DLL: u16 = 0x2000;

const DIR_IMPORT: usize = 1;
const DIR_EXCEPTION: usize = 3;
/// The certificate table: a file offset rather than an RVA, and not mapped.
const DIR_SECURITY: usize = 4;
const DIR_DELAY_IMPORT: usize = 13;
/// `IMAGE_NUMBEROF_DIRECTORY_ENTRIES`.
const MAX_DIRECTORIES: usize = 16;

/// One imported function.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Import {
    /// Lower case, as written in the import descriptor (`kernel32.dll`).
    pub dll: String,
    /// The name, or `#<ordinal>`.
    pub name: String,
    /// From the delay-import table.
    pub delayed: bool,
}

/// Why the between-job reset cannot cover this image's allocator, if it cannot.
///
/// The reset restores the image's writable sections and the rpmalloc pool that
/// `LLVM_INTEGRATED_CRT_ALLOC` builds; it knows nothing of a heap a DLL keeps, nor of
/// the process heap. So two shapes are refused, both read off the import table:
///
/// * **The C runtime as a DLL** (`/MD`): anything imported from the UCRT's API sets,
///   `ucrtbase`, `msvcrt`, `msvcr*`, `msvcp*` or `vcruntime*`. Checking the DLLs
///   rather than `malloc` itself is deliberate: `python.exe` imports no `malloc` at
///   all (its allocator lives in `python3x.dll`), only `_set_new_mode` and friends.
/// * **The static CRT on the process heap**: `HeapAlloc` or `HeapFree` imported. The
///   static UCRT's `malloc` is `HeapAlloc` on the process heap, and rpmalloc replaces
///   it, so an LLVM image built with rpmalloc imports neither (it does import
///   `HeapReAlloc` and `HeapSize`, which are not part of the test).
///
/// The second shape is served all the same when the worker can give it a heap of its
/// own: every heap function it imports is one the bootstrap's private heap answers
/// (`buildozer_common::heapapi`), none is delay-loaded, and the image is not signed. A
/// signed image is a vendor's program (`cmake.exe` is one), and the private heap
/// rewrites its imports; it is left alone. The bootstrap checks the imports again and
/// refuses its snapshot if they are not what this says. The server also asks where the
/// image is: see `serve::private_heap_vouched`.
pub fn allocator_not_covered(imports: &[Import], signed: bool) -> Option<String> {
    let dll_crt = |d: &str| {
        d.starts_with("api-ms-win-crt-")
            || d.starts_with("ucrtbase")
            || d.starts_with("msvcr")
            || d.starts_with("msvcp")
            || d.starts_with("vcruntime")
    };
    if let Some(i) = imports.iter().find(|i| dll_crt(&i.dll)) {
        return Some(format!(
            "it uses the C runtime as a DLL ({}), whose heap the between-job reset does not restore",
            i.dll
        ));
    }
    use buildozer_common::heapapi;
    let Some(i) = imports.iter().find(|i| heapapi::allocates_from_the_process_heap(&i.name)) else {
        return None;
    };
    let not_covered = |why: String| {
        Some(format!(
            "it imports {} from {}: a static C runtime allocating from the process heap, \
             which the between-job reset restores only through the worker's private heap, \
             and {why}",
            i.name, i.dll
        ))
    };
    if let Some(u) = imports.iter().find(|i| heapapi::is_unhandled_heap_function(&i.name)) {
        return not_covered(format!("it also imports {} from {}, which the private heap does not answer", u.name, u.dll));
    }
    if let Some(d) = imports.iter().find(|i| i.delayed && heapapi::HANDLED.contains(&i.name.as_str())) {
        return not_covered(format!("it delay-loads {}, whose import cannot be redirected", d.name));
    }
    if signed {
        return not_covered("it is signed, and the private heap would rewrite the imports of a vendor's program".into());
    }
    None
}

fn u16_at(b: &[u8], off: usize) -> Result<u16> {
    let s = b.get(off..off + 2).context("truncated image")?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}

fn u32_at(b: &[u8], off: usize) -> Result<u32> {
    let s = b.get(off..off + 4).context("truncated image")?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn u64_at(b: &[u8], off: usize) -> Result<u64> {
    let s = b.get(off..off + 8).context("truncated image")?;
    let mut a = [0u8; 8];
    a.copy_from_slice(s);
    Ok(u64::from_le_bytes(a))
}

impl Image {
    pub fn open(path: &std::path::Path) -> Result<Self> {
        let bytes = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
        Self::parse(bytes)
    }

    pub fn parse(bytes: Vec<u8>) -> Result<Self> {
        if bytes.len() < 0x40 || &bytes[0..2] != b"MZ" {
            bail!("not a PE image (no MZ header)");
        }
        let pe_off = u32_at(&bytes, 0x3C)? as usize;
        if bytes.get(pe_off..pe_off + 4) != Some(b"PE\0\0") {
            bail!("not a PE image (no PE signature)");
        }

        let coff = pe_off + 4;
        let num_sections = u16_at(&bytes, coff + 2)? as usize;
        let opt_size = u16_at(&bytes, coff + 16)? as usize;
        let characteristics = u16_at(&bytes, coff + 18)?;
        let opt = coff + 20;

        // 0x20B = PE32+. 32-bit images have a different optional-header layout and
        // are not a target here.
        if u16_at(&bytes, opt)? != 0x20B {
            bail!("not a PE32+ (64-bit) image");
        }
        let entry_rva = u32_at(&bytes, opt + 16)?;
        let image_base = u64_at(&bytes, opt + 24)?;
        // The format defines 16 directories, and the loader reads no more than that.
        // Clamped rather than trusted: the file is untrusted input (`serve` opens what a
        // client names), and 0xFFFFFFFF here would otherwise size a 32 GiB vector.
        let num_dirs = (u32_at(&bytes, opt + 108)? as usize).min(MAX_DIRECTORIES);

        let mut directories = Vec::with_capacity(num_dirs);
        for i in 0..num_dirs {
            let at = opt + 112 + i * 8;
            directories.push((u32_at(&bytes, at)?, u32_at(&bytes, at + 4)?));
        }

        // Sized by what the file can hold, not by what its header claims.
        let mut sections = Vec::with_capacity(num_sections.min(bytes.len() / 40));
        let table = opt + opt_size;
        for i in 0..num_sections {
            let at = table + i * 40;
            sections.push(Section {
                vsize: u32_at(&bytes, at + 8)?,
                vaddr: u32_at(&bytes, at + 12)?,
                raw_size: u32_at(&bytes, at + 16)?,
                raw_ptr: u32_at(&bytes, at + 20)?,
                characteristics: u32_at(&bytes, at + 36)?,
            });
        }

        Ok(Image {
            bytes,
            image_base,
            sections,
            directories,
            entry_rva,
            characteristics,
        })
    }

    pub fn is_dll(&self) -> bool {
        self.characteristics & FILE_DLL != 0
    }

    /// Whether the image carries an Authenticode signature: its certificate table is
    /// not empty. Whether the signature verifies is not asked; a vendor signed it.
    pub fn is_signed(&self) -> bool {
        self.directories.get(DIR_SECURITY).is_some_and(|&(off, size)| off != 0 && size != 0)
    }

    /// Whether `rva` lies in the file-backed part of an executable section.
    pub fn is_code(&self, rva: u32) -> bool {
        self.sections.iter().any(|s| {
            s.characteristics & SCN_MEM_EXECUTE != 0
                && rva >= s.vaddr
                && rva - s.vaddr < s.raw_size
        })
    }

    pub fn rva_to_offset(&self, rva: u32) -> Option<usize> {
        self.raw_at(rva).map(|(off, _)| off)
    }

    /// The file offset of `rva` and the offset where its section's raw data ends.
    fn raw_at(&self, rva: u32) -> Option<(usize, usize)> {
        for s in &self.sections {
            let span = s.vsize.max(s.raw_size);
            if rva >= s.vaddr && rva < s.vaddr.saturating_add(span) {
                let delta = rva - s.vaddr;
                if delta < s.raw_size {
                    let start = s.raw_ptr as usize;
                    return Some((start + delta as usize, start + s.raw_size as usize));
                }
                return None; // in a virtual-only tail (e.g. .bss)
            }
        }
        None
    }

    /// `len` bytes of file-backed data starting at `rva`, if wholly present.
    ///
    /// `None` rather than a short slice: callers use this to compare against
    /// mapped memory, where a truncated answer would be worse than no answer.
    /// "Wholly present" means within the section's raw data, not merely within the
    /// file: past its end the file holds the next section, which is not what is
    /// mapped at those addresses.
    pub fn bytes_at_rva(&self, rva: u32, len: usize) -> Option<&[u8]> {
        let (off, end) = self.raw_at(rva)?;
        if len > end - off {
            return None;
        }
        self.bytes.get(off..off + len)
    }

    /// Function extents from `.pdata`, sorted by start address.
    ///
    /// Mandatory for x64 SEH, so present with all debug info stripped.
    pub fn functions(&self) -> Result<Vec<Function>> {
        let &(rva, size) = self
            .directories
            .get(DIR_EXCEPTION)
            .context("no exception directory")?;
        if rva == 0 || size == 0 {
            bail!("image has an empty exception directory (.pdata); \
                   function boundaries are unavailable");
        }
        let off = self
            .rva_to_offset(rva)
            .context("exception directory RVA is not backed by file data")?;

        // The count is the header's; the capacity is only what the file can back.
        let count = size as usize / 12;
        let mut out = Vec::with_capacity(count.min(self.bytes.len().saturating_sub(off) / 12));
        for i in 0..count {
            let at = off + i * 12;
            let begin = u32_at(&self.bytes, at)?;
            let end = u32_at(&self.bytes, at + 4)?;
            if end > begin {
                out.push(Function { begin, end });
            }
        }
        out.sort_by_key(|f| f.begin);
        Ok(out)
    }

    /// Every import, static and delay-loaded, as (DLL, name) with the DLL name in
    /// lower case and an ordinal import named `#<n>`.
    pub fn imports(&self) -> Result<Vec<Import>> {
        let mut out = Vec::new();
        let cstr = |rva: u32| -> Result<String> {
            let off = self.rva_to_offset(rva).context("import name outside the file")?;
            let tail = self.bytes.get(off..).context("import name outside the file")?;
            let end = tail.iter().position(|&c| c == 0).context("unterminated import name")?;
            Ok(String::from_utf8_lossy(&tail[..end]).into_owned())
        };
        let thunks = |rva: u32, dll: &str, delayed: bool, out: &mut Vec<Import>| -> Result<()> {
            let mut off = self.rva_to_offset(rva).context("import thunks outside the file")?;
            loop {
                let t = u64_at(&self.bytes, off)?;
                if t == 0 {
                    return Ok(());
                }
                let name = if t & (1 << 63) != 0 {
                    format!("#{}", t & 0xFFFF)
                } else {
                    // Past the hint. Checked: the RVA comes from the file.
                    cstr((t as u32).checked_add(2).context("import name RVA out of range")?)?
                };
                out.push(Import { dll: dll.to_string(), name, delayed });
                off += 8;
            }
        };
        if let Some(&(rva, size)) = self.directories.get(DIR_IMPORT) {
            if rva != 0 && size != 0 {
                let mut off = self.rva_to_offset(rva).context("import directory outside the file")?;
                loop {
                    let names = u32_at(&self.bytes, off)?;
                    let dll = u32_at(&self.bytes, off + 12)?;
                    let iat = u32_at(&self.bytes, off + 16)?;
                    if dll == 0 {
                        break;
                    }
                    let dll = cstr(dll)?.to_ascii_lowercase();
                    thunks(if names != 0 { names } else { iat }, &dll, false, &mut out)?;
                    off += 20;
                }
            }
        }
        if let Some(&(rva, size)) = self.directories.get(DIR_DELAY_IMPORT) {
            if rva != 0 && size != 0 {
                let mut off = self.rva_to_offset(rva).context("delay-import directory outside the file")?;
                loop {
                    let dll = u32_at(&self.bytes, off + 4)?;
                    let names = u32_at(&self.bytes, off + 16)?;
                    if dll == 0 {
                        break;
                    }
                    let dll = cstr(dll)?.to_ascii_lowercase();
                    thunks(names, &dll, true, &mut out)?;
                    off += 32;
                }
            }
        }
        Ok(out)
    }

    /// RVAs of the import-address-table slots through which the image calls `name`,
    /// a static import from any DLL. Empty when it is not imported so.
    pub fn iat_slots(&self, name: &str) -> Result<Vec<u32>> {
        let mut out = Vec::new();
        let Some(&(rva, size)) = self.directories.get(DIR_IMPORT) else { return Ok(out) };
        if rva == 0 || size == 0 {
            return Ok(out);
        }
        let mut off = self.rva_to_offset(rva).context("import directory outside the file")?;
        loop {
            let names = u32_at(&self.bytes, off)?;
            let dll_rva = u32_at(&self.bytes, off + 12)?;
            let iat = u32_at(&self.bytes, off + 16)?;
            if dll_rva == 0 {
                break;
            }
            // The name table and the IAT run in parallel: entry i of one is slot i of
            // the other.
            let mut t_off = self
                .rva_to_offset(if names != 0 { names } else { iat })
                .context("import thunks outside the file")?;
            let mut i = 0u32;
            loop {
                let t = u64_at(&self.bytes, t_off)?;
                if t == 0 {
                    break;
                }
                if t & (1 << 63) == 0 {
                    let o = (t as u32)
                        .checked_add(2)
                        .and_then(|rva| self.rva_to_offset(rva))
                        .context("import name outside the file")?;
                    let tail = self.bytes.get(o..).context("import name outside the file")?;
                    if tail.starts_with(name.as_bytes()) && tail.get(name.len()) == Some(&0) {
                        let slot = i.checked_mul(8).and_then(|d| iat.checked_add(d));
                        out.push(slot.context("import address table slot out of range")?);
                    }
                }
                t_off += 8;
                i += 1;
            }
            off += 20;
        }
        Ok(out)
    }

    /// The function whose extent contains `rva`.
    pub fn function_at(funcs: &[Function], rva: u32) -> Option<Function> {
        let i = funcs.partition_point(|f| f.begin <= rva);
        if i == 0 {
            return None;
        }
        let f = funcs[i - 1];
        (rva >= f.begin && rva < f.end).then_some(f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn function_lookup_is_exact_at_the_edges() {
        let f = vec![
            Function { begin: 0x1000, end: 0x1100 },
            Function { begin: 0x1100, end: 0x1200 },
            Function { begin: 0x2000, end: 0x2010 },
        ];
        assert_eq!(Image::function_at(&f, 0x0FFF), None, "before the first");
        assert_eq!(Image::function_at(&f, 0x1000).unwrap().end, 0x1100, "start is inclusive");
        assert_eq!(Image::function_at(&f, 0x10FF).unwrap().end, 0x1100);
        assert_eq!(Image::function_at(&f, 0x1100).unwrap().end, 0x1200, "end is exclusive");
        assert_eq!(Image::function_at(&f, 0x1200), None, "gap between functions");
        assert_eq!(Image::function_at(&f, 0x2008).unwrap().begin, 0x2000);
        assert_eq!(Image::function_at(&f, 0x2010), None, "past the last");
    }

    fn imp(dll: &str, name: &str) -> Import {
        Import { dll: dll.into(), name: name.into(), delayed: false }
    }

    #[test]
    fn the_allocator_check_refuses_a_dll_runtime_and_a_process_heap_it_cannot_take_over() {
        let llvm = [imp("kernel32.dll", "HeapReAlloc"), imp("kernel32.dll", "HeapSize"), imp("ntdll.dll", "RtlUnwindEx")];
        assert_eq!(allocator_not_covered(&llvm, false), None);
        let python = [imp("api-ms-win-crt-heap-l1-1-0.dll", "_set_new_mode"), imp("kernel32.dll", "GetFileType")];
        assert!(allocator_not_covered(&python, false).unwrap().contains("as a DLL"));
        assert!(allocator_not_covered(&[imp("vcruntime140.dll", "memcpy")], false).is_some());

        // A static CRT on the process heap: served through the private heap, when
        // every heap import is one it answers.
        let static_crt = [
            "GetProcessHeap", "HeapAlloc", "HeapFree", "HeapReAlloc", "HeapSize", "HeapWalk", "HeapValidate",
            "HeapQueryInformation",
        ]
        .map(|n| imp("kernel32.dll", n));
        assert_eq!(allocator_not_covered(&static_crt, false), None);
        let signed = allocator_not_covered(&static_crt, true).unwrap();
        assert!(signed.contains("signed"), "{signed}");
        let mut own_heap = static_crt.to_vec();
        own_heap.push(imp("kernel32.dll", "HeapCreate"));
        let why = allocator_not_covered(&own_heap, false).unwrap();
        assert!(why.contains("HeapCreate"), "{why}");
        let mut rtl = static_crt.to_vec();
        rtl.push(imp("ntdll.dll", "RtlFreeHeap"));
        assert!(allocator_not_covered(&rtl, false).unwrap().contains("RtlFreeHeap"));
        let mut delayed = static_crt.to_vec();
        delayed[4].delayed = true;
        assert!(allocator_not_covered(&delayed, false).unwrap().contains("delay-loads HeapSize"));
        // An rpmalloc image keeps its old verdict whatever else it imports.
        let mut rpmalloc = llvm.to_vec();
        rpmalloc.push(imp("kernel32.dll", "HeapCreate"));
        assert_eq!(allocator_not_covered(&rpmalloc, true), None);
    }

    #[test]
    fn a_signature_is_read_from_the_certificate_table() {
        let mut b = tiny_pe(16, &[]);
        assert!(!Image::parse(b.clone()).unwrap().is_signed());
        let dirs = 0x58 + 112;
        b[dirs + 8 * DIR_SECURITY..dirs + 8 * DIR_SECURITY + 4].copy_from_slice(&0x400u32.to_le_bytes());
        b[dirs + 8 * DIR_SECURITY + 4..dirs + 8 * DIR_SECURITY + 8].copy_from_slice(&0x100u32.to_le_bytes());
        assert!(Image::parse(b).unwrap().is_signed());
    }

    #[test]
    fn the_imports_of_this_test_executable_are_read() {
        // A Rust test binary links the CRT statically or as a DLL depending on the
        // toolchain's defaults; either way it imports kernel32.
        let me = std::env::current_exe().unwrap();
        let img = Image::open(&me).unwrap();
        let imports = img.imports().unwrap();
        assert!(imports.iter().any(|i| i.dll == "kernel32.dll" && i.name == "GetCurrentProcess"
            || i.name == "WriteFile"), "{imports:?}");
    }

    #[test]
    fn rejects_non_pe() {
        assert!(Image::parse(b"not an executable at all............".to_vec()).is_err());
    }

    /// A PE32+ header in 0x400 bytes: `NumberOfRvaAndSizes` = `num_dirs`, room for 16
    /// directories, and `sections` as (vaddr, vsize, raw_ptr, raw_size).
    fn tiny_pe(num_dirs: u32, sections: &[(u32, u32, u32, u32)]) -> Vec<u8> {
        let mut b = vec![0u8; 0x400];
        let put32 = |b: &mut Vec<u8>, at: usize, v: u32| b[at..at + 4].copy_from_slice(&v.to_le_bytes());
        b[0..2].copy_from_slice(b"MZ");
        put32(&mut b, 0x3C, 0x40);
        b[0x40..0x44].copy_from_slice(b"PE\0\0");
        let (coff, opt) = (0x44, 0x58);
        b[coff + 2..coff + 4].copy_from_slice(&(sections.len() as u16).to_le_bytes());
        b[coff + 16..coff + 18].copy_from_slice(&(112u16 + 16 * 8).to_le_bytes());
        b[opt..opt + 2].copy_from_slice(&0x20Bu16.to_le_bytes());
        put32(&mut b, opt + 108, num_dirs);
        for (i, &(vaddr, vsize, raw_ptr, raw_size)) in sections.iter().enumerate() {
            let at = opt + 112 + 16 * 8 + i * 40;
            b[at..at + 5].copy_from_slice(b".sect");
            put32(&mut b, at + 8, vsize);
            put32(&mut b, at + 12, vaddr);
            put32(&mut b, at + 16, raw_size);
            put32(&mut b, at + 20, raw_ptr);
        }
        b
    }

    #[test]
    fn a_huge_directory_count_is_clamped_rather_than_allocated() {
        // 0xFFFFFFFF would have asked for ~32 GiB up front and aborted the process.
        let img = Image::parse(tiny_pe(0xFFFF_FFFF, &[])).unwrap();
        assert_eq!(img.directories.len(), 16);
        assert_eq!(Image::parse(tiny_pe(16, &[])).unwrap().directories.len(), 16);
    }

    #[test]
    fn bytes_at_an_rva_stop_at_the_end_of_its_section_s_raw_data() {
        // Two sections back to back in the file: past .text's 0x10 raw bytes, the file
        // holds the next section's, which are not what is mapped at those addresses.
        let img = Image::parse(tiny_pe(16, &[(0x1000, 0x10, 0x200, 0x10), (0x2000, 0x10, 0x210, 0x10)])).unwrap();
        assert_eq!(img.bytes_at_rva(0x1008, 8).map(<[u8]>::len), Some(8), "ends exactly at the section's end");
        assert_eq!(img.bytes_at_rva(0x1008, 9), None, "crosses into the next section's file bytes");
        assert_eq!(img.bytes_at_rva(0x2000, 0x10).map(<[u8]>::len), Some(0x10));
    }

    #[test]
    fn an_import_name_rva_at_the_top_of_the_range_is_an_error_rather_than_a_panic() {
        // One section at 0x3000 holding an import descriptor whose name table's only
        // entry is 0xFFFFFFFF: the name is at that RVA + 2, which does not fit.
        let mut b = tiny_pe(16, &[(0x3000, 0x100, 0x300, 0x100)]);
        let put32 = |b: &mut Vec<u8>, at: usize, v: u32| b[at..at + 4].copy_from_slice(&v.to_le_bytes());
        let dirs = 0x58 + 112;
        put32(&mut b, dirs + 8 * DIR_IMPORT, 0x3000);
        put32(&mut b, dirs + 8 * DIR_IMPORT + 4, 40);
        put32(&mut b, 0x300, 0x3040); // OriginalFirstThunk
        put32(&mut b, 0x300 + 12, 0x3080); // Name
        put32(&mut b, 0x300 + 16, 0x3040); // FirstThunk
        b[0x340..0x348].copy_from_slice(&0xFFFF_FFFFu64.to_le_bytes());
        b[0x380..0x386].copy_from_slice(b"x.dll\0");
        let img = Image::parse(b).unwrap();
        assert!(img.imports().is_err());
        assert!(img.iat_slots("anything").is_err());
    }
}
