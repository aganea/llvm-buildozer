//! Making a warm worker answer "which program am I?" the way the cold one would.
//!
//! Without this module, every object a warm `clang-cl` compiles comes back exactly
//! **4 bytes** shorter than its cold counterpart, in `.debug$T` and nowhere else. The
//! cause, read out of the bytes:
//!
//! ```text
//! cold: ...\20.1.8.6\bin\clang-cl.exe
//! warm: ...\20.1.8.6\bin\llvm.exe
//! ```
//!
//! CodeView's build-info records embed the **compiler's own executable path**, and
//! LLVM gets it from `llvm::sys::fs::getMainExecutable`, which on Windows is
//! `GetModuleFileNameW(NULL)`. A warm worker *is* `llvm.exe`; the cold run is the
//! `clang-cl.exe` hardlink alias. `clang-cl.exe` minus `llvm.exe` is four
//! characters, and the record's length prefix goes from 0x4A to 0x46 to match.
//!
//! # Why this is worth a module
//!
//! It has nothing to do with the reset — it reproduces with the reset off — and it is
//! not cosmetic. The premise of the whole project is that a build accelerated by
//! buildozer produces the artifacts the shipped toolchain produces. An object that
//! differs from the alias's output breaks that outright, and it breaks it in the way
//! that is hardest to notice: silently, in debug info, on exactly the builds that ship
//! debug info. Anything
//! content-addressed downstream — a compilation cache, a reproducibility check, a
//! binary diff between two builds — would see every object as changed.
//!
//! So `argv[0]` is not the only identity a job has. The other one is
//! `GetModuleFileNameW`, and it is a real import of this image, so it can be
//! answered per job.
//!
//! # What is impersonated, and what is not
//!
//! Only a query about the **main image** — `NULL`, or a handle equal to the process
//! image's base. A query about any other module is a question about that module and
//! is passed straight through.
//!
//! The path comes from the host, not from the job's `argv[0]`, because the host knows
//! what the job *would have run* cold ([`buildozer_common::JobRequest::impersonate`])
//! and the worker would have to guess. It is refused unless it names a file in the
//! same directory as the real image: clang derives its resource directory from the
//! main executable's path, so impersonating somewhere else would not be a cosmetic
//! change — it would send the compiler looking for its own headers in the wrong
//! place. A refusal logs and falls back to the truth.

use core::ffi::c_void;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use windows_sys::Win32::Foundation::{SetLastError, ERROR_INSUFFICIENT_BUFFER};

/// Room for the impersonated path, in UTF-16 units. A toolchain `bin` directory that
/// does not fit in this is not one anybody has.
const MAX_PATH_UNITS: usize = 1024;

type GetModuleFileNameWFn =
    unsafe extern "system" fn(*mut c_void, *mut u16, u32) -> u32;

static REAL: AtomicUsize = AtomicUsize::new(0);

/// The main image's base, so a query naming it explicitly is recognized.
static IMAGE_BASE: AtomicUsize = AtomicUsize::new(0);

/// The path to answer with, and whether to answer with it at all.
///
/// Written only between jobs, by the serve thread, while no tool code is running;
/// read during a job from whatever thread asks. That is what makes a plain buffer
/// and a length safe here without a lock in the read path.
struct Slot {
    text: core::cell::UnsafeCell<[u16; MAX_PATH_UNITS]>,
    len: AtomicUsize,
}
unsafe impl Sync for Slot {}

static PATH: Slot = Slot {
    text: core::cell::UnsafeCell::new([0; MAX_PATH_UNITS]),
    len: AtomicUsize::new(0),
};

static ACTIVE: AtomicBool = AtomicBool::new(false);

/// Redirect the image's `GetModuleFileNameW`.
///
/// Returns whether the hook is in place. Failing costs fidelity in debug info and
/// nothing else, so it is reported rather than fatal.
pub fn install() -> bool {
    IMAGE_BASE.store(crate::image::base() as usize, Ordering::SeqCst);
    match unsafe {
        crate::iat::hook(b"GetModuleFileNameW", get_module_file_name_hook as *const c_void)
    } {
        Some(real) => {
            REAL.store(real as usize, Ordering::SeqCst);
            true
        }
        None => {
            log!(s "GetModuleFileNameW not hooked - debug info will name llvm.exe, not the tool");
            false
        }
    }
}

/// Answer as `path` until [`clear`], if that is safe to do.
///
/// `false` means the request was declined and the worker will keep telling the truth
/// — see the module docs for the directory rule.
pub fn set(path: &str) -> bool {
    if REAL.load(Ordering::SeqCst) == 0 {
        return false;
    }
    if !same_directory_as_image(path) {
        let mut l = crate::log::Line::new();
        l.str("refusing to impersonate ").bytes(path.as_bytes());
        l.str(": it is not in the image's own directory, and a tool finds its resource ");
        l.str("directory relative to this path");
        drop(l);
        return false;
    }

    let units: Vec<u16> = path.encode_utf16().collect();
    if units.is_empty() || units.len() >= MAX_PATH_UNITS {
        return false;
    }
    // SAFETY: the serve thread is the only writer and calls this between jobs, so
    // no reader can be running. See [`Slot`].
    unsafe {
        let buf = &mut *PATH.text.get();
        buf[..units.len()].copy_from_slice(&units);
        buf[units.len()] = 0;
    }
    PATH.len.store(units.len(), Ordering::SeqCst);
    ACTIVE.store(true, Ordering::SeqCst);
    true
}

/// Go back to telling the truth. Called after every job, so anything the worker does
/// between jobs sees its own real path.
pub fn clear() {
    ACTIVE.store(false, Ordering::SeqCst);
}

/// Whether `path` is this image's own file under another name — a hardlink or a
/// symlink to it, or the image itself — as opposed to a different program.
///
/// The directory rule in [`set`] is not enough: for the llvm-driver every file
/// beside `llvm.exe` that a job names is an alias of it, but beside a plain
/// `opt.exe` sits `llc.exe`, which is a different program, and answering as it
/// makes `opt` run an `llc` command line and report success. Since the answer
/// decides which program runs, impersonation also requires this.
///
/// Compared by volume serial number and 128-bit file ID after following links,
/// which is what "the same file" means to NTFS and ReFS. A byte-identical *copy* is
/// a different file and is not accepted: proving it identical would mean reading
/// the whole image, and refusing is the honest answer to a question not settled.
/// The answer is cached per path, since a worker sees the same few programs.
pub fn is_the_image(path: &str) -> Result<bool, String> {
    static CACHE: std::sync::Mutex<Vec<(String, bool)>> = std::sync::Mutex::new(Vec::new());
    let mut cache = CACHE.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((_, same)) = cache.iter().find(|(p, _)| p == path) {
        return Ok(*same);
    }
    let me = std::env::current_exe().map_err(|e| format!("the image cannot name itself: {e}"))?;
    let mine = file_id(&me.to_string_lossy())?;
    let theirs = file_id(path)?;
    let same = mine == theirs;
    cache.push((path.to_string(), same));
    Ok(same)
}

/// `(volume serial, file ID)` of the file `path` names, links followed.
fn file_id(path: &str) -> Result<(u64, [u8; 16]), String> {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FileIdInfo, GetFileInformationByHandleEx, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_ID_INFO, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
        OPEN_EXISTING,
    };
    let wide: Vec<u16> = path.encode_utf16().chain(core::iter::once(0)).collect();
    let h = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            core::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            core::ptr::null_mut(),
        )
    };
    if h == INVALID_HANDLE_VALUE {
        return Err(format!("cannot open {path}: {}", std::io::Error::last_os_error()));
    }
    let mut info: FILE_ID_INFO = unsafe { core::mem::zeroed() };
    let ok = unsafe {
        GetFileInformationByHandleEx(
            h,
            FileIdInfo,
            &mut info as *mut FILE_ID_INFO as *mut c_void,
            core::mem::size_of::<FILE_ID_INFO>() as u32,
        )
    };
    let err = std::io::Error::last_os_error();
    unsafe { CloseHandle(h) };
    if ok == 0 {
        return Err(format!("cannot read the file ID of {path}: {err}"));
    }
    Ok((info.VolumeSerialNumber, info.FileId.Identifier))
}

/// Whether `path`'s parent is the directory the real image lives in.
///
/// Compared case-insensitively on the ASCII range and with either separator, because
/// Windows treats `C:\T\bin` and `c:/t/BIN` as one directory and a host that built
/// its path with forward slashes is not asking for something different.
fn same_directory_as_image(path: &str) -> bool {
    let mut real = [0u16; MAX_PATH_UNITS];
    let real = match real_image_path(&mut real) {
        Some(p) => p,
        None => return false,
    };
    let real = decode(real);
    let (Some(a), Some(b)) = (parent_of(&real), parent_of(path)) else {
        return false;
    };
    same_dir(a, b)
}

/// Whether two directory paths name the same directory, as Windows means it.
///
/// Case-insensitive on ASCII and separator-insensitive, because `C:\T\bin` and
/// `c:/t/BIN` are one directory and a host that built its path with forward slashes
/// is not asking for a different one.
fn same_dir(a: &str, b: &str) -> bool {
    let norm = |c: char| match c {
        '/' => '\\',
        c => c.to_ascii_lowercase(),
    };
    a.chars().map(norm).eq(b.chars().map(norm))
}

fn parent_of(path: &str) -> Option<&str> {
    path.rfind(['\\', '/']).map(|i| &path[..i])
}

fn decode(units: &[u16]) -> String {
    String::from_utf16_lossy(units)
}

/// The real path, via the API we replaced.
fn real_image_path(buf: &mut [u16; MAX_PATH_UNITS]) -> Option<&[u16]> {
    let real = REAL.load(Ordering::SeqCst);
    if real == 0 {
        return None;
    }
    let f: GetModuleFileNameWFn = unsafe { core::mem::transmute(real) };
    let n = unsafe { f(core::ptr::null_mut(), buf.as_mut_ptr(), MAX_PATH_UNITS as u32) };
    if n == 0 || n as usize >= MAX_PATH_UNITS {
        return None;
    }
    Some(&buf[..n as usize])
}

/// Stand-in for the image's `GetModuleFileNameW`.
///
/// Reproduces the API's contract exactly, including the awkward part: on a buffer
/// too small it copies a *truncated* string, returns `nSize`, and sets
/// `ERROR_INSUFFICIENT_BUFFER`. Getting that wrong would turn a caller's retry loop
/// into a silent truncation, which is a worse bug than the one this fixes.
///
/// # Safety
///
/// Installed by [`install`] in place of `GetModuleFileNameW`, with its exact
/// signature.
unsafe extern "system" fn get_module_file_name_hook(
    module: *mut c_void,
    filename: *mut u16,
    size: u32,
) -> u32 {
    let real = REAL.load(Ordering::Relaxed);

    let mine = ACTIVE.load(Ordering::Relaxed)
        && !filename.is_null()
        && size > 0
        && (module.is_null() || module as usize == IMAGE_BASE.load(Ordering::Relaxed));

    if mine {
        let len = PATH.len.load(Ordering::Relaxed);
        // SAFETY: written only between jobs; this runs during one. See [`Slot`].
        let text = unsafe { &*PATH.text.get() };
        let room = size as usize;
        if len < room {
            unsafe { core::ptr::copy_nonoverlapping(text.as_ptr(), filename, len + 1) };
            return len as u32;
        }
        // Truncate, NUL-terminate, and say so the way the API does.
        unsafe { core::ptr::copy_nonoverlapping(text.as_ptr(), filename, room - 1) };
        unsafe { *filename.add(room - 1) = 0 };
        unsafe { SetLastError(ERROR_INSUFFICIENT_BUFFER) };
        return size;
    }

    if real == 0 {
        return 0;
    }
    let f: GetModuleFileNameWFn = unsafe { core::mem::transmute(real) };
    unsafe { f(module, filename, size) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_parent_directory_is_everything_before_the_last_separator() {
        assert_eq!(parent_of(r"C:\t\bin\clang-cl.exe"), Some(r"C:\t\bin"));
        assert_eq!(parent_of("C:/t/bin/clang-cl.exe"), Some("C:/t/bin"));
        assert_eq!(parent_of("clang-cl.exe"), None, "a bare name has no directory");
    }

    #[test]
    fn the_image_is_itself_and_its_hardlinks_but_not_its_neighbours() {
        // The test executable plays the image. Its directory is the build's own
        // output directory, so nothing is written anywhere else.
        let me = std::env::current_exe().unwrap();
        let dir = me.parent().unwrap();
        assert_eq!(is_the_image(&me.to_string_lossy()), Ok(true));

        let link = dir.join(format!("identity-test-link-{}.exe", std::process::id()));
        let _ = std::fs::remove_file(&link);
        std::fs::hard_link(&me, &link).unwrap();
        let copy = dir.join(format!("identity-test-copy-{}.exe", std::process::id()));
        std::fs::copy(&me, &copy).unwrap();

        let linked = is_the_image(&link.to_string_lossy());
        let copied = is_the_image(&copy.to_string_lossy());
        let _ = std::fs::remove_file(&link);
        let _ = std::fs::remove_file(&copy);
        assert_eq!(linked, Ok(true), "a hardlink is the same file");
        assert_eq!(copied, Ok(false), "a copy is a different file, however alike");
        assert!(is_the_image(&dir.join("no-such-file.exe").to_string_lossy()).is_err());
    }

    #[test]
    fn directories_compare_the_way_windows_means_it() {
        assert!(same_dir(r"C:\T\bin", "c:/t/BIN"));
        assert!(!same_dir(r"C:\T\bin", r"C:\T\lib"));
        // Not a prefix match: `bin` and `bin2` are different directories, and
        // accepting the second would let a tool look for its headers elsewhere.
        assert!(!same_dir(r"C:\T\bin", r"C:\T\bin2"));
    }
}
