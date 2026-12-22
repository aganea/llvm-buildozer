//! Streamed jobs: a job reads and writes its client's own standard handles.
//!
//! `buildozer serve` hands a worker the three standard handles of the process that
//! asked for the job, duplicated into the worker, and the job must use them exactly
//! as a cold child would use the ones it inherited: reads of stdin and writes to
//! stdout and stderr go straight to them, byte for byte and as they happen, and
//! every copy the worker holds is closed when the job ends, so a reader of the
//! client's pipe sees end-of-file when it would have cold.
//!
//! # Where a handle for a standard stream comes from
//!
//! The worker's own handles could be translated into the job's at every import that
//! can take a handle — `ReadFile`, `WriteFile`, `GetFileType`, `GetConsoleMode`,
//! `SetFilePointerEx` and so on, two dozen of them plus the closing paths,
//! `GetProcAddress` for what LLVM and the CRT resolve at run time, and a refusal for
//! any import nobody had classified. That would work, but its completeness would
//! rest on a list. This module instead replaces the handle at
//! the **two places a standard stream's handle is read from**, so every API sees
//! the job's real handle and nothing needs translating:
//!
//! * **The PEB's process parameters**, which is all `GetStdHandle` reads. Set with
//!   `SetStdHandle`, this DLL's own import.
//! * **The CRT's lowio table**, `__pioinfo[0]` entries 0 to 2, which is where every
//!   CRT function that takes a file descriptor looks the handle up, on every call
//!   (`_get_osfhandle`, `_write`, `_read`, `_isatty`, `_lseeki64`, `_commit`,
//!   `_fstat`, `_setmode`; checked in the UCRT sources, `ucrt\lowio`). LLVM reaches
//!   the standard streams through file descriptors (`raw_fd_ostream(1)`,
//!   `_get_osfhandle` in `Process.inc` and `Program.inc`) or through
//!   `GetStdHandle`, so between them these two are every source it has.
//!
//! Each entry's `osfile` flags are rebuilt for the job as the CRT's own
//! `initialize_stdio_handles_nolock` builds them at startup — `FOPEN | FTEXT`, plus
//! `FDEV` for a character device or `FPIPE` for a pipe — so `_isatty`, `_lseek` and
//! the pipe read path behave as they would in a cold child given these handles.
//!
//! What this cannot see is a copy of a standard handle **cached before `main`**, by
//! a static constructor; everything after that runs inside the job and reads the
//! two sources fresh. Such a copy would still name the worker's
//! own output pipe, so a stray write lands in the worker's log rather than in some
//! other job's output, and a stray read sees an empty pipe at end-of-file.
//!
//! # The environment, both of them
//!
//! A job's environment replaces the worker's for the call in both places a process
//! keeps one: the Win32 block (`SetEnvironmentStringsW`), which `GetEnvironmentVariableW`
//! and so `Process::GetEnv` read; and the CRT's narrow `environ`, which `getenv`
//! reads and which the static CRT built once at startup from the block. The CRT
//! keeps that array in two slots, `__dcrt_initial_narrow_environment` and
//! `_environ_table` (UCRT `environment_initialization.cpp`), both holding the `envp`
//! the CRT passed to `main`; they are found by value in the image's writable
//! sections and pointed at an array built for the job, which is also passed to
//! `main` as its `envp`. Because both slots move together, `_putenv` still sees "the
//! initial environment" and copies before modifying, as it does cold. The reset puts
//! both slots back (they are in `.data`); [`end`] does so as well, first.
//!
//! # C-stdio output still buffered when `main` returns
//!
//! LLVM's own streams are flushed by `~InitLLVM`, inside `main`. A C `FILE`'s buffer
//! is flushed by `exit`, which a warm `main` never reaches, and the reset would then
//! throw the buffer away. Only `stdout` can hold bytes at that point (UCRT buffers
//! `stderr` per call, and buffers `stdout` only when it is not a terminal), so
//! [`end`] finds `_iob[1]` and writes out what it holds the way `_write` would,
//! LF to CR-LF included when the descriptor is in text mode.

use core::ffi::c_void;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Mutex;

use buildozer_common::StdioSupport;
use windows_sys::Win32::Foundation::{
    CloseHandle, SetHandleInformation, HANDLE, HANDLE_FLAG_INHERIT,
};
use windows_sys::Win32::Globalization::{WideCharToMultiByte, CP_ACP};
use windows_sys::Win32::Storage::FileSystem::{
    GetFileType, WriteFile, FILE_TYPE_CHAR, FILE_TYPE_DISK, FILE_TYPE_PIPE,
};
use windows_sys::Win32::System::Console::{
    GetStdHandle, SetStdHandle, STD_ERROR_HANDLE, STD_HANDLE, STD_INPUT_HANDLE,
    STD_OUTPUT_HANDLE,
};
use windows_sys::Win32::System::Environment::{
    FreeEnvironmentStringsW, GetEnvironmentStringsW, SetEnvironmentStringsW,
};
use windows_sys::Win32::System::Memory::{
    VirtualQuery, MEMORY_BASIC_INFORMATION, MEM_COMMIT, PAGE_GUARD, PAGE_NOACCESS,
};

use crate::image;

const STD_IDS: [STD_HANDLE; 3] = [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE];

/// The worker's own standard handles, read in `DllMain`. Kept open for the worker's
/// whole life, so their values are never given to anything else.
static ORIG: [AtomicUsize; 3] = [AtomicUsize::new(0), AtomicUsize::new(0), AtomicUsize::new(0)];

/// Read the worker's own standard handles. Call from `DllMain`.
pub fn observe() {
    for (i, id) in STD_IDS.iter().enumerate() {
        ORIG[i].store(unsafe { GetStdHandle(*id) } as usize, Ordering::SeqCst);
    }
}

/// Where the bootstrap's own log goes: the worker's stderr as the host gave it,
/// whatever a job has made the PEB say.
pub fn log_handle() -> HANDLE {
    match ORIG[2].load(Ordering::Relaxed) {
        0 => unsafe { GetStdHandle(STD_ERROR_HANDLE) },
        h => h as HANDLE,
    }
}

// ---------------------------------------------------------------------------
// The CRT's state, found once per worker
// ---------------------------------------------------------------------------

/// `sizeof(__crt_lowio_handle_data)` on x64, and the offsets used in it: a 40-byte
/// `CRITICAL_SECTION`, then `osfhnd`, `startpos`, `osfile`, `textmode`. The stride
/// is confirmed at run time by finding all three standard handles at it.
const LOWIO_STRIDE: usize = 0x48;
const LOWIO_OSFHND: usize = 0x28;
const LOWIO_OSFILE: usize = 0x38;
const LOWIO_TEXTMODE: usize = 0x39;
/// The part of an entry after the lock, saved and restored whole.
const LOWIO_STATE: core::ops::Range<usize> = 0x28..0x48;

const FOPEN: u8 = 0x01;
const FPIPE: u8 = 0x08;
const FDEV: u8 = 0x40;
const FTEXT: u8 = 0x80;

/// `sizeof(__crt_stdio_stream_data)` on x64 and its fields: `_ptr`, `_base`, `_cnt`,
/// `_flags`, `_file`, `_charbuf`, `_bufsiz`.
const IOB_STRIDE: usize = 88;
const IOB_PTR: usize = 0;
const IOB_BASE: usize = 8;
const IOB_CNT: usize = 16;
const IOB_FLAGS: usize = 20;
const IOB_FILE: usize = 24;
const IOB_BUFSIZ: usize = 32;
const IOREAD: i32 = 0x0001;
const IOWRITE: i32 = 0x0002;
const IOBUFFER_CRT: i32 = 0x0040;
const IOBUFFER_USER: i32 = 0x0080;
const IOALLOCATED: i32 = 0x2000;

struct Crt {
    /// Address of lowio entry 0.
    lowio: usize,
    /// Entries 0 to 2 after the lock, as the worker had them.
    saved: [[u8; 0x20]; 3],
    /// Address of `_iob[0]`, when found.
    iob: Option<usize>,
    /// Writable-section slots that hold `envp`.
    env_slots: Vec<usize>,
    envp: usize,
}

static CRT: Mutex<Option<Crt>> = Mutex::new(None);
static SUPPORT: Mutex<Option<StdioSupport>> = Mutex::new(None);

/// Find the CRT state streamed jobs need, and say whether they can run.
///
/// Called once from the serve loop, before the snapshot, with the
/// `envp` the CRT passed to `main`. Also makes the worker's own standard handles
/// non-inheritable, so a child a job starts cannot hold the host's pipe open.
pub fn install(envp: usize) -> StdioSupport {
    let orig = [0, 1, 2].map(|i| ORIG[i].load(Ordering::SeqCst));
    for h in orig {
        if h != 0 {
            unsafe { SetHandleInformation(h as HANDLE, HANDLE_FLAG_INHERIT, 0) };
        }
    }

    let mut s = StdioSupport::default();
    let ranges = writable_ranges();
    let lowio = unsafe { find_lowio(&ranges, orig) };
    let iob = unsafe { find_iob(&ranges) };
    let env_slots = unsafe { find_value(&ranges, envp) };
    let atexit = crate::terminators::install();
    s.atexit = atexit.is_ok();
    s.lowio = lowio.is_ok();
    s.iob = iob.is_ok();
    s.env_slots = env_slots.len() as u32;

    let why = match (&lowio, env_slots.len()) {
        _ if !crate::handles::watching() => {
            Some("CloseHandle/DuplicateHandle are not hooked, so the job's handles cannot be closed exactly once".to_string())
        }
        (Err(e), _) => Some(e.clone()),
        // Exactly the two of the module docs, or nothing is known. One alone is not
        // half of it: a static constructor that called `_putenv` before `main` has
        // reallocated one of the two, and repointing only the other would leave
        // `getenv` reading the worker's launch environment, silently.
        (_, n) if n != 2 => Some(format!(
            "{n} writable slot(s) hold the CRT's envp where the static UCRT has 2 (_environ_table and the \
             initial narrow environment), so getenv cannot be given a job's environment for certain"
        )),
        _ if atexit.is_err() => Some(format!(
            "{}, so destructors a job registers (fouts()'s flush among them) would not run",
            atexit.as_ref().unwrap_err()
        )),
        _ if iob.is_err() => Some(format!(
            "the CRT's _iob was not found ({}), so C-stdio stdout left buffered at main's return could be lost",
            iob.as_ref().unwrap_err()
        )),
        _ => None,
    };
    match why {
        Some(w) => {
            s.why = w;
        }
        None => {
            let lowio = lowio.unwrap();
            let mut saved = [[0u8; 0x20]; 3];
            for (fd, slot) in saved.iter_mut().enumerate() {
                let at = lowio + fd * LOWIO_STRIDE + LOWIO_STATE.start;
                unsafe { core::ptr::copy_nonoverlapping(at as *const u8, slot.as_mut_ptr(), 0x20) };
            }
            *lock(&CRT) = Some(Crt { lowio, saved, iob: iob.ok(), env_slots, envp });
            s.ok = true;
        }
    }
    *lock(&SUPPORT) = Some(s.clone());
    s
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Committed, readable stretches of the image's writable sections, adjacent regions
/// of the same section merged.
///
/// `VirtualQuery` splits a section into regions wherever the protection changes, and
/// in an image's data that happens at every page a write has already turned from
/// copy-on-write into read-write. A structure the scans look for can straddle such a
/// page boundary: in one build of lld, `_iob[0]` starts 16 bytes before one, so a scan
/// region by region would never see all three `FILE`s and would refuse the image.
///
/// Never across sections, though adjacent ones touch: no structure the scans look for
/// spans two sections, and a window that straddles them is a match of unrelated data.
pub(crate) fn writable_ranges() -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let base = image::base();
    let Some(nt) = (unsafe { image::nt_headers(base) }) else {
        return out;
    };
    unsafe {
        image::for_each_section(base, nt, |s| {
            if !s.is_writable() {
                return;
            }
            let (start, end) = (s.addr as usize, s.addr as usize + s.size);
            // This section's ranges start here; nothing before it is joined to.
            let first = out.len();
            let mut cur = start;
            while cur < end {
                let mut mbi: MEMORY_BASIC_INFORMATION = core::mem::zeroed();
                let size = core::mem::size_of::<MEMORY_BASIC_INFORMATION>();
                if VirtualQuery(cur as *const c_void, &mut mbi, size) != size {
                    break;
                }
                let next = (mbi.BaseAddress as usize + mbi.RegionSize).min(end);
                // Before recording anything: a bogus `next` below `cur` would otherwise
                // be joined to the last range and shrink it.
                if next <= cur {
                    break;
                }
                let p = mbi.Protect;
                if mbi.State == MEM_COMMIT && p != 0 && p & (PAGE_NOACCESS | PAGE_GUARD) == 0 {
                    push_range(&mut out, first, cur, next);
                }
                cur = next;
            }
        });
    }
    out
}

/// Add `[start, end)`, joined to the last range when it starts where that one ends
/// and is one of the current section's, `out[first..]`.
fn push_range(out: &mut Vec<(usize, usize)>, first: usize, start: usize, end: usize) {
    let len = out.len();
    match out.last_mut() {
        Some(last) if len > first && last.1 == start => last.1 = end,
        _ => out.push((start, end)),
    }
}

/// `__pioinfo`: 128 pointers of which only the first is set before `main` (64
/// descriptors per array), pointing at entries whose `osfhnd` are the worker's three
/// standard handles at [`LOWIO_STRIDE`].
unsafe fn find_lowio(ranges: &[(usize, usize)], orig: [usize; 3]) -> Result<usize, String> {
    if orig.iter().any(|&h| h == 0 || h == usize::MAX)
        || orig[0] == orig[1]
        || orig[1] == orig[2]
        || orig[0] == orig[2]
    {
        return Err("the worker's standard handles are not three distinct handles".into());
    }
    let mut found = Vec::new();
    for &(start, end) in ranges {
        let mut a = (start + 7) & !7;
        while a + 128 * 8 <= end {
            let v = unsafe { *(a as *const usize) };
            if v != 0 && v % 8 == 0 && unsafe { *((a + 8) as *const usize) } == 0 {
                let rest_null = (2..128).all(|k| unsafe { *((a + k * 8) as *const usize) } == 0);
                if rest_null
                    && crate::mainargs::readable(v, 3 * LOWIO_STRIDE)
                    && (0..3).all(|fd| unsafe {
                        *((v + fd * LOWIO_STRIDE + LOWIO_OSFHND) as *const usize) == orig[fd]
                    })
                {
                    found.push(v);
                }
            }
            a += 8;
        }
    }
    match found.len() {
        1 => Ok(found[0]),
        0 => Err("the CRT's lowio table (__pioinfo) was not found".into()),
        n => Err(format!("{n} candidates for the CRT's lowio table (__pioinfo)")),
    }
}

/// `_iob[3]`: three `FILE`s whose `_file` are 0, 1 and 2, allocated, the first open
/// for reading and the others for writing.
unsafe fn find_iob(ranges: &[(usize, usize)]) -> Result<usize, String> {
    let rd = |a: usize| unsafe { *(a as *const i32) };
    let mut found = Vec::new();
    // Places where only the descriptors match, for the refusal's message.
    let mut layout = Vec::new();
    for &(start, end) in ranges {
        let mut a = (start + 7) & !7;
        while a + 3 * IOB_STRIDE <= end {
            if (0..3).all(|fd| rd(a + fd * IOB_STRIDE + IOB_FILE) == fd as i32) {
                let flags = [0, 1, 2].map(|fd| rd(a + fd * IOB_STRIDE + IOB_FLAGS));
                let ok = (0..3).all(|fd| {
                    let mode = if fd == 0 { IOREAD } else { IOWRITE };
                    flags[fd] & IOALLOCATED != 0 && flags[fd] & mode != 0
                });
                if ok {
                    found.push(a);
                }
                layout.push((a, flags));
            }
            a += 8;
        }
    }
    if found.len() == 1 {
        return Ok(found[0]);
    }
    // From the image base when the place is in the image, as it is when the ranges are
    // the image's sections; otherwise the address itself, since `ranges` can be any
    // memory (the tests' are heap buffers, below the image).
    let base = image::base() as usize;
    let some: Vec<String> = layout
        .iter()
        .take(4)
        .map(|&(a, f)| {
            let at = a.checked_sub(base).map_or(format!("{a:#x}"), |off| format!("+{off:#x}"));
            format!("{at} flags {:#x}/{:#x}/{:#x}", f[0], f[1], f[2])
        })
        .collect();
    Err(format!(
        "{} candidates with the expected flags, {} with descriptors 0/1/2 at the stride{}{}",
        found.len(),
        layout.len(),
        if some.is_empty() { "" } else { ": " },
        some.join(", ")
    ))
}

/// Every 8-aligned slot holding `value`.
unsafe fn find_value(ranges: &[(usize, usize)], value: usize) -> Vec<usize> {
    let mut found = Vec::new();
    if value == 0 {
        return found;
    }
    for &(start, end) in ranges {
        let mut a = (start + 7) & !7;
        while a + 8 <= end {
            if unsafe { *(a as *const usize) } == value {
                found.push(a);
            }
            a += 8;
        }
    }
    found
}

// ---------------------------------------------------------------------------
// The job's handles
// ---------------------------------------------------------------------------

/// Whether a streamed job is in flight, so the hooks below have work to do.
static ACTIVE: AtomicBool = AtomicBool::new(false);
/// Handles in this process that refer to the job's standard streams: the three it
/// was given, and duplicates the job made of them. Closed at the end of the job
/// unless the job closed them itself. A fixed table, because the hooks that keep it
/// must not allocate.
const SET_CAP: usize = 64;
static SET: [AtomicUsize; SET_CAP] = [const { AtomicUsize::new(0) }; SET_CAP];
/// A duplicate that did not fit in [`SET`]: the worker cannot close it, so it is
/// retired, and its exit closes it.
static OVERFLOW: AtomicBool = AtomicBool::new(false);

fn insert(h: usize) {
    if h == 0 {
        return;
    }
    for s in &SET {
        if s.compare_exchange(0, h, Ordering::SeqCst, Ordering::SeqCst).is_ok() {
            return;
        }
    }
    OVERFLOW.store(true, Ordering::SeqCst);
}

fn contains(h: usize) -> bool {
    h != 0 && SET.iter().any(|s| s.load(Ordering::SeqCst) == h)
}

fn remove(h: usize) -> bool {
    h != 0 && SET.iter().any(|s| s.compare_exchange(h, 0, Ordering::SeqCst, Ordering::SeqCst).is_ok())
}

/// From the `CloseHandle` hook, before the close: the job closed one of its
/// standard handles (`_close(1)`, `fclose(stdout)`), so it must not be closed again.
pub fn on_close(h: HANDLE) {
    if ACTIVE.load(Ordering::Relaxed) {
        remove(h as usize);
    }
}

/// From the `DuplicateHandle` hook, before the call: a source closed by
/// `DUPLICATE_CLOSE_SOURCE` is the job's doing, like [`on_close`].
pub fn on_duplicate_closing_source(h: HANDLE) {
    if ACTIVE.load(Ordering::Relaxed) {
        remove(h as usize);
    }
}

/// From the `DuplicateHandle` hook, before the call: whether the source is one of
/// the job's handles.
pub fn is_job_handle(h: HANDLE) -> bool {
    ACTIVE.load(Ordering::Relaxed) && contains(h as usize)
}

/// From the `DuplicateHandle` hook, after a successful call into this process that
/// copied a job handle ([`is_job_handle`]): the copy (`_dup(1)`) refers to the
/// client's stream and has to be closed by the end of the job too, or the client's
/// reader never sees end-of-file.
pub fn on_duplicated(target: HANDLE) {
    if ACTIVE.load(Ordering::Relaxed) {
        insert(target as usize);
    }
}

// ---------------------------------------------------------------------------
// One job
// ---------------------------------------------------------------------------

/// What [`begin`] set up and [`end`] has to take down.
pub struct Job {
    handles: [usize; 3],
    /// The worker's own Win32 environment block, to put back.
    saved_block: Vec<u16>,
    /// The job's narrow environment: the strings and the NULL-terminated array of
    /// pointers to them that `environ` and `envp` point at.
    _strings: Vec<Vec<u8>>,
    array: Vec<*const u8>,
}

impl Job {
    /// What `main` gets as `envp`.
    pub fn envp(&self) -> *const u8 {
        self.array.as_ptr() as *const u8
    }
}

/// Close handles the worker was given for a job that will not run.
pub fn discard(handles: [u64; 3]) {
    for h in handles {
        if h != 0 {
            unsafe { CloseHandle(h as HANDLE) };
        }
    }
}

/// `FILE_DEVICE_*` of a character-device handle, from the I/O manager.
pub(crate) fn device_type(h: HANDLE) -> Option<u32> {
    #[repr(C)]
    struct IoStatusBlock {
        status: isize,
        information: usize,
    }
    #[repr(C)]
    struct FsDevice {
        device_type: u32,
        characteristics: u32,
    }
    #[link(name = "ntdll")]
    extern "system" {
        fn NtQueryVolumeInformationFile(
            file: HANDLE,
            iosb: *mut IoStatusBlock,
            info: *mut c_void,
            len: u32,
            class: u32,
        ) -> i32;
    }
    const FILE_FS_DEVICE_INFORMATION: u32 = 4;
    let mut iosb = IoStatusBlock { status: 0, information: 0 };
    let mut info = FsDevice { device_type: 0, characteristics: 0 };
    let st = unsafe {
        NtQueryVolumeInformationFile(
            h,
            &mut iosb,
            &mut info as *mut FsDevice as *mut c_void,
            core::mem::size_of::<FsDevice>() as u32,
            FILE_FS_DEVICE_INFORMATION,
        )
    };
    (st >= 0).then_some(info.device_type)
}

/// Why a handle cannot be a streamed job's standard stream, if it cannot.
///
/// A console is the one refusal: `raw_fd_ostream` would write to it with
/// `WriteConsoleW`, which needs the console to be this process's own. The null
/// device is a character device too and is fine, as it is cold.
fn unusable(h: usize, which: &str) -> Option<String> {
    const FILE_DEVICE_NULL: u32 = 0x15;
    let ty = unsafe { GetFileType(h as HANDLE) };
    match ty {
        FILE_TYPE_DISK | FILE_TYPE_PIPE => None,
        FILE_TYPE_CHAR => match device_type(h as HANDLE) {
            Some(FILE_DEVICE_NULL) => None,
            Some(d) => Some(format!("the job's {which} is a character device of type {d:#x} (a console?)")),
            None => Some(format!("the job's {which} is a character device that cannot be identified")),
        },
        _ => Some(format!("the job's {which} is not a file, pipe or the null device (type {ty})")),
    }
}

/// Point the process at the job's handles and environment.
///
/// On `Err` nothing was changed and the caller still owns `handles` (see
/// [`discard`]); on `Ok` they are the job's until [`end`].
pub fn begin(handles: [u64; 3], env: &[String]) -> Result<Job, String> {
    let guard = lock(&CRT);
    let Some(crt) = guard.as_ref() else {
        let why = lock(&SUPPORT).as_ref().map(|s| s.why.clone()).unwrap_or_default();
        return Err(format!("this worker cannot run streamed jobs: {why}"));
    };
    let h = handles.map(|v| v as usize);
    for (v, which) in h.iter().zip(["stdin", "stdout", "stderr"]) {
        if let Some(why) = unusable(*v, which) {
            return Err(why);
        }
    }

    // The environment first: it is the only step that can fail.
    let saved_block = current_block().ok_or("GetEnvironmentStringsW failed")?;
    let mut wide: Vec<u16> = Vec::new();
    let mut strings: Vec<Vec<u8>> = Vec::with_capacity(env.len());
    for e in env {
        if e.contains('\0') || !e.chars().skip(1).any(|c| c == '=') {
            return Err(format!("environment entry {e:?} is not NAME=value"));
        }
        let w: Vec<u16> = e.encode_utf16().collect();
        wide.extend_from_slice(&w);
        wide.push(0);
        // The CRT's narrow environment leaves out the `=C:=C:\dir` entries.
        if !e.starts_with('=') {
            strings.push(narrow(&w));
        }
    }
    wide.push(0);
    if wide.len() == 1 {
        wide.push(0);
    }
    if unsafe { SetEnvironmentStringsW(wide.as_ptr()) } == 0 {
        return Err("SetEnvironmentStringsW refused the job's environment".into());
    }
    let mut array: Vec<*const u8> = strings.iter().map(|s| s.as_ptr()).collect();
    array.push(core::ptr::null());
    for &slot in &crt.env_slots {
        unsafe { *(slot as *mut usize) = array.as_ptr() as usize };
    }

    for (s, v) in SET.iter().zip(h) {
        s.store(v, Ordering::SeqCst);
    }
    for s in &SET[3..] {
        s.store(0, Ordering::SeqCst);
    }
    OVERFLOW.store(false, Ordering::SeqCst);
    ACTIVE.store(true, Ordering::SeqCst);

    for fd in 0..3 {
        unsafe { SetStdHandle(STD_IDS[fd], h[fd] as HANDLE) };
        let entry = crt.lowio + fd * LOWIO_STRIDE;
        let kind = match unsafe { GetFileType(h[fd] as HANDLE) } {
            FILE_TYPE_CHAR => FDEV,
            FILE_TYPE_PIPE => FPIPE,
            _ => 0,
        };
        unsafe {
            core::ptr::copy_nonoverlapping(
                crt.saved[fd].as_ptr(),
                (entry + LOWIO_STATE.start) as *mut u8,
                0x20,
            );
            *((entry + LOWIO_OSFHND) as *mut usize) = h[fd];
            *((entry + LOWIO_OSFILE) as *mut u8) = FOPEN | FTEXT | kind;
        }
    }
    Ok(Job { handles: h, saved_block, _strings: strings, array })
}

/// What [`end`] found.
pub struct Ended {
    /// Job-stdio handles the worker closed.
    pub closed: u32,
    /// Set when the worker cannot be reused: something it could not close.
    pub retire: Option<String>,
}

/// Put the worker back: write out C-stdio `stdout` (unless `flush` is false: a job
/// that ended through `TerminateProcess`, which a cold process ends without the C
/// runtime's teardown, [`crate::exits`]), restore the standard handles, the lowio
/// entries and the environment, and close every handle on the job's streams that
/// the job left open.
pub fn end(job: Job, flush: bool) -> Ended {
    let guard = lock(&CRT);
    let crt = guard.as_ref().expect("a streamed job ran without the CRT state");
    if flush {
        unsafe { flush_c_stdout(crt) };
    }

    let orig = [0, 1, 2].map(|i| ORIG[i].load(Ordering::SeqCst));
    for fd in 0..3 {
        unsafe { SetStdHandle(STD_IDS[fd], orig[fd] as HANDLE) };
        let entry = crt.lowio + fd * LOWIO_STRIDE;
        unsafe {
            core::ptr::copy_nonoverlapping(
                crt.saved[fd].as_ptr(),
                (entry + LOWIO_STATE.start) as *mut u8,
                0x20,
            )
        };
    }
    for &slot in &crt.env_slots {
        unsafe { *(slot as *mut usize) = crt.envp };
    }
    unsafe { SetEnvironmentStringsW(job.saved_block.as_ptr()) };

    ACTIVE.store(false, Ordering::SeqCst);
    let mut closed = 0;
    for s in &SET {
        let h = s.swap(0, Ordering::SeqCst);
        if h != 0 {
            crate::handles::forget_handle(h as HANDLE);
            if unsafe { CloseHandle(h as HANDLE) } != 0 {
                closed += 1;
            }
        }
    }
    let _ = job.handles;
    let retire = OVERFLOW.swap(false, Ordering::SeqCst).then(|| {
        format!("the job made more than {SET_CAP} copies of its standard handles; the rest close with the worker")
    });
    Ended { closed, retire }
}

/// Close every handle of the job's streams now, because the job is ending the
/// process (`exit`, `_exit` or a crash) and the worker will not get to [`end`].
///
/// Without this the client's reader sees end-of-file only when the worker process
/// is gone, and tearing down a process takes milliseconds after its exit has been
/// reported. By the time containment calls this, the CRT's `exit` has already
/// flushed C stdio and run the `atexit` table, exactly as cold. Nothing here takes
/// a lock: it may run in an exception filter.
pub fn close_for_exit() -> usize {
    if !ACTIVE.swap(false, Ordering::SeqCst) {
        return 0;
    }
    let mut closed = 0;
    for s in &SET {
        let h = s.swap(0, Ordering::SeqCst);
        if h != 0 && unsafe { CloseHandle(h as HANDLE) } != 0 {
            closed += 1;
        }
    }
    closed
}

/// The current Win32 environment block, double-NUL terminated.
fn current_block() -> Option<Vec<u16>> {
    let p = unsafe { GetEnvironmentStringsW() };
    if p.is_null() {
        return None;
    }
    let mut n = 0usize;
    unsafe {
        while !(*p.add(n) == 0 && *p.add(n + 1) == 0) {
            n += 1;
        }
    }
    let block = unsafe { core::slice::from_raw_parts(p, n + 2) }.to_vec();
    unsafe { FreeEnvironmentStringsW(p) };
    Some(block)
}

/// UTF-16 to the process code page, NUL-terminated, as the CRT converts its
/// environment.
fn narrow(w: &[u16]) -> Vec<u8> {
    let len = w.len() as i32;
    let need = unsafe {
        WideCharToMultiByte(CP_ACP, 0, w.as_ptr(), len, core::ptr::null_mut(), 0, core::ptr::null(), core::ptr::null_mut())
    };
    let mut out = vec![0u8; need.max(0) as usize + 1];
    unsafe {
        WideCharToMultiByte(CP_ACP, 0, w.as_ptr(), len, out.as_mut_ptr(), need, core::ptr::null(), core::ptr::null_mut())
    };
    out
}

/// Write out what C-stdio `stdout` holds, as `fflush` would, and mark it empty.
unsafe fn flush_c_stdout(crt: &Crt) {
    let Some(iob) = crt.iob else { return };
    let Some((h, bytes)) = (unsafe { take_c_stdout(crt.lowio, iob) }) else { return };
    let mut off = 0;
    while off < bytes.len() {
        let mut n = 0u32;
        let ok = unsafe {
            WriteFile(h as HANDLE, bytes[off..].as_ptr(), (bytes.len() - off) as u32, &mut n, core::ptr::null_mut())
        };
        if ok == 0 || n == 0 {
            break;
        }
        off += n as usize;
    }
}

/// Take what C-stdio `stdout` holds and has not written, and mark the stream empty:
/// the handle its descriptor names in the lowio table at `lowio`, and the bytes as
/// `_write` would send them there, LF to CR-LF included when the descriptor is in
/// text mode. `None` when there is nothing, or nothing that can be trusted.
///
/// # Safety
///
/// `lowio` and `iob` must be the CRT's lowio entry 0 and `_iob[0]`, and nothing else
/// may be writing `stdout`.
unsafe fn take_c_stdout(lowio: usize, iob: usize) -> Option<(usize, Vec<u8>)> {
    let f = iob + IOB_STRIDE; // _iob[1]
    let rd32 = |a: usize| unsafe { *(a as *const i32) };
    let flags = rd32(f + IOB_FLAGS);
    if flags & IOWRITE == 0 || flags & (IOBUFFER_CRT | IOBUFFER_USER) == 0 {
        return None;
    }
    let ptr = unsafe { *((f + IOB_PTR) as *const usize) };
    let base = unsafe { *((f + IOB_BASE) as *const usize) };
    let bufsiz = rd32(f + IOB_BUFSIZ).max(0) as usize;
    if base == 0 || ptr <= base || ptr - base > bufsiz {
        return None;
    }
    let pending = unsafe { core::slice::from_raw_parts(base as *const u8, ptr - base) };
    let fd = rd32(f + IOB_FILE);
    if !(0..3).contains(&fd) {
        return None;
    }
    let entry = lowio + fd as usize * LOWIO_STRIDE;
    let h = unsafe { *((entry + LOWIO_OSFHND) as *const usize) };
    let osfile = unsafe { *((entry + LOWIO_OSFILE) as *const u8) };
    let textmode = unsafe { *((entry + LOWIO_TEXTMODE) as *const u8) };
    if osfile & FOPEN == 0 || h == 0 || h == usize::MAX {
        return None;
    }
    let bytes = if osfile & FTEXT != 0 && textmode == 0 {
        let mut v = Vec::with_capacity(pending.len() + pending.len() / 16);
        for &b in pending {
            if b == b'\n' {
                v.push(b'\r');
            }
            v.push(b);
        }
        v
    } else {
        if osfile & FTEXT != 0 {
            log!(s "C-stdio stdout is in a Unicode text mode; its buffered bytes are written untranslated");
        }
        pending.to_vec()
    };
    unsafe {
        *((f + IOB_PTR) as *mut usize) = base;
        *((f + IOB_CNT) as *mut i32) = 0;
    }
    Some((h, bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_job_handle_set_tracks_closes_and_duplicates() {
        for s in &SET {
            s.store(0, Ordering::SeqCst);
        }
        ACTIVE.store(true, Ordering::SeqCst);
        insert(0x100);
        insert(0x104);
        assert!(is_job_handle(0x104 as HANDLE) && !is_job_handle(0x999 as HANDLE));
        on_duplicated(0x200 as HANDLE);
        assert!(contains(0x200));
        on_close(0x100 as HANDLE);
        on_duplicate_closing_source(0x104 as HANDLE);
        assert!(!contains(0x100) && !contains(0x104) && contains(0x200));
        ACTIVE.store(false, Ordering::SeqCst);
        on_close(0x200 as HANDLE); // outside a job: ignored
        assert!(contains(0x200));
        remove(0x200);
    }

    #[test]
    fn a_value_is_found_only_at_aligned_slots() {
        let words: Vec<usize> = vec![1, 0xABCD, 7, 0xABCD, 9];
        let start = words.as_ptr() as usize;
        let ranges = [(start, start + words.len() * 8)];
        let found = unsafe { find_value(&ranges, 0xABCD) };
        assert_eq!(found, vec![start + 8, start + 24]);
    }

    #[test]
    fn the_iob_signature_needs_all_three_streams() {
        let mut buf = vec![0u8; IOB_STRIDE * 4 + 8];
        let at = (buf.as_ptr() as usize + 7) & !7;
        let off = at - buf.as_ptr() as usize;
        let put = |b: &mut Vec<u8>, fd: usize, flags: i32| {
            let f = off + fd * IOB_STRIDE;
            b[f + IOB_FLAGS..f + IOB_FLAGS + 4].copy_from_slice(&flags.to_le_bytes());
            b[f + IOB_FILE..f + IOB_FILE + 4].copy_from_slice(&(fd as i32).to_le_bytes());
        };
        put(&mut buf, 0, IOALLOCATED | IOREAD);
        put(&mut buf, 1, IOALLOCATED | IOWRITE);
        let ranges = [(buf.as_ptr() as usize, buf.as_ptr() as usize + buf.len())];
        assert!(unsafe { find_iob(&ranges) }.is_err());
        put(&mut buf, 2, IOALLOCATED | IOWRITE);
        assert_eq!(unsafe { find_iob(&ranges) }, Ok(at));
    }

    #[test]
    fn an_iob_across_a_region_boundary_is_found_once_the_regions_are_joined() {
        // As in one build of lld: _iob[0] starts 16 bytes before a page boundary at
        // which VirtualQuery splits the section into two regions.
        let mut buf = vec![0u8; 4096 + IOB_STRIDE * 4];
        let at = ((buf.as_ptr() as usize + 7) & !7) + 512;
        let off = at - buf.as_ptr() as usize;
        for (fd, flags) in [(0, IOALLOCATED | IOREAD), (1, IOALLOCATED | IOWRITE), (2, IOALLOCATED | IOWRITE)] {
            let f = off + fd * IOB_STRIDE;
            buf[f + IOB_FLAGS..f + IOB_FLAGS + 4].copy_from_slice(&flags.to_le_bytes());
            buf[f + IOB_FILE..f + IOB_FILE + 4].copy_from_slice(&(fd as i32).to_le_bytes());
        }
        let (start, end, split) = (buf.as_ptr() as usize, buf.as_ptr() as usize + buf.len(), at + 16);
        let regions = [(start, split), (split, end)];
        assert!(unsafe { find_iob(&regions) }.is_err(), "region by region, it straddles");
        let mut joined = Vec::new();
        for (a, b) in regions {
            push_range(&mut joined, 0, a, b);
        }
        assert_eq!(joined, vec![(start, end)]);
        assert_eq!(unsafe { find_iob(&joined) }, Ok(at));
        // Ranges with a gap between them stay apart.
        let mut apart = Vec::new();
        push_range(&mut apart, 0, start, split);
        push_range(&mut apart, 0, split + 8, end);
        assert_eq!(apart.len(), 2);
    }

    #[test]
    fn adjacent_ranges_of_two_sections_stay_apart() {
        // Two writable sections back to back: the second one's walk starts at index 1
        // and must not grow the first section's range into itself.
        let mut out = Vec::new();
        push_range(&mut out, 0, 0x1000, 0x2000);
        push_range(&mut out, 0, 0x2000, 0x3000);
        let second = out.len();
        push_range(&mut out, second, 0x3000, 0x4000);
        push_range(&mut out, second, 0x4000, 0x5000);
        assert_eq!(out, vec![(0x1000, 0x3000), (0x3000, 0x5000)]);
    }

    #[test]
    fn a_descriptor_only_match_in_a_heap_buffer_is_reported_without_panicking() {
        // The refusal's message names where the near-misses are. These are below the
        // image, where an offset from its base would underflow.
        let mut buf = vec![0u8; IOB_STRIDE * 4 + 8];
        let at = (buf.as_ptr() as usize + 7) & !7;
        let off = at - buf.as_ptr() as usize;
        for fd in 0..3 {
            let f = off + fd * IOB_STRIDE;
            // Descriptors 0/1/2 at the stride, but none of them allocated.
            buf[f + IOB_FLAGS..f + IOB_FLAGS + 4].copy_from_slice(&(fd as i32).to_le_bytes());
            buf[f + IOB_FILE..f + IOB_FILE + 4].copy_from_slice(&(fd as i32).to_le_bytes());
        }
        let ranges = [(buf.as_ptr() as usize, buf.as_ptr() as usize + buf.len())];
        let e = unsafe { find_iob(&ranges) }.unwrap_err();
        assert!(e.contains("0 candidates with the expected flags, 1 with descriptors"), "{e}");
        assert!(e.contains("flags 0x0/0x1/0x2"), "{e}");
        let base = image::base() as usize;
        let place = at.checked_sub(base).map_or(format!("{at:#x}"), |o| format!("+{o:#x}"));
        assert!(e.contains(&place), "{e}");
    }

    #[test]
    fn three_standard_handles_must_be_three_different_ones() {
        // Nothing is scanned: the handles are refused before any range is read.
        for orig in [[0x10, 0x10, 0x20], [0x10, 0x20, 0x20], [0x10, 0x20, 0x10]] {
            let e = unsafe { find_lowio(&[], orig) }.unwrap_err();
            assert!(e.contains("not three distinct handles"), "{orig:x?}: {e}");
        }
        let e = unsafe { find_lowio(&[], [0x10, 0x20, 0x30]) }.unwrap_err();
        assert!(e.contains("was not found"), "{e}");
    }

    #[test]
    fn narrowing_keeps_ascii_and_terminates() {
        let w: Vec<u16> = "PATH=C:\\x".encode_utf16().collect();
        assert_eq!(narrow(&w), b"PATH=C:\\x\0");
    }

    #[test]
    fn a_pipe_and_the_null_device_are_usable_streams() {
        use std::os::windows::io::AsRawHandle;
        let nul = std::fs::File::open("NUL").unwrap();
        assert_eq!(unusable(nul.as_raw_handle() as usize, "stdin"), None);
        let tmp = std::env::temp_dir().join(format!("bz-stdio-{}.txt", std::process::id()));
        let f = std::fs::File::create(&tmp).unwrap();
        assert_eq!(unusable(f.as_raw_handle() as usize, "stdout"), None);
        drop(f);
        let _ = std::fs::remove_file(tmp);
    }

    /// `_iob` and the lowio table as the CRT lays them out, with `text` pending in
    /// `stdout`'s buffer and descriptor 1 open on `handle` with `osfile`.
    struct FakeCrt {
        iob: Vec<u64>,
        lowio: Vec<u64>,
        buffer: Vec<u8>,
    }

    impl FakeCrt {
        fn new(text: &[u8], handle: usize, osfile: u8) -> FakeCrt {
            let mut c = FakeCrt {
                iob: vec![0u64; 3 * IOB_STRIDE / 8],
                lowio: vec![0u64; 3 * LOWIO_STRIDE / 8],
                buffer: vec![0u8; 4096],
            };
            c.buffer[..text.len()].copy_from_slice(text);
            let base = c.buffer.as_ptr() as usize;
            let f = c.iob.as_ptr() as usize + IOB_STRIDE;
            let entry = c.lowio.as_ptr() as usize + LOWIO_STRIDE;
            unsafe {
                *((f + IOB_BASE) as *mut usize) = base;
                *((f + IOB_PTR) as *mut usize) = base + text.len();
                *((f + IOB_CNT) as *mut i32) = (4096 - text.len()) as i32;
                *((f + IOB_FLAGS) as *mut i32) = IOWRITE | IOBUFFER_CRT | IOALLOCATED;
                *((f + IOB_FILE) as *mut i32) = 1;
                *((f + IOB_BUFSIZ) as *mut i32) = 4096;
                *((entry + LOWIO_OSFHND) as *mut usize) = handle;
                *((entry + LOWIO_OSFILE) as *mut u8) = osfile;
            }
            c
        }

        fn take(&mut self) -> Option<(usize, Vec<u8>)> {
            unsafe { take_c_stdout(self.lowio.as_ptr() as usize, self.iob.as_ptr() as usize) }
        }
    }

    #[test]
    fn buffered_c_stdout_is_taken_once_as_write_would_send_it() {
        // Text mode: `_write` turns LF into CR-LF on the way out, so the flush does.
        let mut text = FakeCrt::new(b"one\ntwo", 0x1234, FOPEN | FTEXT | FPIPE);
        assert_eq!(text.take(), Some((0x1234, b"one\r\ntwo".to_vec())));
        assert_eq!(text.take(), None, "the stream is empty afterwards, as after fflush");
        let f = text.iob.as_ptr() as usize + IOB_STRIDE;
        assert_eq!(unsafe { *((f + IOB_PTR) as *const usize) }, text.buffer.as_ptr() as usize);

        // Binary mode (`_setmode(1, _O_BINARY)`): the bytes as they are.
        let mut binary = FakeCrt::new(b"one\ntwo", 0x1234, FOPEN | FPIPE);
        assert_eq!(binary.take(), Some((0x1234, b"one\ntwo".to_vec())));

        // Nothing pending, a descriptor that is closed, a pointer outside the buffer.
        assert_eq!(FakeCrt::new(b"", 0x1234, FOPEN | FTEXT).take(), None);
        assert_eq!(FakeCrt::new(b"lost", 0x1234, 0).take(), None);
        let mut wild = FakeCrt::new(b"x", 0x1234, FOPEN);
        let f = wild.iob.as_ptr() as usize + IOB_STRIDE;
        unsafe { *((f + IOB_PTR) as *mut usize) += 8192 };
        assert_eq!(wild.take(), None);
    }
}
