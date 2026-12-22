//! Handles a job opened and left open, closed by the reset.
//!
//! The reset restores memory and nothing else, so without this module a handle a job
//! opened and never closed would stay open for the rest of the worker's life — each
//! one holding a file open, for a worker meant to serve thousands of jobs.
//!
//! # What leaks, measured
//!
//! Measured by enumerating the process handle table after every reset
//! (`NtQueryInformationProcess(ProcessHandleInformation)`), naming each survivor's
//! object type (`NtQueryObject(ObjectTypeInformation)`) and attributing it to the
//! image import that returned it, with temporary hooks on every handle-creating
//! import of the images measured. One worker, resetting after every job:
//!
//! | jobs | creating import | object type | left open per job |
//! |---|---|---|---|
//! | compiles including two ~200 KB headers | `DuplicateHandle` | File | 2 |
//! | real LLVM compiles through the multicall driver's `clang-cl`, with a PCH | `DuplicateHandle` | File | 3 to 62, 27 on average |
//! | the same | `CreateFileW` | File | 0 to 11, 2 on average |
//! | `opt` on 120-420 KB inputs | — | — | 0 |
//! | `lld-link /threads:1`, `LLD_IN_TEST=1`, 270 KB objects | — | — | 0 |
//!
//! Both leaks are clang under `-disable-free`, which never destroys what a cold
//! process leaves for the kernel to clean up at exit:
//!
//! * **`DuplicateHandle`.** `mapped_file_region::init`
//!   ([Path.inc](../../llvm-project/llvm/lib/Support/Windows/Path.inc)) closes the
//!   section handle at once but keeps a duplicate of the *file* handle until the
//!   region is unmapped, so the file cannot be deleted under the view. LLVM maps every
//!   input of 16 KB or more, and a `MemoryBuffer` clang never frees is never unmapped.
//!   [`crate::heap`] unmaps the view at the reset; the duplicate stayed open.
//! * **`CreateFileW`.** `HeaderSearch` asks `FileManager` to open every header it
//!   finds (`OpenFile` defaults to true), and the `vfs::File` stays in the `FileEntry`
//!   until the contents are read (`FileManager::getBufferForFile` then calls
//!   `closeFile`). A header that is found and then skipped — an include guard, or a
//!   header the PCH already holds — is never read, so its handle is never closed. The
//!   survivors measured were STL and UCRT headers.
//!
//! `opt` and lld map their inputs too and close them: they free their buffers.
//!
//! Neither leak is created inside a system DLL: every handle still open after the
//! first job came from one of these two imports. System DLLs do open handles of their
//! own after the snapshot — ETW registrations, events, registry keys, an ALPC port,
//! about 25 — but once, during the first job, and they never grow. They are theirs,
//! and nothing here touches them.
//!
//! # What is tracked
//!
//! A handle is tracked when all of these hold:
//!
//! * the **image itself** obtained it, through its own `CreateFileW` or
//!   `DuplicateHandle` import (for `DuplicateHandle`, with this process as the target);
//! * the snapshot was **armed** when it did ([`arm`]);
//! * it names a **disk file or directory** (`GetFileType`) whose identity — volume
//!   serial number and 128-bit file ID, `FileIdInfo` — could be read right then.
//!
//! The identity is recorded with it. A tracked handle the image closes is forgotten
//! *before* the real close, so that the value, once free, can never be found in the
//! table on someone else's behalf. At the reset every handle still tracked is checked
//! and closed ([`close_job_handles`]).
//!
//! # Why closing them is sound
//!
//! After the reset, every writable section of the image, the serve thread's static-TLS
//! block and the allocator's pinned pool are back at the snapshot, and every region the
//! allocator was given since is released ([`crate::snapshot`],
//! [`crate::heap`]). The static C runtime's descriptor table lives in that memory, and
//! so does every `FileEntry`, `MemoryBuffer` and `mapped_file_region` of the job. So
//! no image code can still hold a handle value it obtained after the snapshot: the
//! memory that held it has been rewritten or handed back. Closing such a handle is what
//! the kernel does to it when a cold process exits, and the reset does it at the same
//! point a cold process's exit would: before the result is sent.
//!
//! What the restore does not put back is outside the image's memory: the PEB (standard
//! handles, current directory, environment) and other modules' state. Those are why the
//! standard handles and the current-directory handle are excluded below, and why the
//! table only ever holds what the image's own imports returned.
//!
//! # The reuse hazard
//!
//! Handle values are reused, promptly. If the image closes a tracked handle through a
//! path these hooks do not see, the value goes back on the process's free list and the
//! next open anywhere in the process — a system DLL, this worker's own machinery — can
//! be given it. Closing it at the reset would close a stranger's handle. So the table
//! is never trusted on its own; a handle is closed only when:
//!
//! 1. **It still names what was opened.** At the reset it must still be a disk file
//!    with the same volume serial number and file ID. An invalid value, a pipe, an
//!    event, a thread or another file fails, is **not closed**, and is counted
//!    (`unverified_handles`) and logged.
//! 2. **It was not reissued while tracked.** A value the image's hooks return while it
//!    is already in the table means the old handle was closed unseen and the value
//!    given out again; the old entry is dropped and counted the same way.
//! 3. **It is not a standard handle or the current directory.** A value that is the
//!    process's stdin, stdout or stderr right now, or the handle the PEB holds for the
//!    current directory, is never closed, whatever the table says.
//!
//! The residual, stated: two opens of the *same file* have the same identity. For a
//! wrong close, a stranger would have to receive exactly the value an unseen close
//! freed, open the same file the job had, and still hold it at the reset. This
//! worker's own handles are pipes, thread handles and the event objects of the OS; the
//! only files it opens are the image and a job's program, in [`crate::identity`],
//! closed again within the call and never during a job; and the one directory it holds,
//! the current directory, is rule 3.
//!
//! # Closing paths
//!
//! Covered, in the image's import table:
//!
//! * `CloseHandle`. The static C runtime's `_close` and `fclose` reach it through the
//!   same import, so a descriptor closed with either is seen.
//! * `DuplicateHandle` with `DUPLICATE_CLOSE_SOURCE` and the source in this process.
//!   The source is forgotten whatever the call returns: the documented contract is that
//!   it is closed regardless of the outcome.
//!
//! Not covered, each of which can only make a tracked value stale — the checks above
//! are what stands between a stale value and a wrong close:
//!
//! * `NtClose`. No image measured imports it (their `ntdll` imports are
//!   `NtQueryVolumeInformationFile` and `Rtl*`).
//! * `CloseHandle` reached through `GetProcAddress`, or called by another module on the
//!   image's behalf.
//! * A close the kernel refuses (`HANDLE_FLAG_PROTECT_FROM_CLOSE`). The entry is
//!   already forgotten, so that handle stays open, as an untracked one does.
//!
//! # What is never tracked
//!
//! * **The worker's own handles.** This DLL calls the API through its own imports,
//!   never through the image's table, so nothing it opens passes these hooks: the
//!   host's pipes, the thread guard's duplicates, [`crate::identity`]'s file opens,
//!   the log's stderr.
//! * **Handles other modules open,** system DLLs included, even when the image called
//!   them: their imports are not hooked.
//! * **Anything opened before the snapshot,** the standard handles among them: tracking
//!   starts when [`arm`] runs.
//! * **Anything that is not a disk file or directory:** pipes, consoles, devices,
//!   events, threads, processes. Nothing measured leaks those, and a pipe's identity is
//!   not something the reset could check.
//!
//! A job's redirection of standard handles does not reach this. A job's standard
//! handles are the client's, duplicated in by the host and swapped in by
//! [`crate::stdio`], before the reset's tracking would see them. A job starting a
//! child duplicates the standard handles for it (`RedirectIO` in LLVM's
//! `Program.inc`), and those are pipes, so they are not tracked. No Windows code in
//! LLVM, clang or lld calls `SetStdHandle` or `_dup2`; the static UCRT would, for a
//! `_dup2` onto descriptor 0 to 2, and rule 3 covers it.
//!
//! # When the table is full: leave the handle open
//!
//! [`CAPACITY`] handles can be tracked at once. Beyond that a new handle is simply not
//! tracked, counted (`untracked_handles`) and logged once: the reset will not close it,
//! as it would not without this module. That is the only degradation that cannot go
//! wrong. Closing needs the table to say *what* was opened, and an untracked handle
//! has no recorded identity, so closing it is not an option; and retiring the worker
//! would trade a bounded leak for a relaunch on every such job, when the table is
//! emptied at every reset and refills from zero. The handle count every result carries
//! shows any accumulation. The same count and the same treatment apply to a disk file
//! whose identity could not be read at creation.
//!
//! # Cost
//!
//! The hot path is `CloseHandle`: with nothing tracked it is one relaxed load in front
//! of the real call, and otherwise a spin lock and one probe of an open-addressed
//! table. A tracked creation costs two queries (`GetFileType`, `FileIdInfo`), a
//! verified close at the reset one more and the close itself. Measured as `close_ms`
//! in [`buildozer_common::ResetStats`]: 0.08 ms per reset for 2 handles, 0.88 ms for 40;
//! job time did not move measurably.

use core::cell::UnsafeCell;
use core::ffi::c_void;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};

use windows_sys::core::BOOL;
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, SetLastError, DUPLICATE_CLOSE_SOURCE, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{
    FileIdInfo, GetFileInformationByHandleEx, GetFileType, FILE_ID_INFO, FILE_TYPE_DISK,
};
use windows_sys::Win32::System::Console::{
    GetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcessId, GetProcessId};

/// Index slots of the table. A power of two, kept at most half full.
const SLOTS: usize = 16384;
const MASK: usize = SLOTS - 1;

/// Handles that can be tracked at once. Real LLVM compiles left at most 62 open per
/// job; a translation unit with thousands of headers could leave thousands, and
/// [`CAPACITY`] is sized so that only something far past that degrades.
pub(crate) const CAPACITY: usize = SLOTS / 2;

/// Lines logged about handles not closed, per worker, before going quiet.
const MAX_LOGGED: u32 = 32;

// ---------------------------------------------------------------------------
// Identity
// ---------------------------------------------------------------------------

/// What a disk file handle names: the volume and the file on it, which is what "the
/// same file" means to NTFS and ReFS (links followed, names irrelevant).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct Identity {
    volume: u64,
    file: [u8; 16],
}

impl Identity {
    const NONE: Identity = Identity { volume: 0, file: [0; 16] };
}

/// The identity of the disk file or directory `h` names, or `None` if it is not one
/// or the file system will not say.
///
/// `GetFileType` first, because the file ID query on a synchronous pipe a thread is
/// blocked reading would wait for that read; the type query is answered by the I/O
/// manager without it.
fn identity_of(h: HANDLE) -> Option<Identity> {
    if unsafe { GetFileType(h) } != FILE_TYPE_DISK {
        return None;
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
    (ok != 0).then_some(Identity { volume: info.VolumeSerialNumber, file: info.FileId.Identifier })
}

// ---------------------------------------------------------------------------
// The table
// ---------------------------------------------------------------------------

/// Open addressing with linear probing on the handle value, and backward-shift
/// deletion so that no tombstone ever lengthens a probe.
///
/// Keys and identities are separate arrays so that [`drain`], which has to find every
/// occupied slot, scans 128 KB of keys rather than the whole table. Fixed arrays in
/// BSS for the reason [`crate::heap`]'s region table is one: this is written from
/// inside the image's own calls, and a Rust allocation there would put this DLL's
/// allocator under the tool's file I/O for no gain.
struct Table {
    keys: UnsafeCell<[usize; SLOTS]>,
    ids: UnsafeCell<[Identity; SLOTS]>,
    len: UnsafeCell<usize>,
}
unsafe impl Sync for Table {}

static TABLE: Table = Table {
    keys: UnsafeCell::new([0; SLOTS]),
    ids: UnsafeCell::new([Identity::NONE; SLOTS]),
    len: UnsafeCell::new(0),
};

static LOCK: AtomicBool = AtomicBool::new(false);

/// Mirrors the table's length so `CloseHandle` can skip the lock when nothing is
/// tracked. Written only under [`LOCK`].
static LIVE: AtomicUsize = AtomicUsize::new(0);

/// Held for a probe or two at a time, never across a call into the OS.
struct Guard;

fn lock() -> Guard {
    while LOCK.swap(true, Ordering::Acquire) {
        core::hint::spin_loop();
    }
    Guard
}

impl Drop for Guard {
    fn drop(&mut self) {
        LOCK.store(false, Ordering::Release);
    }
}

struct Slots {
    keys: &'static mut [usize; SLOTS],
    ids: &'static mut [Identity; SLOTS],
    len: &'static mut usize,
}

/// # Safety
/// The caller must hold [`LOCK`].
unsafe fn slots(_: &Guard) -> Slots {
    unsafe {
        Slots {
            keys: &mut *TABLE.keys.get(),
            ids: &mut *TABLE.ids.get(),
            len: &mut *TABLE.len.get(),
        }
    }
}

/// Where a probe for `h` starts. Handle values are multiples of 4 handed out from the
/// bottom of the process's table, so the low bits carry nothing and the rest is
/// spread by a multiplicative hash.
fn home(h: usize) -> usize {
    (((h >> 2) as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15) >> (64 - SLOTS.trailing_zeros())) as usize
}

#[derive(Debug, PartialEq, Eq)]
enum Inserted {
    New,
    /// The value was already tracked: the handle it named was closed unseen and the
    /// value reissued. The new identity replaces the old one.
    Reissued,
    /// [`CAPACITY`] reached; not tracked.
    Full,
}

impl Slots {
    fn insert(&mut self, h: usize, id: Identity) -> Inserted {
        let mut i = home(h);
        loop {
            if self.keys[i] == h {
                self.ids[i] = id;
                return Inserted::Reissued;
            }
            if self.keys[i] == 0 {
                if *self.len >= CAPACITY {
                    return Inserted::Full;
                }
                self.keys[i] = h;
                self.ids[i] = id;
                *self.len += 1;
                return Inserted::New;
            }
            i = (i + 1) & MASK;
        }
    }

    fn find(&self, h: usize) -> Option<usize> {
        let mut i = home(h);
        loop {
            match self.keys[i] {
                0 => return None,
                k if k == h => return Some(i),
                _ => i = (i + 1) & MASK,
            }
        }
    }

    /// Remove `h`, returning whether it was tracked.
    fn remove(&mut self, h: usize) -> bool {
        let Some(mut hole) = self.find(h) else {
            return false;
        };
        // Backward shift: walk the cluster after the hole and pull back every entry
        // whose home is not cyclically within (hole, j], so every remaining key stays
        // reachable from its home without passing an empty slot.
        let mut j = hole;
        loop {
            j = (j + 1) & MASK;
            let k = self.keys[j];
            if k == 0 {
                break;
            }
            let at = home(k);
            let stays = match hole <= j {
                true => hole < at && at <= j,
                false => hole < at || at <= j,
            };
            if !stays {
                self.keys[hole] = k;
                self.ids[hole] = self.ids[j];
                hole = j;
            }
        }
        self.keys[hole] = 0;
        *self.len -= 1;
        true
    }

    /// Move every entry into `out` and leave the table empty.
    fn drain(&mut self, out: &mut Vec<(usize, Identity)>) {
        if *self.len == 0 {
            return;
        }
        for i in 0..SLOTS {
            let k = self.keys[i];
            if k != 0 {
                out.push((k, self.ids[i]));
                self.keys[i] = 0;
            }
        }
        *self.len = 0;
    }
}

// ---------------------------------------------------------------------------
// State and counters
// ---------------------------------------------------------------------------

/// Whether new handles are tracked: set by [`arm`] when the snapshot is armed.
static ARMED: AtomicBool = AtomicBool::new(false);

/// Whether the closing paths are hooked, without which nothing is tracked: a table
/// that cannot see closes would be stale by construction.
static WATCHING: AtomicBool = AtomicBool::new(false);

/// Since the last reset: disk-file handles that could not be tracked (table full, or
/// no readable identity), and tracked values reissued before the reset saw them.
static UNTRACKED: AtomicU32 = AtomicU32::new(0);
static REISSUED: AtomicU32 = AtomicU32::new(0);

static FULL_LOGGED: AtomicBool = AtomicBool::new(false);
static LOGGED: AtomicU32 = AtomicU32::new(0);

static REAL_CREATE_FILE: AtomicUsize = AtomicUsize::new(0);
static REAL_DUPLICATE: AtomicUsize = AtomicUsize::new(0);
static REAL_CLOSE: AtomicUsize = AtomicUsize::new(0);

type CreateFileWFn =
    unsafe extern "system" fn(*const u16, u32, u32, *const c_void, u32, u32, HANDLE) -> HANDLE;
type DuplicateHandleFn =
    unsafe extern "system" fn(HANDLE, HANDLE, HANDLE, *mut HANDLE, u32, BOOL, u32) -> BOOL;
type CloseHandleFn = unsafe extern "system" fn(HANDLE) -> BOOL;

// ---------------------------------------------------------------------------
// Installation and arming
// ---------------------------------------------------------------------------

/// Redirect the image's `CreateFileW`, `DuplicateHandle` and `CloseHandle`.
///
/// Call before the snapshot, like every other hook. Tracking needs both closing paths
/// watched: `CloseHandle` hooked, and `DuplicateHandle` hooked or certainly not
/// imported. Otherwise nothing is tracked and the worker leaks the handles jobs leave
/// open, which is correct and says so in the log. `CreateFileW` not being imported
/// only means one creator fewer.
pub fn install() {
    let close = unsafe { crate::iat::hook(b"CloseHandle", close_handle_hook as *const c_void) };
    let Some(close) = close else {
        log!(s "CloseHandle not hooked - handles a job leaves open will stay open");
        return;
    };
    REAL_CLOSE.store(close as usize, Ordering::SeqCst);

    match unsafe { crate::iat::hook(b"DuplicateHandle", duplicate_handle_hook as *const c_void) } {
        Some(d) => REAL_DUPLICATE.store(d as usize, Ordering::SeqCst),
        None if crate::iat::is_imported(b"DuplicateHandle") == Some(false) => {}
        None => {
            log!(s "DuplicateHandle imported but not hooked - handles a job leaves open will stay open");
            return;
        }
    }
    if let Some(c) = unsafe { crate::iat::hook(b"CreateFileW", create_file_hook as *const c_void) } {
        REAL_CREATE_FILE.store(c as usize, Ordering::SeqCst);
    }
    WATCHING.store(true, Ordering::SeqCst);
}

/// Whether both closing paths are watched, which streamed jobs need too: see
/// [`crate::stdio`].
pub fn watching() -> bool {
    WATCHING.load(Ordering::SeqCst)
}

/// Stop tracking `h` because someone else is about to close it.
pub fn forget_handle(h: HANDLE) {
    forget(h);
}

/// Start tracking. Called by [`crate::snapshot::arm`] once the snapshot is in place,
/// so that every handle tracked was opened after it.
pub fn arm() {
    if WATCHING.load(Ordering::SeqCst) {
        ARMED.store(true, Ordering::SeqCst);
    }
}

// ---------------------------------------------------------------------------
// Tracking
// ---------------------------------------------------------------------------

/// Record `h` if it is a disk file with a readable identity.
fn track(h: HANDLE) {
    if h.is_null() || h == INVALID_HANDLE_VALUE {
        return;
    }
    if unsafe { GetFileType(h) } != FILE_TYPE_DISK {
        return; // not the kind of object this module watches; see the module docs
    }
    let Some(id) = identity_of(h) else {
        UNTRACKED.fetch_add(1, Ordering::Relaxed);
        return;
    };
    let inserted = {
        let g = lock();
        let mut s = unsafe { slots(&g) };
        let r = s.insert(h as usize, id);
        LIVE.store(*s.len, Ordering::Relaxed);
        r
    };
    match inserted {
        Inserted::New => {}
        Inserted::Reissued => {
            REISSUED.fetch_add(1, Ordering::Relaxed);
            note_not_closed(h as usize, "its value was given out again while tracked (closed unseen)");
        }
        Inserted::Full => {
            UNTRACKED.fetch_add(1, Ordering::Relaxed);
            if !FULL_LOGGED.swap(true, Ordering::Relaxed) {
                let mut l = crate::log::Line::new();
                l.str("the handle table is full (").dec(CAPACITY as i64);
                l.str(") - further handles a job leaves open stay open");
            }
        }
    }
}

/// Stop tracking `h`, before it is closed.
fn forget(h: HANDLE) {
    if LIVE.load(Ordering::Relaxed) == 0 {
        return;
    }
    let g = lock();
    let mut s = unsafe { slots(&g) };
    if s.remove(h as usize) {
        LIVE.store(*s.len, Ordering::Relaxed);
    }
}

/// Whether `p` names this process: the pseudo-handle, or a real handle to it.
fn is_this_process(p: HANDLE) -> bool {
    p as isize == -1 || unsafe { GetProcessId(p) == GetCurrentProcessId() }
}

/// Run `f` without changing what `GetLastError` reports about the call just made: a
/// successful `CreateFileW` sets `ERROR_ALREADY_EXISTS` for callers that ask, and the
/// identity queries would overwrite it.
fn keeping_last_error(f: impl FnOnce()) {
    let e = unsafe { GetLastError() };
    f();
    unsafe { SetLastError(e) };
}

// ---------------------------------------------------------------------------
// The hooks
// ---------------------------------------------------------------------------

/// Stand-in for the image's `CreateFileW`.
///
/// # Safety
/// Installed by [`install`] in place of `CreateFileW`, with its exact signature.
unsafe extern "system" fn create_file_hook(
    name: *const u16,
    access: u32,
    share: u32,
    security: *const c_void,
    disposition: u32,
    flags: u32,
    template: HANDLE,
) -> HANDLE {
    let real: CreateFileWFn =
        unsafe { core::mem::transmute(REAL_CREATE_FILE.load(Ordering::Relaxed)) };
    let h = unsafe { real(name, access, share, security, disposition, flags, template) };
    if h != INVALID_HANDLE_VALUE && ARMED.load(Ordering::Relaxed) {
        keeping_last_error(|| track(h));
    }
    h
}

/// Stand-in for the image's `DuplicateHandle`: a creator when the target is this
/// process, and a closing path with `DUPLICATE_CLOSE_SOURCE`.
///
/// # Safety
/// Installed by [`install`] in place of `DuplicateHandle`, with its exact signature.
unsafe extern "system" fn duplicate_handle_hook(
    source_process: HANDLE,
    source: HANDLE,
    target_process: HANDLE,
    target: *mut HANDLE,
    access: u32,
    inherit: BOOL,
    options: u32,
) -> BOOL {
    // Before the call, and whatever it returns: the source is closed regardless of the
    // outcome, and once it is, its value may be given out again.
    let same_process = is_this_process(source_process);
    let streamed = same_process && crate::stdio::is_job_handle(source);
    if options & DUPLICATE_CLOSE_SOURCE != 0 && same_process {
        forget(source);
        crate::stdio::on_duplicate_closing_source(source);
    }
    let real: DuplicateHandleFn =
        unsafe { core::mem::transmute(REAL_DUPLICATE.load(Ordering::Relaxed)) };
    let ok = unsafe { real(source_process, source, target_process, target, access, inherit, options) };
    if ok != 0 && !target.is_null() && (ARMED.load(Ordering::Relaxed) || streamed) {
        keeping_last_error(|| {
            if is_this_process(target_process) {
                if ARMED.load(Ordering::Relaxed) {
                    track(unsafe { *target });
                }
                // A copy of a streamed job's handle is closed with the job's own.
                if streamed {
                    crate::stdio::on_duplicated(unsafe { *target });
                }
            }
        });
    }
    ok
}

/// Stand-in for the image's `CloseHandle`. The hot path: see the module docs.
///
/// # Safety
/// Installed by [`install`] in place of `CloseHandle`, with its exact signature.
unsafe extern "system" fn close_handle_hook(h: HANDLE) -> BOOL {
    // Before the close: after it, the value is free and may already be someone else's.
    forget(h);
    crate::stdio::on_close(h);
    crate::children::on_close(h);
    let real: CloseHandleFn = unsafe { core::mem::transmute(REAL_CLOSE.load(Ordering::Relaxed)) };
    unsafe { real(h) }
}

// ---------------------------------------------------------------------------
// The reset
// ---------------------------------------------------------------------------

/// What one reset did with the job's handles.
#[derive(Default, Debug, PartialEq, Eq)]
pub struct Closed {
    /// Verified and closed.
    pub closed: u32,
    /// Tracked but not closed: the value no longer names what was opened, it is a
    /// standard handle or the current directory, the close failed, or it was reissued
    /// while tracked.
    pub unverified: u32,
    /// Disk-file handles the job opened that could not be tracked; left open.
    pub untracked: u32,
}

/// Why a tracked handle is or is not closed.
#[derive(Debug, PartialEq, Eq)]
enum Verdict {
    Close,
    /// One of the process's standard handles, or the current directory's handle.
    Reserved,
    /// No longer a disk file, or no longer readable: closed unseen, maybe reissued.
    NotAFile,
    /// A disk file, but another one: closed unseen and reissued.
    OtherFile,
}

fn verdict(h: usize, recorded: Identity, now: Option<Identity>, reserved: &[usize]) -> Verdict {
    if reserved.contains(&h) {
        return Verdict::Reserved;
    }
    match now {
        None => Verdict::NotAFile,
        Some(id) if id != recorded => Verdict::OtherFile,
        Some(_) => Verdict::Close,
    }
}

/// Close every handle the job opened and left open, after checking each one.
///
/// Called by [`crate::snapshot::reset`] once it is committed to resetting, when no
/// thread but the serve thread is alive.
pub fn close_job_handles() -> Closed {
    let mut out = Closed {
        untracked: UNTRACKED.swap(0, Ordering::Relaxed),
        unverified: REISSUED.swap(0, Ordering::Relaxed),
        closed: 0,
    };
    if !ARMED.load(Ordering::SeqCst) {
        return out;
    }

    // Sized before the lock, so draining allocates nothing while holding it.
    let mut doomed = Vec::with_capacity(LIVE.load(Ordering::SeqCst) + 16);
    {
        let g = lock();
        let mut s = unsafe { slots(&g) };
        s.drain(&mut doomed);
        LIVE.store(0, Ordering::Relaxed);
    }
    if doomed.is_empty() {
        return out;
    }

    let reserved = reserved_handles();
    for (h, recorded) in doomed {
        match verdict(h, recorded, identity_of(h as HANDLE), &reserved) {
            Verdict::Close => {
                // This DLL's own import, which is the real API.
                if unsafe { CloseHandle(h as HANDLE) } != 0 {
                    out.closed += 1;
                } else {
                    out.unverified += 1;
                    note_not_closed(h, "the close failed");
                }
            }
            Verdict::Reserved => {
                out.unverified += 1;
                note_not_closed(h, "it is a standard handle or the current directory now");
            }
            Verdict::NotAFile => {
                out.unverified += 1;
                note_not_closed(h, "it no longer names a disk file (closed unseen)");
            }
            Verdict::OtherFile => {
                out.unverified += 1;
                note_not_closed(h, "it names another file now (closed unseen and reissued)");
            }
        }
    }
    out
}

/// One line per handle not closed, up to [`MAX_LOGGED`] per worker.
fn note_not_closed(h: usize, why: &str) {
    let n = LOGGED.fetch_add(1, Ordering::Relaxed);
    if n < MAX_LOGGED {
        let mut l = crate::log::Line::new();
        l.str("not closing handle ").hex(h as u64).str(" the job left open: ").str(why);
        if n + 1 == MAX_LOGGED {
            l.str(" (further ones are counted, not logged)");
        }
    }
}

/// Values the reset must not close whatever the table says: the three standard
/// handles and the handle the PEB holds for the current directory.
fn reserved_handles() -> [usize; 4] {
    unsafe {
        [
            GetStdHandle(STD_INPUT_HANDLE) as usize,
            GetStdHandle(STD_OUTPUT_HANDLE) as usize,
            GetStdHandle(STD_ERROR_HANDLE) as usize,
            current_directory_handle(),
        ]
    }
}

/// `NtCurrentPeb()->ProcessParameters->CurrentDirectory.Handle`, or 0.
///
/// There is no API for it: `SetCurrentDirectoryW` opens a directory handle and keeps it
/// in the PEB, and nothing returns it. The x64 offsets are those of every Windows
/// since XP (PEB at `gs:[0x60]`, `ProcessParameters` at +0x20, `CurrentDirectory` a
/// `CURDIR` at +0x38 whose handle follows its 16-byte `UNICODE_STRING`). A wrong
/// offset could only exclude a value that did not need excluding; the unit test checks
/// that the handle read here names the current directory.
fn current_directory_handle() -> usize {
    let peb: usize;
    unsafe {
        core::arch::asm!(
            "mov {}, gs:[0x60]",
            out(reg) peb,
            options(nostack, preserves_flags, readonly),
        )
    };
    if peb == 0 {
        return 0;
    }
    let params = unsafe { core::ptr::read((peb + 0x20) as *const usize) };
    if params == 0 {
        return 0;
    }
    unsafe { core::ptr::read((params + 0x48) as *const usize) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, GetFinalPathNameByHandleW, CREATE_ALWAYS, FILE_ATTRIBUTE_TEMPORARY,
        FILE_FLAG_DELETE_ON_CLOSE, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    };
    use windows_sys::Win32::System::Threading::CreateEventW;

    /// The tests share the module's statics, and cargo runs tests on a pool.
    static TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn exclusive() -> std::sync::MutexGuard<'static, ()> {
        let guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        {
            let g = lock();
            let mut s = unsafe { slots(&g) };
            let mut sink = Vec::new();
            s.drain(&mut sink);
            LIVE.store(0, Ordering::SeqCst);
        }
        UNTRACKED.store(0, Ordering::SeqCst);
        REISSUED.store(0, Ordering::SeqCst);
        ARMED.store(true, Ordering::SeqCst);
        guard
    }

    fn id(n: u8) -> Identity {
        Identity { volume: 7, file: [n; 16] }
    }

    fn with_slots<R>(f: impl FnOnce(&mut Slots) -> R) -> R {
        let g = lock();
        let mut s = unsafe { slots(&g) };
        let r = f(&mut s);
        LIVE.store(*s.len, Ordering::SeqCst);
        r
    }

    #[test]
    fn removal_keeps_every_other_entry_reachable() {
        // Enough values to make long collision clusters, removed in an order that
        // exercises the backward shift across the wrap-around: every survivor must
        // still be found, and every removed one must be gone.
        let _x = exclusive();
        let values: Vec<usize> = (1..=3000).map(|i| i * 4).collect();
        with_slots(|s| {
            for &v in &values {
                assert_eq!(s.insert(v, id(1)), Inserted::New);
            }
            for &v in values.iter().filter(|v| (*v / 4) % 3 != 0) {
                assert!(s.remove(v), "{v:#x} was tracked");
            }
            for &v in &values {
                assert_eq!(s.find(v).is_some(), (v / 4) % 3 == 0, "{v:#x}");
            }
            assert_eq!(*s.len, values.iter().filter(|v| (*v / 4) % 3 == 0).count());
            assert!(!s.remove(0x7FFF_FFF0), "an untracked value is not removed");
        });
    }

    #[test]
    fn a_full_table_tracks_nothing_more_and_closes_nothing_it_did_not_track() {
        // Values far above anything this process's handle table hands out, so none of
        // them can be the real handle opened below.
        const FAKE: usize = 0x4000_0000;
        let _x = exclusive();
        with_slots(|s| {
            for i in 0..CAPACITY {
                assert_eq!(s.insert(FAKE + i * 4, id(2)), Inserted::New);
            }
            assert_eq!(s.insert(FAKE + CAPACITY * 4, id(2)), Inserted::Full);
            assert!(s.find(FAKE + CAPACITY * 4).is_none(), "not tracked, so never closed");
            assert_eq!(*s.len, CAPACITY);
            // A value already tracked is still recognized as reissued when full.
            assert_eq!(s.insert(FAKE, id(3)), Inserted::Reissued);
        });
        // Through `track`: a real file handle past capacity is counted, not tracked.
        let (h, _path) = temp_file("full");
        track(h);
        assert_eq!(UNTRACKED.load(Ordering::SeqCst), 1);
        with_slots(|s| assert!(s.find(h as usize).is_none()));
        // The drain empties the table, so the next job starts from zero; the reset
        // reports the handle it could not track and leaves it open.
        let mut all = Vec::new();
        with_slots(|s| s.drain(&mut all));
        assert_eq!(all.len(), CAPACITY);
        LIVE.store(0, Ordering::SeqCst);
        assert_eq!(close_job_handles(), Closed { closed: 0, unverified: 0, untracked: 1 });
        assert!(is_open(h), "an untracked handle is left open; it is never closed");
        unsafe { CloseHandle(h) };
    }

    /// Plant a tracked entry for `h` whose recorded identity is `recorded`: what the
    /// table holds when the job's handle was closed unseen and `h` was then given to
    /// somebody else. Deterministic, unlike waiting for the OS to reissue a value.
    fn plant(h: HANDLE, recorded: Identity) {
        with_slots(|s| assert_eq!(s.insert(h as usize, recorded), Inserted::New));
    }

    #[test]
    fn a_tracked_value_that_now_names_another_file_is_not_closed() {
        let _x = exclusive();
        let (job, _) = temp_file("planted-job");
        let (stranger, _) = temp_file("planted-stranger");
        let job_id = identity_of(job).expect("a temp file has an identity");
        plant(stranger, job_id);
        assert_eq!(close_job_handles(), Closed { closed: 0, unverified: 1, untracked: 0 });
        assert!(is_open(stranger), "the stranger's handle survived the reset");
        unsafe { CloseHandle(stranger) };
        unsafe { CloseHandle(job) };
    }

    #[test]
    fn a_tracked_value_that_now_names_an_event_is_not_closed() {
        let _x = exclusive();
        let (job, _) = temp_file("planted-event");
        let event = unsafe { CreateEventW(core::ptr::null(), 1, 0, core::ptr::null()) };
        plant(event, identity_of(job).unwrap());
        assert_eq!(close_job_handles(), Closed { closed: 0, unverified: 1, untracked: 0 });
        assert!(is_open(event));
        unsafe { CloseHandle(event) };
        unsafe { CloseHandle(job) };
    }

    #[test]
    fn a_tracked_value_that_is_a_standard_handle_now_is_not_closed() {
        // As if the job had made a file it opened its stderr (the UCRT's `_dup2` onto
        // descriptor 2 calls `SetStdHandle`). Simulated by planting the current stderr
        // value with that file's identity.
        let _x = exclusive();
        let (job, _) = temp_file("planted-std");
        let err = unsafe { GetStdHandle(STD_ERROR_HANDLE) };
        if err.is_null() || err == INVALID_HANDLE_VALUE {
            unsafe { CloseHandle(job) };
            return; // no stderr in this test process; nothing to protect
        }
        plant(err, identity_of(job).unwrap());
        assert_eq!(close_job_handles(), Closed { closed: 0, unverified: 1, untracked: 0 });
        assert!(is_open(err));
        unsafe { CloseHandle(job) };
    }

    #[test]
    fn a_handle_is_closed_only_if_it_still_names_what_was_opened() {
        let reserved = [0x10, 0x20, 0, 0x30];
        assert_eq!(verdict(0x44, id(1), Some(id(1)), &reserved), Verdict::Close);
        assert_eq!(verdict(0x44, id(1), Some(id(2)), &reserved), Verdict::OtherFile);
        assert_eq!(verdict(0x44, id(1), None, &reserved), Verdict::NotAFile);
        assert_eq!(verdict(0x20, id(1), Some(id(1)), &reserved), Verdict::Reserved);
        assert_eq!(verdict(0x30, id(1), Some(id(1)), &reserved), Verdict::Reserved);
    }

    /// A file of our own in the temp directory, deleted when its last handle closes.
    fn temp_file(tag: &str) -> (HANDLE, String) {
        static N: AtomicU32 = AtomicU32::new(0);
        let path = std::env::temp_dir().join(format!(
            "buildozer-handles-{}-{tag}-{}.tmp",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let path = path.to_string_lossy().into_owned();
        let wide: Vec<u16> = path.encode_utf16().chain(Some(0)).collect();
        let h = unsafe {
            CreateFileW(
                wide.as_ptr(),
                0x8000_0000 | 0x4000_0000, // GENERIC_READ | GENERIC_WRITE
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                core::ptr::null(),
                CREATE_ALWAYS,
                FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_DELETE_ON_CLOSE,
                core::ptr::null_mut(),
            )
        };
        assert_ne!(h, INVALID_HANDLE_VALUE, "creating {path}");
        (h, path)
    }

    fn is_open(h: HANDLE) -> bool {
        let mut flags = 0u32;
        unsafe { windows_sys::Win32::Foundation::GetHandleInformation(h, &mut flags) != 0 }
    }

    /// Whether `h` still names the file it named. Not `is_open`: tests in other
    /// modules run in parallel and open files, and one of them can be given the
    /// value just closed, which makes "it was closed" fail now and then (about one
    /// `cargo test` in four).
    fn still_names(h: HANDLE, id: Identity) -> bool {
        is_open(h) && identity_of(h) == Some(id)
    }

    #[test]
    fn a_tracked_handle_the_job_left_open_is_closed_at_the_reset() {
        let _x = exclusive();
        let (h, _) = temp_file("leak");
        let id = identity_of(h).unwrap();
        track(h);
        let closed = close_job_handles();
        assert_eq!(closed, Closed { closed: 1, unverified: 0, untracked: 0 });
        assert!(!still_names(h, id), "the reset closed it");
    }

    #[test]
    fn a_handle_the_job_closed_is_forgotten_and_not_closed_again() {
        let _x = exclusive();
        let (h, _) = temp_file("closed");
        track(h);
        forget(h); // what the CloseHandle hook does before the real close
        unsafe { CloseHandle(h) };
        assert_eq!(close_job_handles(), Closed::default());
    }

    /// Open handles until one gets `value`, keeping the others open so the free list
    /// moves on. The process's handle table reissues a freed value at once in practice;
    /// bounded so a change in that policy fails the test instead of hanging it.
    fn reissue<T>(value: HANDLE, mut open: impl FnMut() -> (HANDLE, T)) -> Option<(HANDLE, T)> {
        let mut spare = Vec::new();
        let mut hit = None;
        for _ in 0..256 {
            let (h, t) = open();
            if h == value {
                hit = Some((h, t));
                break;
            }
            spare.push(h);
        }
        for h in spare {
            unsafe { CloseHandle(h) };
        }
        hit
    }

    #[test]
    fn a_value_closed_unseen_and_reissued_by_the_os_is_not_closed() {
        // The reuse hazard end to end, with the OS doing the reissuing: the job closes
        // a tracked handle where no hook sees it, the value goes to a stranger's open
        // of another file, and the reset must leave the stranger's handle alone.
        // Another test thread could take the freed value first; then the stranger is
        // theirs, and the reset must still close nothing.
        let _x = exclusive();
        let (h, _) = temp_file("unseen-a");
        track(h);
        unsafe { CloseHandle(h) }; // the real API, not the hook: an unseen close
        let stranger = reissue(h, || temp_file("unseen-b"));

        assert_eq!(close_job_handles(), Closed { closed: 0, unverified: 1, untracked: 0 });
        if let Some((s, _)) = stranger {
            assert!(is_open(s), "the stranger's handle survived the reset");
            unsafe { CloseHandle(s) };
        }
    }

    #[test]
    fn a_value_reissued_while_tracked_replaces_the_stale_entry_and_is_counted() {
        // The image's own hook returns a value the table already holds: the old handle
        // was closed unseen. The stale entry is counted, the new one is the job's.
        let _x = exclusive();
        let (old, _) = temp_file("reissued-old");
        let (new, _) = temp_file("reissued-new");
        let new_id = identity_of(new).unwrap();
        plant(new, identity_of(old).unwrap());
        track(new);
        assert_eq!(close_job_handles(), Closed { closed: 1, unverified: 1, untracked: 0 });
        assert!(!still_names(new, new_id), "the job's handle is closed");
        unsafe { CloseHandle(old) };
    }

    #[test]
    fn nothing_is_tracked_before_the_snapshot_is_armed() {
        let _x = exclusive();
        ARMED.store(false, Ordering::SeqCst);
        let (h, _) = temp_file("unarmed");
        // The hooks check `ARMED` before calling `track`; the reset checks it too.
        assert_eq!(close_job_handles(), Closed::default());
        assert!(is_open(h));
        unsafe { CloseHandle(h) };
    }

    #[test]
    fn pipes_and_events_are_not_tracked() {
        let _x = exclusive();
        let event = unsafe { CreateEventW(core::ptr::null(), 1, 0, core::ptr::null()) };
        track(event);
        assert_eq!(LIVE.load(Ordering::SeqCst), 0);
        assert_eq!(UNTRACKED.load(Ordering::SeqCst), 0, "not a degradation, a non-goal");
        unsafe { CloseHandle(event) };
    }

    #[test]
    fn the_current_directory_handle_read_from_the_peb_names_the_current_directory() {
        // If this fails the PEB offsets are wrong and rule 3 of the module docs is
        // silently excluding some other value.
        let h = current_directory_handle();
        assert_ne!(h, 0);
        let mut buf = [0u16; 1024];
        let n = unsafe { GetFinalPathNameByHandleW(h as HANDLE, buf.as_mut_ptr(), 1024, 0) };
        assert!(n > 0 && (n as usize) < buf.len());
        let named = String::from_utf16_lossy(&buf[..n as usize]);
        let named = named.trim_start_matches(r"\\?\").trim_end_matches('\\').to_lowercase();
        let cwd = std::env::current_dir().unwrap().to_string_lossy().trim_end_matches('\\').to_lowercase();
        assert_eq!(named, cwd);
    }
}
