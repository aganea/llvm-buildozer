//! Job-era memory reclaim: knowing what the OS gave the tool, and taking it back.
//!
//! With no reset at all, real translation units compiled one after the other in one
//! worker give the same objects as cold compiles, but the peak working set grows by
//! **~30 MB per job, unbounded**: about 3 GB after 100 jobs, which would be hundreds
//! of gigabytes across a full build. A warm worker is correct without this module and
//! unusable without it.
//!
//! # Why the growth is not something rpmalloc will give back
//!
//! It is tempting to read "~30 MB per job" as an allocator caching freed spans and
//! declining to unmap them. It is not. clang runs with `-disable-free` by default,
//! so the memory a job allocates is never freed at all: from rpmalloc's point of
//! view every byte is *live*. No amount of persuading the allocator to release its
//! caches touches it. The only thing that reclaims it is resetting the allocator's
//! bookkeeping wholesale and taking the pages back at the OS layer — which is this
//! module plus [`crate::snapshot`], and neither works without the other.
//!
//! # Two tiers, split by the snapshot
//!
//! * **Pinned** — every reservation that existed when the snapshot was taken.
//!   These stay mapped for the worker's whole life, and their *contents* are part
//!   of the snapshot ([`crate::snapshot`] explains why that is not optional). A
//!   free of one is **denied**: rpmalloc does unmap spans, and if a span the
//!   restored metadata expects were really unmapped, the next job would allocate
//!   from unmapped pages.
//! * **Reclaimable** — everything mapped after that. Released to the OS by
//!   [`reclaim`] on every reset. Safe precisely because the restore puts the
//!   allocator's bookkeeping back to a state that never knew these existed.
//!
//! # Why the hooks are installed from `DllMain` and not from the serve loop
//!
//! It follows from what `pin_all` has to return. The pool that matters
//! is the one `InitLLVM` and the static constructors built — target, pass and
//! option registration — and that is allocated long before the serve loop exists.
//! Hooks installed at serve-loop start would never see it, so those regions would
//! not be in the table, so `pin_all` would not report them, so their contents
//! would not be snapshotted — and rpmalloc keeps `heap_t` and every `span_t`
//! header *inside mapped spans*, not in `.data`. Restoring `.data` over a stale
//! `heap_t` is exactly the use-after-free this tier split exists to prevent.
//!
//! So the interception has to be in place before the target executes any of its own
//! code, which is the same requirement — and the same solution — as the entry patch
//! in [`crate`]. Installing an IAT hook is `VirtualProtect` + a pointer store; it
//! touches neither the loader nor the target's CRT.
//!
//! # What else grows, and is therefore also tracked
//!
//! `VirtualAlloc` is not the only way this image takes memory from the OS.
//! `MapViewOfFile` is a real import too, and LLVM maps any input file of 16 KB or
//! more (`shouldUseMmap`) — under `-disable-free` those `MemoryBuffer`s are never
//! destroyed, so the views are never unmapped either. They are tracked and
//! reclaimed the same way, with `UnmapViewOfFile` instead of `VirtualFree`.
//! Unmapping a view leaves the file handle `mapped_file_region` duplicated to keep
//! the file alive under it; that one is closed by [`crate::handles`].
//!
//! What is *not* covered: `HeapAlloc`. It does not appear in this image's imports
//! at all — rpmalloc's override replaces the CRT's `malloc` outright — so the
//! process heap is only used by this DLL and the DLLs it brings with it, whose
//! memory the reset must not touch anyway. An image that does import it allocates
//! from [`crate::private_heap`] instead, which is not tracked here: its reservation is
//! this DLL's, and the snapshot captures it directly.
//!
//! # The thread guard
//!
//! A reset is only sound if nothing except the serve thread holds a pointer into
//! what it is about to release. rpmalloc's per-thread heap lives in
//! `tls_model("initial-exec")` TLS, so *every* thread that ever allocated owns a
//! `heap_t` — and [`crate::snapshot`] restores only the serve thread's TLS block.
//! A thread still parked when the reset runs is therefore a live reference into
//! released memory.
//!
//! This is not hypothetical. `llvm::parallel`'s `ThreadPoolExecutor` is a
//! singleton whose `std::thread`s live until the process exits
//! ([Parallel.cpp:49](../../llvm-project/llvm/lib/Support/Parallel.cpp#L49)), and
//! lld uses it.
//!
//! So `CreateThread` — a real import, and where the static CRT's `_beginthreadex`
//! and therefore `std::thread` both end up — is hooked, and every thread it
//! creates has its handle duplicated into a small table. A reset **polls** those
//! handles and is refused if any thread created since the snapshot is still alive;
//! the worker is retired instead, which costs one relaunch and cannot corrupt
//! anything.
//!
//! **An image with no `CreateThread` import.** `opt`, `llc`, `FileCheck`, `not` and
//! `llvm-mc` import none, so there is nothing to hook. That does not mean "cannot
//! tell", which would refuse every reset; it means the opposite: with a static CRT,
//! `_beginthreadex` and `std::thread` end at that import, so an image without it
//! cannot start a thread through the door the guard watches, and the guard's answer
//! for it is "none alive". [`install`] decides this once, and only from a complete
//! read of the import directory by name (`iat::is_imported`); a directory that cannot
//! be read in full, or an import of `_beginthreadex` or `_beginthread` (a CRT in a
//! DLL, whose threads start from that DLL's own `CreateThread`), keeps the refusal.
//! So does a `CreateThread` import that exists but could not be patched: that is a
//! blind spot, not an absence.
//!
//! What the guard itself does not watch, stated rather than implied: thread pools and
//! timers (`CreateThreadpoolWork`, `TrySubmitThreadpoolCallback`, `QueueUserWorkItem`,
//! `RegisterWaitForSingleObject`, `CreateTimerQueueTimer`, ...), `CreateRemoteThread`
//! and `CreateRemoteThreadEx`, a `CreateThread` reached through `GetProcAddress`, and
//! threads other DLLs start from their own imports — including a DLL CRT's
//! `_beginthreadex` in an image that does import `CreateThread`. [`install`] logs which
//! of those thread-starting imports the image has, on one line, and nothing more:
//! none of them changes whether the guard lets a reset run. For example, the
//! multicall driver `llvm.exe` imports `CreateThread` (watched) and
//! `CreateThreadpoolWork` (not watched by the guard), and `opt`, `llc` and `FileCheck`
//! import none of these.
//!
//! Thread pools are watched separately: a job that hands work to one makes its reset
//! refuse (see "Work handed to the Windows thread pool" below), except for work
//! objects, which [`crate::threadpool`] runs on threads it joins before the reset.
//!
//! Polling handles rather than counting `ExitThread` calls is deliberate. A count
//! is only correct if every exit path decrements it, and the exit paths are not all
//! ours to see: a thread that returns from its start routine goes through the CRT,
//! `TerminateThread` goes through none of it, and `FreeLibraryAndExitThread` is a
//! third door. Any missed decrement makes the guard fire forever, which would look
//! exactly like the reset not working. `WaitForSingleObject(h, 0)` asks the kernel,
//! which cannot be wrong.
//!
//! The residual, stated rather than hidden: a thread that existed *at* snapshot
//! time is not counted, because its `heap_t` is inside the pinned pool and so is
//! content-restored along with everything else. If such a thread woke, allocated
//! and parked again during a job, the restore reverts its heap to the snapshot
//! state — consistent with `.data`, which is what matters — but its stack is not
//! restored. With the snapshot taken before the first job, as `buildozer serve` takes
//! it, no such thread exists beyond the one serving jobs, so this only becomes
//! reachable if a job run before the snapshot starts a pool.

use core::ffi::c_void;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};

use windows_sys::core::BOOL;
use windows_sys::Win32::Foundation::{
    CloseHandle, DuplicateHandle, DUPLICATE_SAME_ACCESS, HANDLE, WAIT_OBJECT_0,
};
use windows_sys::Win32::System::Memory::{MEM_RELEASE, MEM_RESERVE};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, WaitForSingleObject};

use crate::log::Line;

/// Slots in the region table.
///
/// Sized to be unreachable rather than merely generous: rpmalloc reserves in
/// multi-megabyte chunks, so 32 768 reservations is well over a hundred gigabytes,
/// and with [`reclaim`] running every job the live set is the pinned pool plus one
/// job's growth. The table is a zero-initialized static, so it costs BSS and only
/// the pages actually touched.
const MAX_REGIONS: usize = 32768;

/// Allocation granularity, which is what `MEM_RESERVE` rounds up to. Only used for
/// accounting; nothing is freed by size.
const GRANULARITY: usize = 64 * 1024;

// ---------------------------------------------------------------------------
// The real APIs, from the IAT slots we replaced
// ---------------------------------------------------------------------------

type VirtualAllocFn = unsafe extern "system" fn(*mut c_void, usize, u32, u32) -> *mut c_void;
type VirtualFreeFn = unsafe extern "system" fn(*mut c_void, usize, u32) -> BOOL;
type MapViewOfFileFn = unsafe extern "system" fn(HANDLE, u32, u32, u32, usize) -> *mut c_void;
type UnmapViewOfFileFn = unsafe extern "system" fn(*const c_void) -> BOOL;
type CreateThreadFn = unsafe extern "system" fn(
    *const c_void,
    usize,
    *const c_void,
    *const c_void,
    u32,
    *mut u32,
) -> HANDLE;

static REAL_VIRTUAL_ALLOC: AtomicUsize = AtomicUsize::new(0);
static REAL_VIRTUAL_FREE: AtomicUsize = AtomicUsize::new(0);
static REAL_MAP_VIEW: AtomicUsize = AtomicUsize::new(0);
static REAL_UNMAP_VIEW: AtomicUsize = AtomicUsize::new(0);
static REAL_CREATE_THREAD: AtomicUsize = AtomicUsize::new(0);

/// Set at install when the image certainly does not import `CreateThread` and takes
/// no thread start from a CRT DLL, so that the guard's answer is "none alive" rather
/// than "cannot tell". Never set when the import exists, hooked or not.
static NO_THREAD_IMPORT: AtomicBool = AtomicBool::new(false);

/// Whether tracking is live. False until [`install`] succeeds, which makes every
/// hook a pass-through and every query honest about knowing nothing.
static TRACKING: AtomicBool = AtomicBool::new(false);

/// Whether a snapshot exists. Until it does, nothing is pinned and no free is
/// denied.
static ARMED: AtomicBool = AtomicBool::new(false);

/// Set if the table ever ran out of slots. Fatal to *arming* (an untracked
/// pre-snapshot region means an unsnapshotted `heap_t`) but merely wasteful
/// afterwards (an untracked post-snapshot region is memory we fail to reclaim).
static OVERFLOWED: AtomicBool = AtomicBool::new(false);

/// Frees we declined because their region is pinned, for the report. A number that
/// grows is not a problem — it is rpmalloc doing what it always does.
static DENIED_FREES: AtomicU32 = AtomicU32::new(0);

// ---------------------------------------------------------------------------
// The region table
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// An unused slot.
    Free,
    /// A `VirtualAlloc` reservation, released with `VirtualFree(MEM_RELEASE)`.
    Reservation,
    /// A `MapViewOfFile` view, released with `UnmapViewOfFile`.
    View,
}

#[derive(Clone, Copy)]
struct Region {
    base: usize,
    /// Requested size, rounded up to [`GRANULARITY`]. Accounting and containment
    /// only — a release passes 0 for the size, and the snapshot walk asks
    /// `VirtualQuery` instead of trusting this.
    size: usize,
    kind: Kind,
    pinned: bool,
}

impl Region {
    const EMPTY: Region = Region { base: 0, size: 0, kind: Kind::Free, pinned: false };
}

/// A dense array plus a length, behind a spin lock.
///
/// Deliberately not a `Vec`: this is written from inside rpmalloc's own mapping
/// path, on the tool's thread, and reaching for a Rust allocation there would put
/// this DLL's allocator underneath the allocator it is observing. A fixed array in
/// BSS has no such relationship with anything.
struct Table {
    regions: core::cell::UnsafeCell<[Region; MAX_REGIONS]>,
    len: core::cell::UnsafeCell<usize>,
}
unsafe impl Sync for Table {}

static TABLE: Table = Table {
    regions: core::cell::UnsafeCell::new([Region::EMPTY; MAX_REGIONS]),
    len: core::cell::UnsafeCell::new(0),
};

static LOCK: AtomicBool = AtomicBool::new(false);

/// Held for a handful of instructions at a time, and never across a call into
/// anything that could re-enter — the real API is always called outside it.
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

/// # Safety
/// The caller must hold [`LOCK`].
unsafe fn slots() -> (&'static mut [Region; MAX_REGIONS], &'static mut usize) {
    unsafe { (&mut *TABLE.regions.get(), &mut *TABLE.len.get()) }
}

fn insert(r: Region) {
    let _g = lock();
    let (regions, len) = unsafe { slots() };
    if *len >= MAX_REGIONS {
        // Only say so once: this is called from the allocator's mapping path.
        if !OVERFLOWED.swap(true, Ordering::SeqCst) {
            log!(s "the region table is full - reclaim will miss memory from here on");
        }
        return;
    }
    regions[*len] = r;
    *len += 1;
}

/// Index of the region containing `addr`, if any.
///
/// Containment rather than an exact base match, because `MEM_DECOMMIT` legitimately
/// names a page *inside* a reservation (rpmalloc's partial unmap does exactly that)
/// while `MEM_RELEASE` always names the base.
///
/// # Safety
/// The caller must hold [`LOCK`].
unsafe fn find(addr: usize) -> Option<usize> {
    let (regions, len) = unsafe { slots() };
    // Backwards: the region a free is about to touch is overwhelmingly the most
    // recently inserted one, and the pinned pool sits at the front.
    (0..*len).rev().find(|&i| {
        let r = &regions[i];
        r.kind != Kind::Free && addr >= r.base && addr < r.base + r.size.max(1)
    })
}

/// Drop the region based exactly at `addr`, if it is tracked.
fn forget(addr: usize) {
    let _g = lock();
    let (regions, len) = unsafe { slots() };
    if let Some(i) = (0..*len).rev().find(|&i| regions[i].base == addr) {
        regions[i] = regions[*len - 1];
        *len -= 1;
    }
}

// ---------------------------------------------------------------------------
// Installation
// ---------------------------------------------------------------------------

/// Redirect the memory and thread imports this module needs.
///
/// Call from `DllMain` — see the module docs for why the serve loop is too late.
/// Returns true when the two load-bearing hooks (`VirtualAlloc` / `VirtualFree`) are
/// both in place, or when the image certainly imports neither, so that it makes no
/// reservation to track. Returns false when they could not both be hooked: then
/// nothing is tracked, [`pin_all`] refuses, no snapshot is armed, and the worker
/// serves no job.
///
/// Each real pointer is stored the moment its own hook is in, pair or no pair:
/// [`crate::iat::hook`] has already patched the slot when it returns `Some`, and a hook
/// whose real pointer is zero fails every call — every `VirtualAlloc` would return
/// NULL. A lone hook therefore passes straight through, and what needs *both* halves
/// of a pair — tracking anything at all, tracking views — is keyed on both.
pub fn install() -> bool {
    let alloc = unsafe { crate::iat::hook(b"VirtualAlloc", virtual_alloc_hook as *const c_void) };
    if let Some(a) = alloc {
        REAL_VIRTUAL_ALLOC.store(a as usize, Ordering::SeqCst);
    }
    let free = unsafe { crate::iat::hook(b"VirtualFree", virtual_free_hook as *const c_void) };
    if let Some(f) = free {
        REAL_VIRTUAL_FREE.store(f as usize, Ordering::SeqCst);
    }
    // An image that imports neither (a static C runtime on the private heap, with no
    // rpmalloc to map memory) makes no reservation through the door this
    // watches, so there is nothing to track and an empty table is complete. As for
    // `CreateThread` below, only a certain "no" for both counts.
    let neither = alloc.is_none()
        && free.is_none()
        && crate::iat::is_imported(b"VirtualAlloc") == Some(false)
        && crate::iat::is_imported(b"VirtualFree") == Some(false);
    if neither {
        log!(s "the image imports neither VirtualAlloc nor VirtualFree, so there is no reservation to track");
    } else if alloc.is_none() || free.is_none() {
        // Tracking one of the pair would be worse than neither: an allocation whose
        // free is invisible, or vice versa. So `TRACKING` stays off, which makes the
        // one that is installed a pass-through and arms nothing.
        log!(s "VirtualAlloc/VirtualFree could not both be hooked - no heap reclaim");
        return false;
    }

    // File views are a second, independent source of growth. Losing them costs
    // reclaim coverage, not correctness, so a failure here is not fatal. A view is
    // only tracked while `REAL_UNMAP_VIEW` is set (see `map_view_hook`), so with half
    // of this pair the other half passes through.
    let map = unsafe { crate::iat::hook(b"MapViewOfFile", map_view_hook as *const c_void) };
    if let Some(m) = map {
        REAL_MAP_VIEW.store(m as usize, Ordering::SeqCst);
    }
    let unmap = unsafe { crate::iat::hook(b"UnmapViewOfFile", unmap_view_hook as *const c_void) };
    if let Some(u) = unmap {
        REAL_UNMAP_VIEW.store(u as usize, Ordering::SeqCst);
    }
    if map.is_none() || unmap.is_none() {
        log!(s "MapViewOfFile/UnmapViewOfFile not both hooked - mapped files will not be reclaimed");
    }

    // The thread guard is what makes a reset refusable rather than a gamble.
    // Without it a reset would have to be refused *always* to stay sound, so this
    // failing is worth a loud line even though nothing breaks yet.
    match unsafe { crate::iat::hook(b"CreateThread", create_thread_hook as *const c_void) } {
        Some(c) => REAL_CREATE_THREAD.store(c as usize, Ordering::SeqCst),
        // Not hooked, which is two different facts. An image that does not import
        // it cannot start a thread through the door the guard watches, so "none
        // alive" is the true answer for it. An import that exists but could not be
        // patched is a blind spot, and keeps refusing. See the module docs.
        None => match crate::iat::is_imported(b"CreateThread") {
            Some(false) if !imports_a_dll_crt_thread_start() => {
                NO_THREAD_IMPORT.store(true, Ordering::SeqCst);
                log!(s "the image imports no CreateThread, so the thread guard counts no live threads");
            }
            Some(false) => log!(s "the image starts threads through a DLL CRT (_beginthread[ex]) - \
                the reset cannot check for live threads"),
            _ => log!(s "CreateThread not hooked - the reset cannot check for live threads"),
        },
    }
    log_unwatched_thread_imports();
    hook_pooled_work();
    crate::threadpool::install();

    TRACKING.store(true, Ordering::SeqCst);
    true
}

// ---------------------------------------------------------------------------
// Work handed to the Windows thread pool
// ---------------------------------------------------------------------------
//
// lld's COFF driver opens and maps its inputs ahead of time through `std::async`,
// which the MSVC STL runs on the Windows thread pool (`CreateThreadpoolWork`): threads
// no `CreateThread` hook sees, and that outlive the job. A reset would restore the
// STL's and the job's memory underneath them. Unguarded, that shows in lld's test
// suite as a silent exit code 3 (the CRT's `abort` without LLVM's handler) on a
// worker's second or later job, never on its first.
//
// So the imports that hand work to a pool are hooked too. They do not track the work;
// using one at all after the snapshot makes the next reset refuse, and the worker is
// retired as for a live thread. Every hook takes seven pointer-sized arguments and
// passes them all on: under the x64 convention a callee ignores arguments it does
// not declare, and the extra ones read here are slots of the caller's own frame
// (home space and beyond), never written.
//
// Work *objects* (`CreateThreadpoolWork` and the calls on what it returns) are not on
// this list: [`crate::threadpool`] runs them on threads of its own that have
// ended before the reset, which is what `std::async` needs. It still refuses through
// [`note_pooled_work`] whenever it cannot show that sound, and everything below keeps
// refusing outright.

type Pass7 = unsafe extern "system" fn(usize, usize, usize, usize, usize, usize, usize) -> usize;

/// Set when a job handed work to a thread pool after the snapshot. Never cleared:
/// the worker it is set in is retired.
static POOLED_WORK: AtomicBool = AtomicBool::new(false);
/// The first import that set it, and why, for the refusal's message.
static POOLED_WORK_BY: std::sync::Mutex<(&str, &str)> = std::sync::Mutex::new(("?", ""));

const POOLED_WORK_IMPORTS: [&str; 8] = [
    "CreateThreadpool",
    "CreateThreadpoolTimer",
    "CreateThreadpoolWait",
    "CreateThreadpoolIo",
    "TrySubmitThreadpoolCallback",
    "QueueUserWorkItem",
    "RegisterWaitForSingleObject",
    "CreateTimerQueueTimer",
];

static REAL_POOLED: [AtomicUsize; 8] = [const { AtomicUsize::new(0) }; 8];

macro_rules! pooled_hook {
    ($name:ident, $i:expr) => {
        unsafe extern "system" fn $name(
            a: usize,
            b: usize,
            c: usize,
            d: usize,
            e: usize,
            f: usize,
            g: usize,
        ) -> usize {
            if ARMED.load(Ordering::Relaxed) {
                note_pooled_work(POOLED_WORK_IMPORTS[$i], "");
            }
            let real = REAL_POOLED[$i].load(Ordering::Relaxed);
            let call: Pass7 = unsafe { core::mem::transmute(real) };
            unsafe { call(a, b, c, d, e, f, g) }
        }
    };
}
pooled_hook!(pooled_hook_0, 0);
pooled_hook!(pooled_hook_1, 1);
pooled_hook!(pooled_hook_2, 2);
pooled_hook!(pooled_hook_3, 3);
pooled_hook!(pooled_hook_4, 4);
pooled_hook!(pooled_hook_5, 5);
pooled_hook!(pooled_hook_6, 6);
pooled_hook!(pooled_hook_7, 7);

fn hook_pooled_work() {
    let hooks: [Pass7; 8] = [
        pooled_hook_0,
        pooled_hook_1,
        pooled_hook_2,
        pooled_hook_3,
        pooled_hook_4,
        pooled_hook_5,
        pooled_hook_6,
        pooled_hook_7,
    ];
    // Installed before `main`, while the image runs nothing else: no call can come
    // through a patched slot before the original is stored.
    for (i, name) in POOLED_WORK_IMPORTS.iter().enumerate() {
        if let Some(real) = unsafe { crate::iat::hook(name.as_bytes(), hooks[i] as *const c_void) } {
            REAL_POOLED[i].store(real as usize, Ordering::SeqCst);
        }
    }
}

/// Make the next reset refuse: work went to a pool whose threads the reset cannot
/// see. `by` names the import, `why` (possibly empty) why it could not be emulated.
/// The first call wins the message; the flag is never cleared.
pub(crate) fn note_pooled_work(by: &'static str, why: &'static str) {
    if !POOLED_WORK.swap(true, Ordering::SeqCst) {
        *POOLED_WORK_BY.lock().unwrap_or_else(|e| e.into_inner()) = (by, why);
    }
}

/// Why a reset must be refused because of thread-pool work, if it must.
pub fn pooled_work_since_snapshot() -> Option<String> {
    POOLED_WORK.load(Ordering::SeqCst).then(|| {
        let (by, why) = *POOLED_WORK_BY.lock().unwrap_or_else(|e| e.into_inner());
        let why = if why.is_empty() { String::new() } else { format!(": {why}") };
        format!("the job handed work to a Windows thread pool ({by}{why}), whose threads the reset cannot see")
    })
}

/// The flag behind [`pooled_work_since_snapshot`], without the message: allocates
/// nothing and takes no lock, for [`crate::exits`].
pub(crate) fn pooled_work_noted() -> bool {
    POOLED_WORK.load(Ordering::SeqCst)
}

/// Whether the snapshot is armed, so that a job's work is the reset's business.
pub(crate) fn armed() -> bool {
    ARMED.load(Ordering::SeqCst)
}

/// Whether the thread guard can answer. When it cannot, a reset is refused rather
/// than taken on faith.
pub fn threads_are_tracked() -> bool {
    REAL_CREATE_THREAD.load(Ordering::SeqCst) != 0 || NO_THREAD_IMPORT.load(Ordering::SeqCst)
}

/// Whether the image takes `_beginthreadex` or `_beginthread` from a CRT DLL.
///
/// With a static CRT those are internal calls that end at the image's own
/// `CreateThread` import. With a DLL CRT they are imports, and the thread starts from
/// the CRT DLL's `CreateThread`, which no hook here sees — so for such an image the
/// absence of a `CreateThread` import proves nothing. Anything but a certain "no"
/// counts as yes.
fn imports_a_dll_crt_thread_start() -> bool {
    [&b"_beginthreadex"[..], b"_beginthread"]
        .iter()
        .any(|n| crate::iat::is_imported(n) != Some(false))
}

/// Imports that start code on another thread without passing through the
/// `CreateThread` import the guard watches. Logged at install, and nothing else:
/// whether a reset runs does not depend on them. See the module docs.
/// The thread-pool imports are watched in their own way: see
/// [`POOLED_WORK_IMPORTS`].
const UNWATCHED_THREAD_STARTS: [&str; 5] = [
    "CreateRemoteThread",
    "CreateRemoteThreadEx",
    "BindIoCompletionCallback",
    "_beginthreadex",
    "_beginthread",
];

/// One line naming which of [`UNWATCHED_THREAD_STARTS`] the image imports.
fn log_unwatched_thread_imports() {
    let mut l = Line::new();
    l.str("thread-starting imports the guard does not watch:");
    let mut any = false;
    for name in UNWATCHED_THREAD_STARTS {
        match crate::iat::is_imported(name.as_bytes()) {
            Some(false) => continue,
            Some(true) => l.str(" ").str(name),
            None => l.str(" ").str(name).str("(unknown)"),
        };
        any = true;
    }
    if !any {
        l.str(" none");
    }
}

pub fn denied_frees() -> u32 {
    DENIED_FREES.load(Ordering::SeqCst)
}

// ---------------------------------------------------------------------------
// Pinning and reclaim
// ---------------------------------------------------------------------------

/// One pinned reservation, for [`crate::snapshot`] to capture the contents of.
pub struct Pinned {
    pub base: usize,
}

/// Mark everything currently mapped as pinned and report the reservations, so the
/// snapshot can capture what is inside them.
///
/// `Err` means the tier split cannot be trusted and nothing should be armed:
/// either tracking never started, or the table overflowed *before* this point, in
/// which case some pre-snapshot region is unknown to us and its `heap_t` would go
/// unsnapshotted.
///
/// Views are pinned but not returned: their contents belong to a file, so
/// restoring them would be meaningless at best and would dirty a mapped page at
/// worst. Pinning them is still necessary — a pre-snapshot view that got unmapped
/// mid-job would leave the restored allocator pointing at it.
pub fn pin_all() -> Result<Vec<Pinned>, &'static str> {
    if !TRACKING.load(Ordering::SeqCst) {
        return Err("memory tracking is not installed");
    }
    if OVERFLOWED.load(Ordering::SeqCst) {
        return Err("the region table overflowed before the snapshot");
    }

    let mut out = Vec::new();
    {
        let _g = lock();
        let (regions, len) = unsafe { slots() };
        for r in regions.iter_mut().take(*len) {
            if r.kind == Kind::Free {
                continue;
            }
            r.pinned = true;
            if r.kind == Kind::Reservation {
                out.push(Pinned { base: r.base });
            }
        }
    }

    // Armed last, so nothing is half-classified: before this a free is passed
    // through and a new thread is ignored, after it a free may be denied and a new
    // thread is watched.
    ARMED.store(true, Ordering::SeqCst);
    Ok(out)
}

/// What one reset did with the job's memory.
#[derive(Default)]
pub struct Reclaimed {
    /// Reservations handed back to the OS.
    pub regions: u32,
    pub bytes: u64,
    pub views: u32,
    /// Releases the OS refused. Should always be zero; if it is not, something else
    /// in the process freed a region we thought we owned.
    pub failures: u32,
}

/// Release every reservation and unmap every view that appeared after the snapshot.
///
/// Must run *with* a restore, never alone: on its own this hands back memory the
/// allocator still believes it owns. [`crate::snapshot::reset`] is the only caller,
/// and it does both.
pub fn reclaim() -> Reclaimed {
    let mut stats = Reclaimed::default();
    if !ARMED.load(Ordering::SeqCst) {
        return stats;
    }

    let real_free = REAL_VIRTUAL_FREE.load(Ordering::SeqCst);
    let real_unmap = REAL_UNMAP_VIEW.load(Ordering::SeqCst);

    // Take this job's regions out of the table under the lock and dispose of them
    // after it is dropped: every disposal below is a syscall, and a refused one goes
    // back through [`insert`], which takes the lock itself. The list comes from this
    // DLL's own heap, never the image's allocator, and is sized before the lock so
    // that taking the regions out normally allocates nothing while holding it.
    let mut doomed: Vec<Region> = Vec::with_capacity({
        let _g = lock();
        *unsafe { slots() }.1
    });
    {
        let _g = lock();
        let (regions, len) = unsafe { slots() };
        let mut keep = 0usize;
        for i in 0..*len {
            let r = regions[i];
            if r.kind == Kind::Free {
                continue;
            }
            if r.pinned {
                regions[keep] = r;
                keep += 1;
            } else {
                doomed.push(r);
            }
        }
        *len = keep;
    }

    for r in doomed {
        let ok = match r.kind {
            Kind::Reservation if real_free != 0 => {
                let f: VirtualFreeFn = unsafe { core::mem::transmute(real_free) };
                // Size 0 with MEM_RELEASE: the OS releases the whole reservation,
                // which is the only form it accepts and the reason `size` above is
                // accounting rather than an input.
                let ok = unsafe { f(r.base as *mut c_void, 0, MEM_RELEASE) } != 0;
                if ok {
                    stats.regions += 1;
                    stats.bytes += r.size as u64;
                }
                ok
            }
            Kind::View if real_unmap != 0 => {
                let u: UnmapViewOfFileFn = unsafe { core::mem::transmute(real_unmap) };
                let ok = unsafe { u(r.base as *const c_void) } != 0;
                if ok {
                    stats.views += 1;
                }
                ok
            }
            // No real API to call through to, so the region cannot be released.
            // Keeping it means it is not silently forgotten and leaked twice over.
            _ => false,
        };
        if !ok {
            stats.failures += 1;
            // Back into the table, where the next reset tries again.
            insert(r);
        }
    }

    stats
}

// ---------------------------------------------------------------------------
// The hooks
// ---------------------------------------------------------------------------

/// Stand-in for the image's `VirtualAlloc`.
///
/// Records every reservation. A `MEM_COMMIT` without `MEM_RESERVE` commits inside a
/// reservation that is already tracked, so recording it would double-count and,
/// worse, create a second entry whose release would be attempted separately.
///
/// # Safety
///
/// Installed by [`install`] in place of `VirtualAlloc`, with its exact signature.
unsafe extern "system" fn virtual_alloc_hook(
    address: *mut c_void,
    size: usize,
    alloc_type: u32,
    protect: u32,
) -> *mut c_void {
    let real = REAL_VIRTUAL_ALLOC.load(Ordering::Relaxed);
    if real == 0 {
        return core::ptr::null_mut();
    }
    let f: VirtualAllocFn = unsafe { core::mem::transmute(real) };
    let p = unsafe { f(address, size, alloc_type, protect) };

    if !p.is_null() && alloc_type & MEM_RESERVE != 0 && TRACKING.load(Ordering::Relaxed) {
        insert(Region {
            base: p as usize,
            size: round_up(size, GRANULARITY),
            kind: Kind::Reservation,
            // Pinning is decided in one place, by `pin_all`. Anything arriving
            // after that is by definition this job's growth.
            pinned: false,
        });
    }
    p
}

/// Stand-in for the image's `VirtualFree`.
///
/// # Safety
///
/// Installed by [`install`] in place of `VirtualFree`, with its exact signature.
unsafe extern "system" fn virtual_free_hook(
    address: *mut c_void,
    size: usize,
    free_type: u32,
) -> BOOL {
    // Declined if pinned. The snapshot says this mapping exists and the restore will
    // put the allocator back into a state that agrees, so it has to still be here.
    // Reporting success is honest about the outcome the caller cares about: it asked
    // for memory to stop being its problem, and it has.
    if TRACKING.load(Ordering::Relaxed) && ARMED.load(Ordering::Relaxed) && is_pinned(address as usize)
    {
        DENIED_FREES.fetch_add(1, Ordering::Relaxed);
        return 1; // TRUE
    }

    let real = REAL_VIRTUAL_FREE.load(Ordering::Relaxed);
    if real == 0 {
        return 0; // FALSE
    }
    let f: VirtualFreeFn = unsafe { core::mem::transmute(real) };
    let ok = unsafe { f(address, size, free_type) };

    // Only a release ends the reservation. A decommit leaves it reserved, so the
    // entry must stay or the reset would never hand the address space back.
    if ok != 0 && free_type & MEM_RELEASE != 0 && TRACKING.load(Ordering::Relaxed) {
        forget(address as usize);
    }
    ok
}

/// Stand-in for the image's `MapViewOfFile`.
///
/// # Safety
///
/// Installed by [`install`] in place of `MapViewOfFile`, with its exact signature.
unsafe extern "system" fn map_view_hook(
    mapping: HANDLE,
    access: u32,
    offset_high: u32,
    offset_low: u32,
    bytes: usize,
) -> *mut c_void {
    let real = REAL_MAP_VIEW.load(Ordering::Relaxed);
    if real == 0 {
        return core::ptr::null_mut();
    }
    let f: MapViewOfFileFn = unsafe { core::mem::transmute(real) };
    let p = unsafe { f(mapping, access, offset_high, offset_low, bytes) };

    // Only with the unmap hook in place too: a view the tool unmaps where we cannot
    // see would stay in the table, and one we tracked could never be unmapped by
    // `reclaim`, which would count it a failure at every reset.
    if !p.is_null() && TRACKING.load(Ordering::Relaxed) && REAL_UNMAP_VIEW.load(Ordering::Relaxed) != 0
    {
        insert(Region {
            // `bytes == 0` means "to the end of the mapping", so the size is not
            // knowable here. Only the base is needed to unmap, and containment
            // lookups fall back to one page.
            base: p as usize,
            size: round_up(bytes, GRANULARITY),
            kind: Kind::View,
            pinned: false,
        });
    }
    p
}

/// Stand-in for the image's `UnmapViewOfFile`.
///
/// # Safety
///
/// Installed by [`install`] in place of `UnmapViewOfFile`, with its signature.
unsafe extern "system" fn unmap_view_hook(address: *const c_void) -> BOOL {
    if ARMED.load(Ordering::Relaxed) && is_pinned(address as usize) {
        DENIED_FREES.fetch_add(1, Ordering::Relaxed);
        return 1; // TRUE
    }
    let real = REAL_UNMAP_VIEW.load(Ordering::Relaxed);
    if real == 0 {
        return 0; // FALSE
    }
    let f: UnmapViewOfFileFn = unsafe { core::mem::transmute(real) };
    let ok = unsafe { f(address) };
    if ok != 0 && TRACKING.load(Ordering::Relaxed) {
        forget(address as usize);
    }
    ok
}

/// Stand-in for the image's `CreateThread`. Observes, and nothing else.
///
/// The static CRT's `_beginthreadex` — which is what `std::thread` becomes — ends
/// up here, so this sees LLVM's own threads and not only direct Win32 callers.
///
/// The handle is *duplicated* rather than remembered, because the one returned here
/// belongs to the caller and will be closed the moment it is done with it. A closed
/// handle cannot be waited on, and a handle value that has been recycled for
/// something else would answer a question about the wrong object.
///
/// # Safety
///
/// Installed by [`install`] in place of `CreateThread`, with its exact signature.
unsafe extern "system" fn create_thread_hook(
    attributes: *const c_void,
    stack_size: usize,
    start: *const c_void,
    parameter: *const c_void,
    flags: u32,
    id: *mut u32,
) -> HANDLE {
    let real = REAL_CREATE_THREAD.load(Ordering::Relaxed);
    if real == 0 {
        return core::ptr::null_mut();
    }
    let f: CreateThreadFn = unsafe { core::mem::transmute(real) };
    let h = unsafe { f(attributes, stack_size, start, parameter, flags, id) };

    // Only threads born after the snapshot matter: an older one's `heap_t` is inside
    // the pinned pool and comes back with everything else.
    if !h.is_null() && ARMED.load(Ordering::Relaxed) {
        remember_thread(h);
    }
    h
}

// ---------------------------------------------------------------------------
// The thread guard
// ---------------------------------------------------------------------------

/// Threads we can be watching at once.
///
/// Generous for the case that matters — one lld link starts one thread per core —
/// and pruned at every reset. Overflowing is not unsound, it just makes the guard
/// refuse until the table drains, which is the safe direction.
const MAX_TRACKED_THREADS: usize = 512;

struct ThreadTable {
    handles: core::cell::UnsafeCell<[isize; MAX_TRACKED_THREADS]>,
    len: core::cell::UnsafeCell<usize>,
}
unsafe impl Sync for ThreadTable {}

static THREAD_TABLE: ThreadTable = ThreadTable {
    handles: core::cell::UnsafeCell::new([0; MAX_TRACKED_THREADS]),
    len: core::cell::UnsafeCell::new(0),
};

static THREAD_LOCK: AtomicBool = AtomicBool::new(false);
static THREAD_TABLE_FULL: AtomicBool = AtomicBool::new(false);

struct ThreadGuard;

fn lock_threads() -> ThreadGuard {
    while THREAD_LOCK.swap(true, Ordering::Acquire) {
        core::hint::spin_loop();
    }
    ThreadGuard
}

impl Drop for ThreadGuard {
    fn drop(&mut self) {
        THREAD_LOCK.store(false, Ordering::Release);
    }
}

/// # Safety
/// The caller must hold [`THREAD_LOCK`].
unsafe fn thread_slots() -> (&'static mut [isize; MAX_TRACKED_THREADS], &'static mut usize) {
    unsafe { (&mut *THREAD_TABLE.handles.get(), &mut *THREAD_TABLE.len.get()) }
}

fn remember_thread(thread: HANDLE) {
    let mut copy: HANDLE = core::ptr::null_mut();
    let me = unsafe { GetCurrentProcess() };
    let ok = unsafe { DuplicateHandle(me, thread, me, &mut copy, 0, 0, DUPLICATE_SAME_ACCESS) };
    if ok == 0 || copy.is_null() {
        // Cannot watch what we cannot hold. Refusing every later reset is heavy
        // handed but it is the only sound response to a blind spot.
        if !THREAD_TABLE_FULL.swap(true, Ordering::SeqCst) {
            log!(s "could not duplicate a thread handle - resets will be refused");
        }
        return;
    }

    let _g = lock_threads();
    let (handles, len) = unsafe { thread_slots() };
    if *len >= MAX_TRACKED_THREADS {
        // Prune in place before giving up: most of these have long since exited.
        *len = compact_exited(handles, *len);
    }
    if *len >= MAX_TRACKED_THREADS {
        unsafe { CloseHandle(copy) };
        if !THREAD_TABLE_FULL.swap(true, Ordering::SeqCst) {
            log!(s "the thread table is full - resets will be refused");
        }
        return;
    }
    handles[*len] = copy as isize;
    *len += 1;
}

/// Drop the handles of threads that have exited, returning the new length.
///
/// # Safety-ish
/// The caller must hold [`THREAD_LOCK`].
fn compact_exited(handles: &mut [isize; MAX_TRACKED_THREADS], len: usize) -> usize {
    let mut keep = 0usize;
    for i in 0..len {
        let h = handles[i] as HANDLE;
        // Zero timeout: this is a question, not a wait. A thread object signals when
        // the thread has terminated, which is exactly the fact we need and the one
        // thing no amount of hooking exit paths can get wrong.
        if unsafe { WaitForSingleObject(h, 0) } == WAIT_OBJECT_0 {
            unsafe { CloseHandle(h) };
        } else {
            handles[keep] = handles[i];
            keep += 1;
        }
    }
    keep
}

/// Threads created since the snapshot that are still running.
///
/// `Err` means the question cannot be answered, which for a reset is the same as a
/// "yes" — see [`crate::snapshot::reset`].
pub fn live_threads_since_snapshot() -> Result<usize, &'static str> {
    if REAL_CREATE_THREAD.load(Ordering::SeqCst) == 0 {
        // No hook. Decided once at install: either the image has no such import,
        // and so no thread this guard could have seen exists, or the import could
        // not be patched and nothing can be said.
        return match NO_THREAD_IMPORT.load(Ordering::SeqCst) {
            true => Ok(0),
            false => Err("CreateThread is not hooked"),
        };
    }
    if THREAD_TABLE_FULL.load(Ordering::SeqCst) {
        return Err("the thread table overflowed, so live threads cannot be ruled out");
    }
    let _g = lock_threads();
    let (handles, len) = unsafe { thread_slots() };
    *len = compact_exited(handles, *len);
    Ok(*len)
}

fn is_pinned(addr: usize) -> bool {
    let _g = lock();
    let (regions, _) = unsafe { slots() };
    match unsafe { find(addr) } {
        Some(i) => regions[i].pinned,
        None => false,
    }
}

fn round_up(v: usize, to: usize) -> usize {
    v.saturating_add(to - 1) / to * to
}

/// Everything the report wants to say about tracking, as one line.
pub fn describe(l: &mut Line) {
    let _g = lock();
    let (regions, len) = unsafe { slots() };
    let mut pinned = 0u32;
    let mut pinned_bytes = 0u64;
    let mut live = 0u32;
    let mut live_bytes = 0u64;
    for r in regions.iter().take(*len) {
        match (r.kind, r.pinned) {
            (Kind::Free, _) => {}
            (_, true) => {
                pinned += 1;
                pinned_bytes += r.size as u64;
            }
            (_, false) => {
                live += 1;
                live_bytes += r.size as u64;
            }
        }
    }
    l.str("regions: ").dec(pinned as i64).str(" pinned (").dec((pinned_bytes / 1024) as i64);
    l.str(" KB), ").dec(live as i64).str(" reclaimable (").dec((live_bytes / 1024) as i64);
    l.str(" KB)");
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::System::Memory::{MEM_COMMIT, PAGE_READWRITE};

    /// These run in the *host's* process, where nothing is hooked, so they cover
    /// the bookkeeping rather than the interception. The interception is covered by
    /// the tests that run a real worker (`tests/test_buildozer_serve.py`).
    ///
    /// Every one of them mutates the same module statics — the region table,
    /// `ARMED`, the real API pointers — and cargo runs tests on a thread pool, so they
    /// have to take [`exclusive`] first. Without it they interleave and fail for
    /// reasons that have nothing to do with what they are testing, which is exactly
    /// the kind of flake that gets a real failure dismissed as noise.
    static TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// Serialize against the other tests and start from a clean slate.
    ///
    /// Cleaning up on *acquire* rather than on drop is deliberate: a test that
    /// panics still leaves the next one a known state, and a poisoned lock is
    /// recovered rather than cascading a single failure into every other test.
    fn exclusive() -> std::sync::MutexGuard<'static, ()> {
        let guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        reset_table();
        guard
    }

    fn reset_table() {
        let _g = lock();
        let (_, len) = unsafe { slots() };
        *len = 0;
        ARMED.store(false, Ordering::SeqCst);
        TRACKING.store(false, Ordering::SeqCst);
        OVERFLOWED.store(false, Ordering::SeqCst);
        for real in [&REAL_VIRTUAL_ALLOC, &REAL_VIRTUAL_FREE, &REAL_MAP_VIEW, &REAL_UNMAP_VIEW] {
            real.store(0, Ordering::SeqCst);
        }
    }

    /// Stand-ins for the real APIs, which `install` never fills in here. They touch
    /// no memory: the addresses the tests use are invented.
    unsafe extern "system" fn free_ok(_: *mut c_void, _: usize, _: u32) -> BOOL {
        1
    }
    unsafe extern "system" fn free_refused(_: *mut c_void, _: usize, _: u32) -> BOOL {
        0
    }
    unsafe extern "system" fn alloc_at(_: *mut c_void, _: usize, _: u32, _: u32) -> *mut c_void {
        0xB00_0000 as *mut c_void
    }
    unsafe extern "system" fn map_at(_: HANDLE, _: u32, _: u32, _: u32, _: usize) -> *mut c_void {
        0xA00_0000 as *mut c_void
    }
    unsafe extern "system" fn unmap_ok(_: *const c_void) -> BOOL {
        1
    }

    fn tracked(addr: usize) -> bool {
        let _g = lock();
        unsafe { find(addr) }.is_some()
    }

    fn reservation(base: usize, size: usize) -> Region {
        Region { base, size: round_up(size, GRANULARITY), kind: Kind::Reservation, pinned: false }
    }

    #[test]
    fn a_release_forgets_the_region_and_a_decommit_does_not() {
        let _x = exclusive();
        insert(reservation(0x1_0000, GRANULARITY));
        // A decommit names a page inside the reservation and leaves it reserved, so
        // the entry has to survive or the reset never releases the address space.
        assert!(!is_pinned(0x1_0000));
        {
            let _g = lock();
            assert!(unsafe { find(0x1_0000 + 4096) }.is_some(), "interior addresses match");
        }
        forget(0x1_0000);
        {
            let _g = lock();
            assert!(unsafe { find(0x1_0000) }.is_none());
        }
    }

    #[test]
    fn pinning_covers_what_exists_and_nothing_later() {
        let _x = exclusive();
        TRACKING.store(true, Ordering::SeqCst);
        insert(reservation(0x10_0000, 2 * GRANULARITY));
        insert(Region { base: 0x20_0000, size: GRANULARITY, kind: Kind::View, pinned: false });

        let pinned = pin_all().expect("tracking is on and nothing overflowed");
        // Views are pinned but deliberately not offered for content capture.
        assert_eq!(pinned.len(), 1);
        assert_eq!(pinned[0].base, 0x10_0000);
        assert!(is_pinned(0x10_0000));
        assert!(is_pinned(0x20_0000), "a pre-snapshot view is pinned too");

        insert(reservation(0x30_0000, GRANULARITY));
        assert!(!is_pinned(0x30_0000), "growth after the snapshot is reclaimable");
    }

    #[test]
    fn an_untracked_address_is_not_pinned() {
        // The failure mode this guards: treating "I have never heard of this" as
        // "this is mine and must not be freed", which would deny the tool's own
        // unrelated frees forever.
        let _x = exclusive();
        assert!(!is_pinned(0xDEAD_0000));
    }

    #[test]
    fn overflow_refuses_to_arm_rather_than_arming_partially() {
        let _x = exclusive();
        TRACKING.store(true, Ordering::SeqCst);
        OVERFLOWED.store(true, Ordering::SeqCst);
        assert!(pin_all().is_err(), "an unknown pre-snapshot region means an unsnapshotted heap");
    }

    #[test]
    fn reclaim_keeps_the_pinned_pool_and_releases_the_jobs_regions() {
        let _x = exclusive();
        REAL_VIRTUAL_FREE.store(free_ok as *const c_void as usize, Ordering::SeqCst);
        TRACKING.store(true, Ordering::SeqCst);
        insert(reservation(0x800_0000, 2 * GRANULARITY));
        pin_all().expect("tracking is on");
        insert(reservation(0x810_0000, 4 * GRANULARITY));
        insert(reservation(0x820_0000, 4 * GRANULARITY));

        let r = reclaim();
        assert_eq!((r.regions, r.bytes, r.failures), (2, 8 * GRANULARITY as u64, 0));
        assert!(is_pinned(0x800_0000), "the pinned pool stays in the table");
        assert!(!tracked(0x810_0000) && !tracked(0x820_0000));
    }

    #[test]
    fn a_release_the_os_refuses_is_counted_and_tried_again_at_the_next_reset() {
        let _x = exclusive();
        REAL_VIRTUAL_FREE.store(free_refused as *const c_void as usize, Ordering::SeqCst);
        TRACKING.store(true, Ordering::SeqCst);
        pin_all().expect("tracking is on");
        insert(reservation(0x900_0000, 4 * GRANULARITY));

        let r = reclaim();
        assert_eq!((r.regions, r.bytes, r.failures), (0, 0, 1));
        assert!(tracked(0x900_0000), "a refused region goes back into the table");

        REAL_VIRTUAL_FREE.store(free_ok as *const c_void as usize, Ordering::SeqCst);
        let r = reclaim();
        assert_eq!((r.regions, r.failures), (1, 0));
        assert!(!tracked(0x900_0000));
    }

    #[test]
    fn a_free_of_a_pinned_region_is_denied_and_any_other_goes_through() {
        let _x = exclusive();
        REAL_VIRTUAL_FREE.store(free_ok as *const c_void as usize, Ordering::SeqCst);
        TRACKING.store(true, Ordering::SeqCst);
        insert(reservation(0xA00_0000, 4 * GRANULARITY));
        // Before the snapshot nothing is pinned, so a free goes to the OS.
        unsafe { virtual_free_hook(0xA00_0000 as *mut c_void, 0, MEM_RELEASE) };
        assert!(!tracked(0xA00_0000), "a release before the snapshot forgets the region");

        insert(reservation(0xA00_0000, 4 * GRANULARITY));
        pin_all().expect("tracking is on");
        insert(reservation(0xA10_0000, 4 * GRANULARITY));
        let denied = denied_frees();
        assert_eq!(unsafe { virtual_free_hook(0xA00_0000 as *mut c_void, 0, MEM_RELEASE) }, 1);
        assert_eq!(denied_frees(), denied + 1, "a pinned region's release is declined");
        assert!(tracked(0xA00_0000), "and the region stays");
        unsafe { virtual_free_hook(0xA10_0000 as *mut c_void, 0, MEM_RELEASE) };
        assert!(!tracked(0xA10_0000), "the job's own region is released");
        assert_eq!(denied_frees(), denied + 1);
    }

    #[test]
    fn a_lone_hook_of_a_pair_passes_through_and_tracks_nothing() {
        // What `install` leaves when only one of a pair could be patched: its real
        // pointer stored, and the tracking that needs both halves off.
        let _x = exclusive();
        REAL_VIRTUAL_ALLOC.store(alloc_at as *const c_void as usize, Ordering::SeqCst);
        let p = unsafe {
            virtual_alloc_hook(core::ptr::null_mut(), GRANULARITY, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE)
        } as usize;
        assert_eq!(p, 0xB00_0000, "VirtualAlloc alone answers every call");
        assert!(!tracked(0xB00_0000), "and records nothing, with VirtualFree not hooked");

        // MapViewOfFile without UnmapViewOfFile, with the memory pair in place.
        TRACKING.store(true, Ordering::SeqCst);
        REAL_MAP_VIEW.store(map_at as *const c_void as usize, Ordering::SeqCst);
        let v = unsafe { map_view_hook(core::ptr::null_mut(), 0, 0, 0, GRANULARITY) };
        assert_eq!(v as usize, 0xA00_0000, "MapViewOfFile alone answers every call");
        assert!(!tracked(0xA00_0000), "a view nobody can unmap is not tracked");

        REAL_UNMAP_VIEW.store(unmap_ok as *const c_void as usize, Ordering::SeqCst);
        unsafe { map_view_hook(core::ptr::null_mut(), 0, 0, 0, GRANULARITY) };
        assert!(tracked(0xA00_0000), "with both hooks in, it is");
    }

    #[test]
    fn sizes_round_up_to_the_allocation_granularity() {
        assert_eq!(round_up(1, GRANULARITY), GRANULARITY);
        assert_eq!(round_up(GRANULARITY, GRANULARITY), GRANULARITY);
        assert_eq!(round_up(GRANULARITY + 1, GRANULARITY), 2 * GRANULARITY);
        assert_eq!(round_up(0, GRANULARITY), 0, "an unknown view size stays unknown");
    }
}
