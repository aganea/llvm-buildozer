//! Thread-pool work objects, run on threads that have ended before the reset.
//!
//! # Why
//!
//! `lld-link` opens every input through `std::async(std::launch::async, ...)`
//! ([Driver.cpp `createFutureForFile`](../../llvm-project/lld/COFF/Driver.cpp#L159)).
//! The statically linked MSVC STL runs that on the Windows thread pool, and the calls
//! are few and fixed (`taskscheduler.cpp`, `pplwin.h` in the VS 2026 STL sources):
//! `CreateThreadpoolWork(callback, chore, nullptr)`, one `SubmitThreadpoolWork`, and a
//! `CloseThreadpoolWork` made *from inside the callback*, when the chore deletes
//! itself. The futures are waited on with `std::mutex` and `std::condition_variable`,
//! never with `WaitForThreadpoolWorkCallbacks`. In an EXE the callback never calls
//! `FreeLibraryWhenCallbackReturns` (only when the STL lives in a DLL), but the import
//! is there.
//!
//! Real pool threads outlive the job and keep per-thread state that points into
//! memory the reset restores or releases: rpmalloc's thread heap in `initial-exec`
//! TLS, the CRT's per-thread data. Without this module, a job that touches a pool
//! makes its reset refuse ([`crate::heap::pooled_work_since_snapshot`]), so `lld-link`
//! would serve one job per worker: in lld's suite, almost one launch per job.
//!
//! # What this does instead
//!
//! Work objects are emulated. The handle the image gets is one of ours, and the
//! callbacks run on threads this module starts for the job through this DLL's own
//! `CreateThread` import, never the image's. At the reset the threads are told to
//! stop and are joined before anything is restored. A thread that started and ended
//! during the job is the case the thread guard already accepts: its exit ran the
//! image's own thread-exit code — the TLS callback that calls
//! `rpmalloc_thread_finalize`, and the FLS callbacks that free the CRT's per-thread
//! data — so nothing of it is left when memory is restored. No thread is kept across
//! a reset: its per-thread state in the image would be stale afterwards.
//!
//! Every object, the queue and the bookkeeping live in this DLL's heap (the process
//! heap), which the reset does not touch. The restore makes the image forget every
//! handle it was given, so all of a job's objects are freed at the reset, closed or
//! not; none is freed earlier, so a `CloseThreadpoolWork` from inside its own callback
//! frees nothing under it.
//!
//! # When the refusal stays
//!
//! Anything that cannot be shown sound passes through to the real function and makes
//! the next reset refuse ([`crate::heap::note_pooled_work`]):
//!
//! * a callback environment (`pcbe` not null): a private pool, a cleanup group, a
//!   library to keep loaded — none of it modelled;
//! * an image in which some entry point to a work object could be missed: each of the
//!   five handled imports must be imported once and hooked, or not at all, and none of
//!   the callback-instance functions not handled here
//!   (`SetEventWhenCallbackReturns`, `CallbackMayRunLong`, ...) nor ntdll's `Tp*` may
//!   be imported ([`install`] decides, once);
//! * a work object this module did not create (made before the snapshot, or by the
//!   real pool), when it is submitted;
//! * at the reset, a callback still running five seconds after the job ended (a job
//!   that returned with work outstanding that does not finish).
//!
//! Every other pool and timer import (`CreateThreadpool`, timers, waits, I/O,
//! `TrySubmitThreadpoolCallback`, `QueueUserWorkItem`, `RegisterWaitForSingleObject`,
//! `CreateTimerQueueTimer`) keeps refusing in [`crate::heap`].
//!
//! # Semantics kept
//!
//! One callback run per `SubmitThreadpoolWork`, in submission order, with
//! `(instance, context, work)`; callbacks of one object may run at once;
//! `WaitForThreadpoolWorkCallbacks(work, cancel)` blocks until the object's
//! outstanding callbacks end, after dropping the ones not started when asked to;
//! `CloseThreadpoolWork` lets submitted callbacks still run; and
//! `FreeLibraryWhenCallbackReturns` on an instance of ours frees the library after the
//! callback returns.
//!
//! Threads are started when work is queued and no thread is idle, up to the processor
//! count at once. Past that, a supervisor thread adds one every
//! [`STARVATION_TICK`] in which work stayed queued and no callback started or ended, up
//! to [`MAX_THREADS`], so that callbacks waiting on other queued callbacks cannot
//! deadlock where the real pool, which also grows under starvation, would not.
//!
//! Work still queued when the job has ended is dropped at the reset rather than run:
//! cold, the process exits after `main` returns and its pool's queued work dies with
//! it.
//!
//! # What it does not cover
//!
//! A pool function reached through `GetProcAddress` (lld-link imports it, for the
//! CRT's own optional APIs), or an import by ordinal, is not seen — the same blind spot
//! the `CreateThread` guard has. A callback that hands our instance to such a function
//! would crash rather than corrupt.

use core::ffi::c_void;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::collections::{BTreeMap, VecDeque};
use std::sync::{Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{CloseHandle, FreeLibrary, HANDLE, WAIT_OBJECT_0};
use windows_sys::Win32::System::Threading::{
    CreateThread, GetActiveProcessorCount, WaitForSingleObject, ALL_PROCESSOR_GROUPS,
};

/// `PTP_WORK_CALLBACK`: `(PTP_CALLBACK_INSTANCE, PVOID context, PTP_WORK)`.
type WorkCallback = unsafe extern "system" fn(*mut c_void, *mut c_void, *mut c_void);

/// Threads one job may have at most, the supervisor's limit. The real pool's default
/// maximum is 500; this is a backstop against a runaway, not a working figure.
const MAX_THREADS: usize = 256;

/// How long work may stay queued with every thread busy and no callback starting or
/// ending before the supervisor adds a thread.
const STARVATION_TICK: Duration = Duration::from_millis(250);

/// How long the reset waits for callbacks still running when the job ended. They are
/// normally in the tail of a callback whose result was already delivered (deleting
/// the chore, `CloseThreadpoolWork`), which takes microseconds.
const QUIESCE_TIMEOUT: Duration = Duration::from_secs(5);

/// Libraries one callback can ask to have freed as it returns. The API allows one; a
/// second is recorded rather than refused, a third refuses the reset.
const DLLS_PER_INSTANCE: usize = 2;

// ---------------------------------------------------------------------------
// The pool
// ---------------------------------------------------------------------------

/// One emulated `TP_WORK`. Its address is the handle the image holds.
struct Work {
    callback: usize,
    context: usize,
    /// Submitted and not started.
    pending: usize,
    /// Started and not returned.
    running: usize,
    closed: bool,
}

/// What one job did with the emulation, for the log.
#[derive(Default, Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct JobCounts {
    pub objects: usize,
    pub submitted: usize,
    pub ran: usize,
    pub threads: usize,
    /// Submissions dropped: still queued at the reset, cancelled by a wait, or made
    /// while the job was being stopped.
    pub dropped: usize,
}

/// The `PTP_CALLBACK_INSTANCE` a callback receives: a frame of the thread running
/// it, live exactly while its address is in [`State::instances`].
#[derive(Default)]
struct Instance {
    dlls: [AtomicUsize; DLLS_PER_INSTANCE],
}

struct State {
    works: BTreeMap<usize, Box<Work>>,
    queue: VecDeque<usize>,
    /// Every thread started for the job, workers and supervisor, as raw handles.
    threads: Vec<usize>,
    /// Worker threads started or starting that have not left their loop.
    workers: usize,
    /// `CreateThread` calls in flight. The reset waits for them, so that every thread
    /// that will exist has its handle in `threads` before the join.
    starting: usize,
    idle: usize,
    supervising: bool,
    stopping: bool,
    started: u64,
    finished: u64,
    /// Instances of the callbacks running now.
    instances: Vec<usize>,
    counts: JobCounts,
    /// Threads started without waiting; 0 until first needed, then the processor
    /// count.
    immediate: usize,
}

pub(crate) struct Pool {
    state: Mutex<State>,
    /// Idle workers wait here for work or for the stop.
    wake: Condvar,
    /// Callback ends, thread starts and exits: for waiters and for the reset.
    done: Condvar,
    /// The supervisor's clock, and its stop.
    tick: Condvar,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Submitted {
    Queued,
    /// The job is being stopped; nothing will run it.
    Dropped,
    /// Submitted after `CloseThreadpoolWork`, which is the caller's error.
    Closed,
    NotOurs,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum FreeLib {
    Recorded,
    /// More libraries than [`DLLS_PER_INSTANCE`].
    Full,
    NotOurs,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Role {
    Worker,
    Supervisor,
}

impl Pool {
    pub(crate) const fn new(immediate: usize) -> Pool {
        Pool {
            state: Mutex::new(State {
                works: BTreeMap::new(),
                queue: VecDeque::new(),
                threads: Vec::new(),
                workers: 0,
                starting: 0,
                idle: 0,
                supervising: false,
                stopping: false,
                started: 0,
                finished: 0,
                instances: Vec::new(),
                counts: JobCounts { objects: 0, submitted: 0, ran: 0, threads: 0, dropped: 0 },
                immediate,
            }),
            wake: Condvar::new(),
            done: Condvar::new(),
            tick: Condvar::new(),
        }
    }

    /// Nothing under this lock panics or calls into the image, so a poisoned lock
    /// can only come from a test; the state is still consistent.
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(crate) fn create(&self, callback: usize, context: usize) -> usize {
        let work = Box::new(Work { callback, context, pending: 0, running: 0, closed: false });
        let handle = &*work as *const Work as usize;
        let mut st = self.lock();
        st.works.insert(handle, work);
        st.counts.objects += 1;
        handle
    }

    pub(crate) fn submit(&'static self, handle: usize) -> Submitted {
        let mut st = self.lock();
        let stopping = st.stopping;
        match st.works.get_mut(&handle) {
            None => return Submitted::NotOurs,
            Some(w) if w.closed => return Submitted::Closed,
            Some(_) if stopping => {
                st.counts.dropped += 1;
                return Submitted::Dropped;
            }
            Some(w) => w.pending += 1,
        }
        st.queue.push_back(handle);
        st.counts.submitted += 1;
        if st.immediate == 0 {
            st.immediate = processors();
        }
        // A thread for every queued callback that no idle or starting one will take,
        // up to the processor count. Past it, the supervisor watches for starvation.
        let backlog = st.queue.len() > st.idle + st.starting;
        let worker = backlog && st.workers < st.immediate;
        if worker {
            st.workers += 1;
            st.starting += 1;
        }
        let supervise = backlog && !worker && !st.supervising;
        if supervise {
            st.supervising = true;
            st.starting += 1;
        }
        drop(st);
        self.wake.notify_one();
        if worker {
            self.start(Role::Worker);
        }
        if supervise {
            self.start(Role::Supervisor);
        }
        Submitted::Queued
    }

    pub(crate) fn wait(&self, handle: usize, cancel: bool) -> bool {
        let mut st = self.lock();
        if !st.works.contains_key(&handle) {
            return false;
        }
        if cancel {
            let before = st.queue.len();
            st.queue.retain(|&h| h != handle);
            let dropped = before - st.queue.len();
            st.counts.dropped += dropped;
            if let Some(w) = st.works.get_mut(&handle) {
                w.pending -= dropped;
            }
        }
        while st.works.get(&handle).is_some_and(|w| w.pending + w.running > 0) {
            st = self.done.wait(st).unwrap_or_else(|e| e.into_inner());
        }
        true
    }

    pub(crate) fn close(&self, handle: usize) -> bool {
        match self.lock().works.get_mut(&handle) {
            Some(w) => {
                w.closed = true;
                true
            }
            None => false,
        }
    }

    pub(crate) fn free_library_when_returns(&self, instance: usize, module: usize) -> FreeLib {
        let st = self.lock();
        if !st.instances.contains(&instance) {
            return FreeLib::NotOurs;
        }
        // Listed, so its callback is running and its frame is live: `run_one` takes
        // it out of the list, under this lock, before that frame ends.
        let instance = unsafe { &*(instance as *const Instance) };
        for slot in &instance.dlls {
            if slot.compare_exchange(0, module, Ordering::SeqCst, Ordering::SeqCst).is_ok() {
                return FreeLib::Recorded;
            }
        }
        FreeLib::Full
    }

    fn start(&'static self, role: Role) {
        let entry: unsafe extern "system" fn(*mut c_void) -> u32 = match role {
            Role::Worker => worker_main,
            Role::Supervisor => supervisor_main,
        };
        // This DLL's own import: the image's `CreateThread` hook would count the
        // thread as the job's, and it is not.
        let h = unsafe {
            CreateThread(
                core::ptr::null(),
                0,
                Some(entry),
                self as *const Pool as *const c_void,
                0,
                core::ptr::null_mut(),
            )
        };
        let mut st = self.lock();
        st.starting -= 1;
        if h.is_null() {
            match role {
                Role::Worker => st.workers -= 1,
                Role::Supervisor => st.supervising = false,
            }
            let stranded = role == Role::Worker && st.workers == 0 && !st.queue.is_empty();
            drop(st);
            self.done.notify_all();
            static SAID: AtomicBool = AtomicBool::new(false);
            if !SAID.swap(true, Ordering::Relaxed) {
                log!(s "CreateThread failed for a thread-pool emulation thread");
            }
            // With no thread at all, queued work would never run. Run it here,
            // which is what a caller of `std::async` can least tell apart from a
            // thread, rather than leave a future that never becomes ready.
            if stranded {
                self.run_inline();
            }
            return;
        }
        st.threads.push(h as usize);
        st.counts.threads += 1;
        drop(st);
        self.done.notify_all();
    }

    fn run_inline(&self) {
        let mut st = self.lock();
        while st.workers == 0 && !st.stopping {
            let Some(h) = st.queue.pop_front() else { break };
            st = self.run_one(st, h);
        }
    }

    fn work(&self) {
        let mut st = self.lock();
        while !st.stopping {
            match st.queue.pop_front() {
                Some(h) => st = self.run_one(st, h),
                None => {
                    st.idle += 1;
                    st = self.wake.wait(st).unwrap_or_else(|e| e.into_inner());
                    st.idle -= 1;
                }
            }
        }
        st.workers -= 1;
        drop(st);
        self.done.notify_all();
    }

    /// Run one queued callback with the lock dropped, and take the lock back.
    fn run_one<'a>(&'a self, mut st: MutexGuard<'a, State>, handle: usize) -> MutexGuard<'a, State> {
        let Some(w) = st.works.get_mut(&handle) else { return st };
        w.pending -= 1;
        w.running += 1;
        let (callback, context) = (w.callback, w.context);
        st.started += 1;
        let instance = Instance::default();
        let at = &instance as *const Instance as usize;
        st.instances.push(at);
        drop(st);

        let f: WorkCallback = unsafe { core::mem::transmute(callback) };
        unsafe { f(at as *mut c_void, context as *mut c_void, handle as *mut c_void) };

        self.lock().instances.retain(|&i| i != at);
        // What the callback asked to have done as it returns, now that it has.
        for dll in &instance.dlls {
            let m = dll.load(Ordering::SeqCst);
            if m != 0 {
                unsafe { FreeLibrary(m as *mut c_void) };
            }
        }
        let mut st = self.lock();
        if let Some(w) = st.works.get_mut(&handle) {
            w.running -= 1;
        }
        st.finished += 1;
        st.counts.ran += 1;
        self.done.notify_all();
        st
    }

    fn supervise(&'static self) {
        let mut st = self.lock();
        let mut seen = (st.started, st.finished);
        while !st.stopping {
            st = self.tick.wait_timeout(st, STARVATION_TICK).unwrap_or_else(|e| e.into_inner()).0;
            if st.stopping {
                break;
            }
            let now = (st.started, st.finished);
            let starved = !st.queue.is_empty()
                && st.idle + st.starting == 0
                && now == seen
                && st.workers < MAX_THREADS;
            seen = now;
            if starved {
                st.workers += 1;
                st.starting += 1;
                drop(st);
                self.start(Role::Worker);
                st = self.lock();
            }
        }
        st.supervising = false;
        drop(st);
        self.done.notify_all();
    }

    /// Stop the job's work: drop what is queued, let what runs finish, and join every
    /// thread. `Err` when that did not happen within `timeout`; the threads are then
    /// still there, and a reset must not run.
    ///
    /// Submissions are dropped from here until [`Pool::resume`] or [`Pool::release`].
    pub(crate) fn quiesce(&self, timeout: Duration) -> Result<JobCounts, String> {
        let deadline = Instant::now() + timeout;
        let mut st = self.lock();
        st.stopping = true;
        let dropped = st.queue.len();
        while let Some(h) = st.queue.pop_front() {
            if let Some(w) = st.works.get_mut(&h) {
                w.pending -= 1;
            }
        }
        st.counts.dropped += dropped;
        self.wake.notify_all();
        self.tick.notify_all();
        self.done.notify_all();
        while st.starting > 0 {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(still_running(&st, timeout));
            }
            st = self.done.wait_timeout(st, left).unwrap_or_else(|e| e.into_inner()).0;
        }
        let threads = st.threads.clone();
        drop(st);
        for h in threads {
            let left = deadline.saturating_duration_since(Instant::now());
            let ms = left.as_millis().min(u32::MAX as u128 - 1) as u32;
            if unsafe { WaitForSingleObject(h as HANDLE, ms) } != WAIT_OBJECT_0 {
                return Err(still_running(&self.lock(), timeout));
            }
        }
        Ok(self.lock().counts)
    }

    /// Take submissions again after a [`Pool::quiesce`] that was not followed by a
    /// reset: the worker is being retired, and whatever still runs in it should not
    /// wait forever on work that is silently dropped.
    pub(crate) fn resume(&self) {
        self.lock().stopping = false;
    }

    /// Free everything of the job. Only after a [`Pool::quiesce`] that succeeded: no
    /// thread of ours is left, and the restore that follows makes the image forget
    /// every handle.
    pub(crate) fn release(&self) -> JobCounts {
        let mut st = self.lock();
        for h in st.threads.drain(..) {
            unsafe { CloseHandle(h as HANDLE) };
        }
        let works = core::mem::take(&mut st.works);
        st.queue.clear();
        st.instances.clear();
        st.workers = 0;
        st.idle = 0;
        st.supervising = false;
        st.stopping = false;
        let counts = core::mem::take(&mut st.counts);
        drop(st);
        drop(works);
        counts
    }
}

fn still_running(st: &State, timeout: Duration) -> String {
    let running: usize = st.works.values().map(|w| w.running).sum();
    format!(
        "{running} thread-pool callback(s) of the job were still running {} ms after it ended",
        timeout.as_millis()
    )
}

fn processors() -> usize {
    (unsafe { GetActiveProcessorCount(ALL_PROCESSOR_GROUPS) } as usize).clamp(1, MAX_THREADS)
}

unsafe extern "system" fn worker_main(pool: *mut c_void) -> u32 {
    let pool = unsafe { &*(pool as *const Pool) };
    pool.work();
    0
}

unsafe extern "system" fn supervisor_main(pool: *mut c_void) -> u32 {
    // `start` passes a `&'static Pool`.
    let pool: &'static Pool = unsafe { &*(pool as *const Pool) };
    pool.supervise();
    0
}

// ---------------------------------------------------------------------------
// The hooks
// ---------------------------------------------------------------------------

static POOL: Pool = Pool::new(0);

type CreateFn = unsafe extern "system" fn(usize, usize, usize) -> usize;
type SubmitFn = unsafe extern "system" fn(usize);
type WaitFn = unsafe extern "system" fn(usize, i32);
type CloseFn = unsafe extern "system" fn(usize);
type FreeLibFn = unsafe extern "system" fn(usize, usize);

static REAL_CREATE: AtomicUsize = AtomicUsize::new(0);
static REAL_SUBMIT: AtomicUsize = AtomicUsize::new(0);
static REAL_WAIT: AtomicUsize = AtomicUsize::new(0);
static REAL_CLOSE: AtomicUsize = AtomicUsize::new(0);
static REAL_FREE_LIBRARY: AtomicUsize = AtomicUsize::new(0);

/// Why this image's work objects cannot be emulated, decided at [`install`]; empty
/// when they can.
static UNSUPPORTED: Mutex<&str> = Mutex::new("");

/// Set by [`arm`], with the snapshot: only a worker that resets has a reset to join
/// the threads at.
static ARMED: AtomicBool = AtomicBool::new(false);

macro_rules! handled {
    ($n:literal) => {
        ($n, concat!("the image imports ", $n, " more than once, or it could not be hooked"))
    };
}
macro_rules! unhandled {
    ($n:literal) => {
        ($n, concat!("the image imports ", $n, ", which the emulation does not handle"))
    };
}

/// The imports through which the image reaches a work object, and what it means when
/// one is not as required.
const HANDLED: [(&str, &str); 5] = [
    handled!("CreateThreadpoolWork"),
    handled!("SubmitThreadpoolWork"),
    handled!("WaitForThreadpoolWorkCallbacks"),
    handled!("CloseThreadpoolWork"),
    handled!("FreeLibraryWhenCallbackReturns"),
];

/// Imports that would take an emulated instance or work object somewhere the
/// emulation does not follow. None may be imported.
const UNHANDLED: [(&str, &str); 17] = [
    unhandled!("SetEventWhenCallbackReturns"),
    unhandled!("ReleaseSemaphoreWhenCallbackReturns"),
    unhandled!("ReleaseMutexWhenCallbackReturns"),
    unhandled!("LeaveCriticalSectionWhenCallbackReturns"),
    unhandled!("CallbackMayRunLong"),
    unhandled!("DisassociateCurrentThreadFromCallback"),
    unhandled!("TpAllocWork"),
    unhandled!("TpPostWork"),
    unhandled!("TpReleaseWork"),
    unhandled!("TpWaitForWork"),
    unhandled!("TpCallbackMayRunLong"),
    unhandled!("TpDisassociateCallback"),
    unhandled!("TpCallbackUnloadDllOnCompletion"),
    unhandled!("TpCallbackSetEventOnCompletion"),
    unhandled!("TpCallbackReleaseSemaphoreOnCompletion"),
    unhandled!("TpCallbackReleaseMutexOnCompletion"),
    unhandled!("TpCallbackLeaveCriticalSectionOnCompletion"),
];

/// Hook the work-object imports and decide, once, whether this image's work objects
/// can be emulated. Called from [`crate::heap::install`], in `DllMain`, before the
/// image runs: nothing here allocates.
pub fn install() {
    let hooks: [(&AtomicUsize, *const c_void); 5] = [
        (&REAL_CREATE, create_hook as *const c_void),
        (&REAL_SUBMIT, submit_hook as *const c_void),
        (&REAL_WAIT, wait_hook as *const c_void),
        (&REAL_CLOSE, close_hook as *const c_void),
        (&REAL_FREE_LIBRARY, free_library_hook as *const c_void),
    ];
    let mut why: &'static str = "";
    for (i, (real, hook)) in hooks.iter().enumerate() {
        let (name, problem) = HANDLED[i];
        // `hook` logs a missing import itself, which is the common case for `Wait`.
        if crate::iat::is_imported(name.as_bytes()) == Some(true) {
            if let Some(r) = unsafe { crate::iat::hook(name.as_bytes(), *hook) } {
                real.store(r as usize, Ordering::SeqCst);
            }
        }
        let hooked = real.load(Ordering::SeqCst) != 0;
        // Not imported, or hooked — which `iat::hook` only reports when every slot of
        // the import is redirected. A directory that could not be read in full is
        // neither.
        let fine = match crate::iat::import_count(name.as_bytes()) {
            Some(0) => true,
            Some(_) => hooked,
            None => false,
        };
        if !fine && why.is_empty() {
            why = problem;
        }
    }
    if why.is_empty() {
        for (name, problem) in UNHANDLED {
            if crate::iat::import_count(name.as_bytes()) != Some(0) {
                why = problem;
                break;
            }
        }
    }
    *UNSUPPORTED.lock().unwrap_or_else(|e| e.into_inner()) = why;
    if REAL_CREATE.load(Ordering::SeqCst) == 0 {
        return; // no work objects to speak of
    }
    if why.is_empty() {
        log!(s "thread-pool work objects will run on threads the reset joins");
    } else {
        log!(s "thread-pool work objects cannot be emulated (", s why, s ") - a job that uses one retires its worker");
    }
}

/// Start emulating, now that a snapshot is armed. From [`crate::snapshot::arm`]'s
/// success path.
pub fn arm() {
    ARMED.store(true, Ordering::SeqCst);
}

/// Why a new work object is not emulated, or `None` when it is.
fn why_not(environ: usize) -> Option<&'static str> {
    let unsupported = *UNSUPPORTED.lock().unwrap_or_else(|e| e.into_inner());
    if !unsupported.is_empty() {
        return Some(unsupported);
    }
    if !ARMED.load(Ordering::SeqCst) {
        return Some("no snapshot is armed to join the emulation's threads at");
    }
    if environ != 0 {
        return Some("with a callback environment, which the emulation does not model");
    }
    None
}

/// Stand-in for `CreateThreadpoolWork(pfnwk, pv, pcbe)`.
unsafe extern "system" fn create_hook(callback: usize, context: usize, environ: usize) -> usize {
    if crate::heap::armed() {
        match why_not(environ) {
            None => return POOL.create(callback, context),
            Some(why) => crate::heap::note_pooled_work("CreateThreadpoolWork", why),
        }
    }
    let real: CreateFn = unsafe { core::mem::transmute(REAL_CREATE.load(Ordering::Relaxed)) };
    unsafe { real(callback, context, environ) }
}

/// Stand-in for `SubmitThreadpoolWork(pwk)`.
unsafe extern "system" fn submit_hook(work: usize) {
    match POOL.submit(work) {
        Submitted::Queued | Submitted::Dropped => {}
        Submitted::Closed => {
            static SAID: AtomicBool = AtomicBool::new(false);
            if !SAID.swap(true, Ordering::Relaxed) {
                log!(s "SubmitThreadpoolWork on a closed work object - ignored");
            }
        }
        Submitted::NotOurs => {
            if crate::heap::armed() {
                crate::heap::note_pooled_work(
                    "SubmitThreadpoolWork",
                    "of a work object the emulation did not create",
                );
            }
            let real: SubmitFn = unsafe { core::mem::transmute(REAL_SUBMIT.load(Ordering::Relaxed)) };
            unsafe { real(work) }
        }
    }
}

/// Stand-in for `WaitForThreadpoolWorkCallbacks(pwk, fCancelPendingCallbacks)`.
unsafe extern "system" fn wait_hook(work: usize, cancel: i32) {
    if !POOL.wait(work, cancel != 0) {
        let real: WaitFn = unsafe { core::mem::transmute(REAL_WAIT.load(Ordering::Relaxed)) };
        unsafe { real(work, cancel) }
    }
}

/// Stand-in for `CloseThreadpoolWork(pwk)`.
unsafe extern "system" fn close_hook(work: usize) {
    if !POOL.close(work) {
        let real: CloseFn = unsafe { core::mem::transmute(REAL_CLOSE.load(Ordering::Relaxed)) };
        unsafe { real(work) }
    }
}

/// Stand-in for `FreeLibraryWhenCallbackReturns(pci, mod)`.
unsafe extern "system" fn free_library_hook(instance: usize, module: usize) {
    match POOL.free_library_when_returns(instance, module) {
        FreeLib::Recorded => {}
        // The library keeps one reference it should have lost; nothing is unloaded
        // under anybody.
        FreeLib::Full => crate::heap::note_pooled_work(
            "FreeLibraryWhenCallbackReturns",
            "more libraries for one callback than the emulation records",
        ),
        FreeLib::NotOurs => {
            let real: FreeLibFn =
                unsafe { core::mem::transmute(REAL_FREE_LIBRARY.load(Ordering::Relaxed)) };
            unsafe { real(instance, module) }
        }
    }
}

// ---------------------------------------------------------------------------
// The reset's side
// ---------------------------------------------------------------------------

/// Whether a job's callback is queued, running or about to get a thread: then a
/// `main` that ends the process leaves work behind that a cold process's exit
/// would have killed mid-flight, and [`crate::exits`] does not take it back.
pub fn busy() -> bool {
    let st = POOL.lock();
    !st.instances.is_empty() || !st.queue.is_empty() || st.starting > 0
}

/// Stop the job's emulated work and join its threads. See [`Pool::quiesce`].
pub fn quiesce() -> Result<(), String> {
    POOL.quiesce(QUIESCE_TIMEOUT).map(|_| ())
}

/// The reset was refused after [`quiesce`]: let the retiring worker's pool run again.
pub fn resume() {
    POOL.resume()
}

/// The reset goes ahead: free every object of the job.
pub fn release() {
    let c = POOL.release();
    if c.objects == 0 {
        return;
    }
    static FIRST: AtomicBool = AtomicBool::new(false);
    if c.dropped > 0 || !FIRST.swap(true, Ordering::Relaxed) {
        let mut l = crate::log::Line::new();
        l.str("thread-pool work emulated: ").dec(c.objects as i64).str(" object(s), ");
        l.dec(c.submitted as i64).str(" submission(s), ").dec(c.ran as i64);
        l.str(" callback(s) run on ").dec(c.threads as i64).str(" thread(s), ");
        l.dec(c.dropped as i64).str(" dropped");
    }
}

#[cfg(test)]
mod tests {
    //! These run the pool itself in the host's test process, with a private [`Pool`]
    //! per test, so they need no hook and no snapshot and cannot disturb each other.
    use super::*;
    use std::sync::atomic::AtomicU32;

    fn pool(immediate: usize) -> &'static Pool {
        Box::leak(Box::new(Pool::new(immediate)))
    }

    /// A callback context: a counter, and an optional gate the callback waits at.
    struct Ctx {
        ran: AtomicU32,
        args_ok: AtomicBool,
        gate: Mutex<bool>,
        opened: Condvar,
        inside: AtomicU32,
        peak_inside: AtomicU32,
        expect_work: AtomicUsize,
    }

    fn ctx() -> &'static Ctx {
        Box::leak(Box::new(Ctx {
            ran: AtomicU32::new(0),
            args_ok: AtomicBool::new(true),
            gate: Mutex::new(true),
            opened: Condvar::new(),
            inside: AtomicU32::new(0),
            peak_inside: AtomicU32::new(0),
            expect_work: AtomicUsize::new(0),
        }))
    }

    impl Ctx {
        fn close_gate(&self) {
            *self.gate.lock().unwrap() = false;
        }
        fn open_gate(&self) {
            *self.gate.lock().unwrap() = true;
            self.opened.notify_all();
        }
    }

    unsafe extern "system" fn count(instance: *mut c_void, context: *mut c_void, work: *mut c_void) {
        let c = unsafe { &*(context as *const Ctx) };
        let expect = c.expect_work.load(Ordering::SeqCst);
        if instance.is_null() || (expect != 0 && work as usize != expect) {
            c.args_ok.store(false, Ordering::SeqCst);
        }
        let now = c.inside.fetch_add(1, Ordering::SeqCst) + 1;
        c.peak_inside.fetch_max(now, Ordering::SeqCst);
        let mut open = c.gate.lock().unwrap();
        while !*open {
            open = c.opened.wait(open).unwrap();
        }
        drop(open);
        c.inside.fetch_sub(1, Ordering::SeqCst);
        c.ran.fetch_add(1, Ordering::SeqCst);
    }

    fn wait_until(what: &str, f: impl Fn() -> bool) {
        let end = Instant::now() + Duration::from_secs(10);
        while !f() {
            assert!(Instant::now() < end, "timed out waiting until {what}");
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    #[test]
    fn one_callback_runs_per_submission_with_its_arguments() {
        let p = pool(4);
        let c = ctx();
        let w = p.create(count as *const () as usize, c as *const Ctx as usize);
        c.expect_work.store(w, Ordering::SeqCst);
        for _ in 0..100 {
            assert_eq!(p.submit(w), Submitted::Queued);
        }
        assert!(p.wait(w, false));
        assert_eq!(c.ran.load(Ordering::SeqCst), 100);
        assert!(c.args_ok.load(Ordering::SeqCst), "instance, context and work as the API passes them");
        let counts = p.quiesce(Duration::from_secs(5)).expect("nothing is running");
        assert_eq!((counts.objects, counts.submitted, counts.ran, counts.dropped), (1, 100, 100, 0));
        // Four workers at most, and the supervisor once they are all busy.
        assert!(counts.threads >= 1 && counts.threads <= 5, "{} threads for 4 allowed", counts.threads);
        p.release();
    }

    #[test]
    fn callbacks_of_one_object_run_at_the_same_time() {
        let p = pool(4);
        let c = ctx();
        c.close_gate();
        let w = p.create(count as *const () as usize, c as *const Ctx as usize);
        for _ in 0..3 {
            p.submit(w);
        }
        wait_until("three callbacks are inside at once", || c.inside.load(Ordering::SeqCst) == 3);
        c.open_gate();
        p.wait(w, false);
        assert_eq!(c.peak_inside.load(Ordering::SeqCst), 3);
        p.quiesce(Duration::from_secs(5)).unwrap();
        p.release();
    }

    #[test]
    fn a_cancelling_wait_drops_what_has_not_started_and_waits_for_what_has() {
        let p = pool(1);
        let c = ctx();
        c.close_gate();
        let w = p.create(count as *const () as usize, c as *const Ctx as usize);
        for _ in 0..5 {
            p.submit(w);
        }
        wait_until("the one thread is inside the first callback", || c.inside.load(Ordering::SeqCst) == 1);
        let waiter = std::thread::spawn(move || p.wait(w, true));
        // The waiter cannot return while the first callback runs.
        std::thread::sleep(Duration::from_millis(50));
        assert!(!waiter.is_finished());
        c.open_gate();
        assert!(waiter.join().unwrap());
        assert_eq!(c.ran.load(Ordering::SeqCst), 1, "the four queued ones were cancelled");
        let counts = p.quiesce(Duration::from_secs(5)).unwrap();
        assert_eq!(counts.dropped, 4);
        p.release();
    }

    /// The STL's shape: the callback closes its own work object as it finishes.
    unsafe extern "system" fn close_self(_: *mut c_void, context: *mut c_void, work: *mut c_void) {
        let (p, ran) = unsafe { &*(context as *const (&'static Pool, AtomicU32)) };
        assert!(p.close(work as usize));
        ran.fetch_add(1, Ordering::SeqCst);
    }

    #[test]
    fn closing_from_inside_the_callback_frees_nothing_under_it() {
        let p = pool(2);
        let ctx: &'static (&'static Pool, AtomicU32) = Box::leak(Box::new((p, AtomicU32::new(0))));
        let w = p.create(close_self as *const () as usize, ctx as *const _ as usize);
        p.submit(w);
        wait_until("the callback ran", || ctx.1.load(Ordering::SeqCst) == 1);
        assert_eq!(p.submit(w), Submitted::Closed, "a closed object takes no more work");
        assert!(p.wait(w, false), "still known until the reset");
        p.quiesce(Duration::from_secs(5)).unwrap();
        p.release();
        assert_eq!(p.submit(w), Submitted::NotOurs, "the reset forgets it");
    }

    #[test]
    fn the_reset_drops_queued_work_and_joins_every_thread() {
        let p = pool(1);
        let c = ctx();
        c.close_gate();
        let w = p.create(count as *const () as usize, c as *const Ctx as usize);
        for _ in 0..3 {
            p.submit(w);
        }
        wait_until("the first callback started", || c.inside.load(Ordering::SeqCst) == 1);
        // A callback still running at the reset is waited for, up to the timeout.
        let err = p.quiesce(Duration::from_millis(100)).unwrap_err();
        assert!(err.contains("1 thread-pool callback(s)"), "{err}");
        assert_eq!(p.submit(w), Submitted::Dropped, "nothing is taken while stopping");
        c.open_gate();
        let counts = p.quiesce(Duration::from_secs(5)).expect("the callback ended");
        assert_eq!(c.ran.load(Ordering::SeqCst), 1, "the two queued ones were dropped");
        assert_eq!(counts.dropped, 3, "two queued, one submitted while stopping");
        {
            let st = p.lock();
            assert_eq!((st.workers, st.starting, st.supervising), (0, 0, false));
        }
        p.release();
        assert!(p.lock().threads.is_empty() && p.lock().works.is_empty());

        // The next job starts from nothing and works.
        let c2 = ctx();
        let w2 = p.create(count as *const () as usize, c2 as *const Ctx as usize);
        p.submit(w2);
        p.wait(w2, false);
        assert_eq!(c2.ran.load(Ordering::SeqCst), 1);
        p.quiesce(Duration::from_secs(5)).unwrap();
        p.release();
    }

    #[test]
    fn a_reset_with_nothing_to_do_is_immediate() {
        let p = pool(1);
        let started = Instant::now();
        assert_eq!(p.quiesce(Duration::from_secs(5)), Ok(JobCounts::default()));
        p.release();
        assert!(started.elapsed() < Duration::from_millis(100));
    }

    /// Submit a second object's callback and wait for it, the way nested `std::async`
    /// does: with one thread, only the supervisor can get it run.
    unsafe extern "system" fn nested(_: *mut c_void, context: *mut c_void, _: *mut c_void) {
        let (p, inner, c) = unsafe { &*(context as *const (&'static Pool, AtomicUsize, &'static Ctx)) };
        let w = inner.load(Ordering::SeqCst);
        p.submit(w);
        p.wait(w, false);
        c.ran.fetch_add(100, Ordering::SeqCst);
    }

    #[test]
    fn a_callback_waiting_on_queued_work_gets_another_thread() {
        let p = pool(1);
        let c = ctx();
        let ctx: &'static (&'static Pool, AtomicUsize, &'static Ctx) =
            Box::leak(Box::new((p, AtomicUsize::new(0), c)));
        let inner = p.create(count as *const () as usize, c as *const Ctx as usize);
        ctx.1.store(inner, Ordering::SeqCst);
        let outer = p.create(nested as *const () as usize, ctx as *const _ as usize);
        p.submit(outer);
        assert!(p.wait(outer, false));
        assert_eq!(c.ran.load(Ordering::SeqCst), 101);
        let counts = p.quiesce(Duration::from_secs(5)).unwrap();
        assert_eq!(counts.threads, 3, "one worker, the supervisor, and the worker it added");
        p.release();
    }

    unsafe extern "system" fn ask_free_library(instance: *mut c_void, context: *mut c_void, _: *mut c_void) {
        let (p, seen) = unsafe { &*(context as *const (&'static Pool, Mutex<Vec<FreeLib>>)) };
        let mut v = seen.lock().unwrap();
        // A module handle the test holds a reference of its own to, so freeing this
        // one cannot unload anything.
        let m = module() as usize;
        v.push(p.free_library_when_returns(instance as usize, m));
        v.push(p.free_library_when_returns(instance as usize, m));
        v.push(p.free_library_when_returns(instance as usize, m));
        v.push(p.free_library_when_returns(instance as usize + 8, m));
    }

    fn module() -> *mut c_void {
        use windows_sys::Win32::System::LibraryLoader::LoadLibraryW;
        let name: Vec<u16> = "kernel32.dll\0".encode_utf16().collect();
        unsafe { LoadLibraryW(name.as_ptr()) }
    }

    #[test]
    fn only_a_running_callbacks_instance_is_ours() {
        let p = pool(1);
        let ctx: &'static (&'static Pool, Mutex<Vec<FreeLib>>) =
            Box::leak(Box::new((p, Mutex::new(Vec::new()))));
        // Two references for the two the callback records, freed as it returns.
        module();
        module();
        let w = p.create(ask_free_library as *const () as usize, ctx as *const _ as usize);
        p.submit(w);
        p.wait(w, false);
        assert_eq!(
            *ctx.1.lock().unwrap(),
            vec![FreeLib::Recorded, FreeLib::Recorded, FreeLib::Full, FreeLib::NotOurs]
        );
        assert!(p.lock().instances.is_empty(), "no instance outlives its callback");
        p.quiesce(Duration::from_secs(5)).unwrap();
        p.release();
    }

    #[test]
    fn handles_of_another_pool_are_not_ours() {
        let p = pool(1);
        let q = pool(1);
        let c = ctx();
        let w = q.create(count as *const () as usize, c as *const Ctx as usize);
        assert_eq!(p.submit(w), Submitted::NotOurs);
        assert!(!p.wait(w, false) && !p.close(w));
        assert_eq!(p.free_library_when_returns(w, 0), FreeLib::NotOurs);
        q.release();
    }
}
