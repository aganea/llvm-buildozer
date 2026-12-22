//! `buildozer serve`: warm pools behind a named pipe, for clients in other processes
//! (the lit shim, the hook `buildozer ninja` loads into ninja, `buildozer run`, and
//! warm workers sending the processes their jobs start).
//!
//! # What a client gets
//!
//! A client connects, sends one [`RunRequest`] — program, argv, directory, complete
//! environment, and the values of its own three standard handles — and gets back
//! either `fallback` (run the program yourself; nothing was started) or `accepted`
//! followed by `exit`. In between, the job reads and writes the client's handles
//! directly: the server duplicates them from the client into a warm worker, whose
//! bootstrap points the image's standard streams at them for the job and closes
//! every copy before it reports (see the bootstrap's `stdio` module). The client
//! closing the pipe, or writing to it, cancels the job: the worker is killed.
//!
//! # Pools
//!
//! One pool per executable, keyed by the file the program resolves to (links
//! followed) with its size and modification time, so a rebuilt tool gets a fresh
//! pool. The first request for an image decides whether it is poolable — the
//! allocator check on the import table ([`crate::image::pe::allocator_not_covered`]),
//! finding `main` ([`crate::image::detect`], cached beside the image, or in the temp folder), and
//! one worker launched, ready on `main`, able to run streamed jobs and
//! armed with a snapshot. A refusal is remembered and every later request for that
//! image is told `fallback` at once. A request that finds no room to launch that
//! first worker is told `fallback` as busy, and decides nothing: the next request
//! tries that launch again, without repeating the checks the image already passed.
//!
//! A pool grows on demand up to [`Options::per_pool_cap`] workers, and all pools
//! together up to [`Options::total_cap`], evicting the longest-idle worker of any
//! pool to make room. A request that finds its pool at the cap with nothing idle is
//! told `fallback` rather than made to wait: lit pipelines (`opt | FileCheck`) hold
//! one worker per stage, and waiting for a worker another stage of the same pipeline
//! holds is a deadlock. Idle workers are shut down after
//! [`Options::idle_timeout`].
//!
//! # Lifetime
//!
//! Until `buildozer serve --stop` (a `stop` request), until the process named by
//! `--parent` exits, or until killed. Workers belong to a job object that kills
//! them when the server goes, however it goes.

use crate::image::detect::{self, Dispatch};
use crate::worker::{self, Serving, Spawn, SERVE_MARKER};
use anyhow::{anyhow, bail, Context, Result};
use buildozer_common::serve::{
    exit_code_of, JobTiming, PoolStatus, Reply, Request, RunRequest, StatusReport, WorkerStatus,
    PROTOCOL_VERSION,
};
use buildozer_common::{wire, HostToWorker, JobRequest, ResetTotals, WorkerToHost};
use std::collections::HashMap;
use std::ffi::c_void;
use std::io::{self, Read, Write};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{
    DuplicateHandle, GetLastError, LocalFree, DUPLICATE_CLOSE_SOURCE,
    DUPLICATE_SAME_ACCESS, ERROR_BROKEN_PIPE, ERROR_IO_PENDING, ERROR_PIPE_CONNECTED, HANDLE,
    INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
    SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    GetSidSubAuthority, GetSidSubAuthorityCount, GetTokenInformation, TokenIntegrityLevel,
    TokenUser, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_MANDATORY_LABEL, TOKEN_QUERY,
    TOKEN_USER,
};
use windows_sys::Win32::Storage::FileSystem::{
    ReadFile, WriteFile, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED,
    PIPE_ACCESS_DUPLEX,
};
use windows_sys::Win32::System::JobObjects::{
    CreateJobObjectW, JobObjectExtendedLimitInformation,
    QueryInformationJobObject, SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, GetNamedPipeClientProcessId, PIPE_READMODE_BYTE,
    PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, GetCurrentProcess, GetCurrentProcessId, GetProcessHandleCount, OpenProcess,
    OpenProcessToken, RegisterWaitForSingleObject, SetEvent, TerminateProcess, UnregisterWaitEx,
    WaitForMultipleObjects, WaitForSingleObject, INFINITE, PROCESS_DUP_HANDLE,
    PROCESS_SYNCHRONIZE, WT_EXECUTEONLYONCE,
};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};

mod connection;
mod pipe;
mod pool;
mod status;

use connection::*;
use pipe::*;
use pool::*;
use status::*;

/// How the server behaves; every field but `dll` has a command-line flag.
#[derive(Debug, Clone)]
pub struct Options {
    pub pipe: String,
    /// The bootstrap injected into every worker: the one beside this executable.
    pub dll: PathBuf,
    /// Workers per executable. Default: the logical processor count.
    pub per_pool_cap: usize,
    /// Workers across all pools. Default: twice the logical processor count.
    pub total_cap: usize,
    /// Idle workers are shut down after this long. Default 30 s: a warm worker
    /// holds its image open, so a rebuild of that tool fails while it lives.
    pub idle_timeout: Duration,
    /// End when this process exits.
    pub parent: Option<u32>,
    pub verbose: bool,
    /// Send each client where its job's time went ([`JobTiming`]), `--timing`.
    pub timing: bool,
}

impl Options {
    pub fn defaults(dll: PathBuf) -> Options {
        let cpus = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(8);
        Options {
            pipe: buildozer_common::serve::default_pipe_name(),
            dll,
            per_pool_cap: cpus,
            total_cap: cpus * 2,
            idle_timeout: Duration::from_secs(30),
            parent: None,
            verbose: false,
            timing: false,
        }
    }
}

/// `QueryPerformanceCounter`: the clock the worker and a client read too.
fn qpc() -> i64 {
    let mut t = 0i64;
    unsafe { windows_sys::Win32::System::Performance::QueryPerformanceCounter(&mut t) };
    t
}

fn qpc_freq() -> i64 {
    let mut f = 0i64;
    unsafe { windows_sys::Win32::System::Performance::QueryPerformanceFrequency(&mut f) };
    f
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

struct Server {
    opts: Options,
    pools: Mutex<HashMap<String, Arc<Pool>>>,
    /// The pool each recent request's program and environment led to.
    recent: RecentPools,
    /// Serializes capacity decisions; launches happen outside it.
    capacity: Mutex<()>,
    total_live: AtomicUsize,
    job_object: OwnedHandle,
    started: Instant,
    stop_event: OwnedHandle,
    stopping: AtomicBool,
    /// Background launches (`replace`) under way. Counted up before `stopping` is
    /// looked at, so that the shutdown, which sets `stopping` before it reads this,
    /// either sees a launch or is seen by it.
    launching: AtomicUsize,
    active: AtomicUsize,
    connections: AtomicU64,
    warm_jobs: AtomicU64,
    fallbacks: AtomicU64,
    cancelled: AtomicU64,
    evictions: AtomicU64,
    peak_live: AtomicUsize,
    /// Resets reported, and their time in all, ms.
    resets: Mutex<(u64, f64)>,
    /// The same by phase, over every pool, evicted ones included.
    reset_phases: Mutex<ResetTotals>,
    /// Fallbacks decided before a pool was known (no such file, server stopping).
    fallback_reasons: Mutex<HashMap<String, u64>>,
    /// The processes warm jobs started, by (parent, program, warm, reason): count,
    /// timed count, ms.
    children: Mutex<HashMap<(String, String, bool, String), (u64, u64, f64)>>,
    /// This server, for the threads it starts on its own behalf.
    me: std::sync::OnceLock<std::sync::Weak<Server>>,
}

impl Server {
    fn log(&self, msg: impl AsRef<str>) {
        if self.opts.verbose {
            eprintln!("[serve {:>9.3}] {}", self.started.elapsed().as_secs_f64(), msg.as_ref());
        }
    }

    fn stop(&self) {
        self.stopping.store(true, Ordering::SeqCst);
        unsafe { SetEvent(self.stop_event.as_raw_handle() as HANDLE) };
    }
}

/// Put the server above normal priority. Its own work per job is small, but every
/// warm job waits on it several times: to read the request, to hear the worker
/// start and finish, to answer. When lit keeps every processor busy, each of those
/// wake-ups waits for a processor. In check-llvm at -j32, at normal priority, the
/// request waited 3.8 ms on average to be read after the client sent it, against
/// 0.1 ms on a quiet machine. Workers are launched at normal priority whatever the
/// server's (see `worker::spawn_suspended`), so the tools' own work is not raised.
fn raise_priority() -> bool {
    use windows_sys::Win32::System::Threading::{SetPriorityClass, ABOVE_NORMAL_PRIORITY_CLASS};
    unsafe { SetPriorityClass(GetCurrentProcess(), ABOVE_NORMAL_PRIORITY_CLASS) != 0 }
}

pub fn serve(opts: Options) -> Result<()> {
    if !opts.dll.is_file() {
        bail!("bootstrap DLL not found at {}", opts.dll.display());
    }
    let security = Arc::new(UserOnly::new()?);
    let name = wide(&opts.pipe);
    let first = create_instance(&name, true, &security.attributes()).map_err(|e| {
        anyhow!("creating {} failed ({e}); is a server already running on it?", opts.pipe)
    })?;

    let job = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
    if job.is_null() {
        bail!("CreateJobObjectW failed: {}", io::Error::last_os_error());
    }
    let job = unsafe { OwnedHandle::from_raw_handle(job as _) };
    let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    unsafe {
        SetInformationJobObject(
            job.as_raw_handle() as HANDLE,
            JobObjectExtendedLimitInformation,
            &limits as *const _ as *const c_void,
            std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        )
    };

    let server = Arc::new(Server {
        opts: opts.clone(),
        pools: Mutex::new(HashMap::new()),
        recent: RecentPools::new(RECENT_POOL_TTL),
        capacity: Mutex::new(()),
        total_live: AtomicUsize::new(0),
        job_object: job,
        started: Instant::now(),
        stop_event: event()?,
        stopping: AtomicBool::new(false),
        launching: AtomicUsize::new(0),
        active: AtomicUsize::new(0),
        connections: AtomicU64::new(0),
        warm_jobs: AtomicU64::new(0),
        fallbacks: AtomicU64::new(0),
        cancelled: AtomicU64::new(0),
        evictions: AtomicU64::new(0),
        peak_live: AtomicUsize::new(0),
        resets: Mutex::new((0, 0.0)),
        reset_phases: Mutex::new(ResetTotals::default()),
        fallback_reasons: Mutex::new(HashMap::new()),
        children: Mutex::new(HashMap::new()),
        me: std::sync::OnceLock::new(),
    });
    let _ = server.me.set(Arc::downgrade(&server));
    if !raise_priority() {
        eprintln!("buildozer serve: could not raise its priority: {}", io::Error::last_os_error());
    }
    eprintln!(
        "buildozer serve: listening on {} (pid {}; {} workers per image, {} in all, idle {} s)",
        opts.pipe,
        std::process::id(),
        opts.per_pool_cap,
        opts.total_cap,
        opts.idle_timeout.as_secs_f64()
    );

    if let Some(pid) = opts.parent {
        let p = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, pid) };
        if p.is_null() {
            bail!("--parent {pid} cannot be opened: {}", io::Error::last_os_error());
        }
        let p = unsafe { OwnedHandle::from_raw_handle(p as _) };
        let s = server.clone();
        std::thread::spawn(move || {
            unsafe { WaitForSingleObject(p.as_raw_handle() as HANDLE, INFINITE) };
            s.log("the parent process exited");
            s.stop();
        });
    }
    {
        let s = server.clone();
        std::thread::spawn(move || loop {
            if unsafe { WaitForSingleObject(s.stop_event.as_raw_handle() as HANDLE, 1000) } == WAIT_OBJECT_0 {
                return;
            }
            s.reap();
        });
    }

    // A few instances listening at once, so a burst of clients rarely sees
    // ERROR_PIPE_BUSY (which a client answers with WaitNamedPipe anyway).
    let mut acceptors = Vec::new();
    let mut first = Some(first);
    for _ in 0..4 {
        let (s, n, sec, f) = (server.clone(), name.clone(), security.clone(), first.take());
        acceptors.push(std::thread::spawn(move || accept_loop(s, n, sec, f)));
    }
    for a in acceptors {
        let _ = a.join();
    }

    // Stopping: let running jobs finish, briefly, then end every worker. Launches
    // in progress (replacements for retired workers) are waited for too: a worker
    // goes into the job object just after it is created, and a server that exited
    // in between would leave it suspended for good, outside the job.
    let deadline = Instant::now() + Duration::from_secs(30);
    while (server.active.load(Ordering::SeqCst) > 0 || server.launching.load(Ordering::SeqCst) > 0)
        && Instant::now() < deadline
    {
        std::thread::sleep(Duration::from_millis(20));
    }
    let pools: Vec<Arc<Pool>> = lock(&server.pools).values().cloned().collect();
    for p in pools {
        let idle: Vec<Idle> = lock(&p.idle).drain(..).collect();
        for i in idle {
            let _ = i.worker.shutdown();
        }
    }
    eprintln!("buildozer serve: stopped");
    Ok(())
}

pub fn cmd_serve(args: &[String]) -> Result<()> {
    let mut opts = Options::defaults(worker::default_dll_path()?);
    let mut stop = false;
    let mut status = false;
    let mut it = args.iter();
    let need = |it: &mut std::slice::Iter<String>, f: &str| -> Result<String> {
        it.next().cloned().ok_or_else(|| anyhow!("{f} requires a value"))
    };
    while let Some(a) = it.next() {
        match a.as_str() {
            "--pipe" => opts.pipe = buildozer_common::serve::full_pipe_name(&need(&mut it, a)?),
            "--per-image" => opts.per_pool_cap = need(&mut it, a)?.parse().context("--per-image")?,
            "--max-workers" => opts.total_cap = need(&mut it, a)?.parse().context("--max-workers")?,
            "--idle" => opts.idle_timeout = Duration::from_secs_f64(need(&mut it, a)?.parse().context("--idle")?),
            "--parent" => opts.parent = Some(need(&mut it, a)?.parse().context("--parent")?),
            "--verbose" | "-v" => opts.verbose = true,
            "--timing" => opts.timing = true,
            "--stop" => stop = true,
            "--status" => status = true,
            other => bail!("unknown flag: {other} (see `buildozer help`)"),
        }
    }
    if stop || status {
        let req = if stop { Request::Stop } else { Request::Status };
        let reply = crate::client::ask(&opts.pipe, &req)?;
        match reply {
            Reply::Status(s) => println!("{}", serde_json::to_string_pretty(&s)?),
            Reply::Stopping => eprintln!("buildozer serve: {} is stopping", opts.pipe),
            other => bail!("unexpected reply: {other:?}"),
        }
        return Ok(());
    }
    opts.total_cap = opts.total_cap.max(1);
    opts.per_pool_cap = opts.per_pool_cap.clamp(1, opts.total_cap);
    serve(opts)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_server_runs_above_normal_and_its_workers_do_not() {
        use windows_sys::Win32::System::Threading::{
            GetPriorityClass, SetPriorityClass, ABOVE_NORMAL_PRIORITY_CLASS, NORMAL_PRIORITY_CLASS,
        };
        let me = unsafe { GetCurrentProcess() };
        let before = unsafe { GetPriorityClass(me) };
        assert!(raise_priority());
        assert_eq!(unsafe { GetPriorityClass(me) }, ABOVE_NORMAL_PRIORITY_CLASS);
        // A child created without a class flag would be normal anyway, but the
        // worker launch says so explicitly.
        assert_ne!(crate::worker::CREATION_FLAGS & NORMAL_PRIORITY_CLASS, 0);
        unsafe { SetPriorityClass(me, before) };
    }

    /// A server with no pools and no listener, for what can be asked of it directly.
    pub(super) fn test_server() -> Server {
        let job = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
        assert!(!job.is_null());
        Server {
            opts: Options::defaults(PathBuf::from(r"C:\nowhere\buildozer_bootstrap.dll")),
            pools: Mutex::new(HashMap::new()),
            recent: RecentPools::new(RECENT_POOL_TTL),
            capacity: Mutex::new(()),
            total_live: AtomicUsize::new(0),
            job_object: unsafe { OwnedHandle::from_raw_handle(job as _) },
            started: Instant::now(),
            stop_event: event().unwrap(),
            stopping: AtomicBool::new(false),
            launching: AtomicUsize::new(0),
            active: AtomicUsize::new(0),
            connections: AtomicU64::new(0),
            warm_jobs: AtomicU64::new(0),
            fallbacks: AtomicU64::new(0),
            cancelled: AtomicU64::new(0),
            evictions: AtomicU64::new(0),
            peak_live: AtomicUsize::new(0),
            resets: Mutex::new((0, 0.0)),
            reset_phases: Mutex::new(ResetTotals::default()),
            fallback_reasons: Mutex::new(HashMap::new()),
            children: Mutex::new(HashMap::new()),
            me: std::sync::OnceLock::new(),
        }
    }
}
