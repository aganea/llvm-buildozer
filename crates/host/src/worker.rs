//! Warm-worker orchestration, host side.
//!
//! Launches a shipped tool as a normal `CREATE_SUSPENDED` process, loads the
//! `buildozer-bootstrap` cdylib into it, and resumes it. The bootstrap patches `main`
//! before the C runtime calls it, so the worker's own code is what decides what
//! happens at the first invocation — see that crate for why the interception is a
//! one-shot entry patch rather than a lasting detour.
//!
//! The host hands the worker a pipe pair, so the bootstrap never calls through: it
//! enters its serve loop and the process becomes a [`Serving`] worker that outlives
//! any single job.
//!
//! # Why the spawn is hand-rolled
//!
//! `std::process::Command` can pass `CREATE_SUSPENDED` via `creation_flags`, but it
//! only hands back the *process* handle, and resuming needs the **thread** handle
//! that `CreateProcessW` returns in `PROCESS_INFORMATION`. Recovering it afterwards
//! means enumerating the system's threads to find the one belonging to this process,
//! which is both slower and racier than just calling `CreateProcessW`. The cost of
//! that choice is the command-line quoting below, which is why it has tests.
//!
//! # Why injection is `CreateRemoteThread` + `LoadLibraryW`
//!
//! In a `CREATE_SUSPENDED` process the image and `ntdll` are mapped but the loader
//! has not run. The injected thread enters `LdrInitializeThunk` first and, being the
//! first thread to run, performs process loader initialization itself — the DLL
//! notifications for `ntdll`/`kernel32`, then our `LoadLibraryW`. What it does *not*
//! do is run the EXE's entry point, which is where a statically linked CRT
//! initializes and where `main` lives; that still waits for `ResumeThread`. So the
//! ordering the design depends on holds: bootstrap loaded and patch armed, strictly
//! before any of the target's own code executes.
//!
//! `LoadLibraryW`'s address is read from the host's own `kernel32`, which is valid
//! in the child because `kernel32` is mapped at one base per boot for every process.

use crate::image::detect::Dispatch;
use anyhow::{anyhow, bail, Context, Result};
use buildozer_common::{env as benv, wire, HostToWorker, SnapshotInfo};
use std::ffi::{c_void, OsStr, OsString};
use std::fs::File;
use std::io::Write;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use windows_sys::Win32::Foundation::{
    GetLastError, SetHandleInformation, HANDLE, HANDLE_FLAG_INHERIT, HMODULE,
    INVALID_HANDLE_VALUE, STILL_ACTIVE, WAIT_FAILED, WAIT_OBJECT_0,
};
use windows_sys::Win32::System::JobObjects::AssignProcessToJobObject;
use windows_sys::Win32::System::Diagnostics::Debug::WriteProcessMemory;
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows_sys::Win32::System::Memory::{
    VirtualAllocEx, VirtualFreeEx, MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE,
};
use windows_sys::Win32::System::Pipes::CreatePipe;
use windows_sys::Win32::System::ProcessStatus::{
    EnumProcessModulesEx, GetModuleBaseNameW, GetProcessMemoryInfo, LIST_MODULES_ALL,
    PROCESS_MEMORY_COUNTERS, PROCESS_MEMORY_COUNTERS_EX, PROCESS_MEMORY_COUNTERS_EX2,
};
use windows_sys::Win32::System::Threading::{
    CreateProcessW, CreateRemoteThread, GetExitCodeProcess, GetExitCodeThread, ResumeThread,
    WaitForSingleObject, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, INFINITE,
    PROCESS_INFORMATION, STARTF_USESTDHANDLES, STARTUPINFOW,
};

/// What to launch, and what the worker needs to know before it runs.
pub struct Spawn<'a> {
    /// The executable to run as the worker.
    pub image: &'a Path,
    /// The bootstrap cdylib to load into it.
    pub dll: &'a Path,
    /// The launch arguments, after the image (see [`command_line`]).
    ///
    /// For a [`Serving`] worker they are never run — the bootstrap takes control
    /// first — so they only have to be something valid for the C runtime to have
    /// parsed. [`SERVE_MARKER`] is what the host passes, purely so the
    /// process is identifiable in a task list.
    pub args: &'a [String],
    /// Working directory at launch. A serving worker sets its own per job.
    pub cwd: Option<&'a Path>,
    /// Environment to add on top of the host's, at **launch**.
    ///
    /// Distinct from a job's own environment, and not interchangeable with it.
    /// A per-job variable is applied with `SetEnvironmentVariableW`, which updates
    /// the process environment block — so `llvm::sys::Process::GetEnv` sees it, and
    /// that covers `INCLUDE` / `LIB` and everything else a toolchain reads through
    /// LLVM. It does **not** reach `::getenv`: the statically linked CRT builds its
    /// own `environ` when it initializes and never re-reads the block, so a variable
    /// only a plain `getenv` looks at — `FORCE_LLD_DIAGNOSTICS_CRASH`, `LLD_IN_TEST`,
    /// `LLVM_DISABLE_CRASH_REPORT` — has to be in place before the worker starts, or
    /// it will not be seen at all. That is what this is for.
    pub env: &'a [(String, String)],
    /// The environment to launch with **instead of** the host's, `NAME=value`
    /// entries in order (`env` still goes on top). `buildozer serve` passes the
    /// environment of the request a pool was created for: whatever a static
    /// constructor reads from the environment before the snapshot — GoogleTest's
    /// `GTEST_*` flags, `LLVM_OVERRIDE_PRODUCER` in the IR symbol table writer — is
    /// then what a cold process with that environment would have read.
    pub base_env: Option<&'a [String]>,
    /// Where `main` is (the dispatch), and what its first bytes look like.
    pub dispatch: &'a Dispatch,
    /// Whether to echo this worker's own stderr to the host's as it arrives.
    ///
    /// The bootstrap's diagnostics — "armed dispatch at ...", "hooked GetCommandLineW",
    /// any warning about a section that captured nothing — go there, and for one worker
    /// they are how an unarmed or misbehaving one is diagnosed. For a pool of 64 they
    /// are ~320 lines of interleaved duplicates before the first job runs, which
    /// buries the run's actual output.
    ///
    /// Off does not lose them: they are still kept in the worker's [`Tail`], which is
    /// what every failure path reports. So a pool stays diagnosable while a healthy
    /// one stays quiet.
    pub forward_output: bool,
}

/// The launch argument for a serving worker. The tool's own code never reads it; if
/// the entry patch somehow failed to arm, the tool would reject it as an unknown
/// argument and exit, which is a clean and obvious failure rather than a surprise
/// compile.
pub const SERVE_MARKER: &str = "--buildozer-serve";

/// A suspended, injected worker, not yet running its own code.
pub struct Worker {
    process: OwnedHandle,
    thread: OwnedHandle,
}

/// How a worker is created. Normal priority is explicit: `buildozer serve` runs above
/// normal, and the tools' own work must not.
pub const CREATION_FLAGS: u32 = CREATE_SUSPENDED
    | CREATE_UNICODE_ENVIRONMENT
    | windows_sys::Win32::System::Threading::NORMAL_PRIORITY_CLASS;

/// Where the bootstrap DLL is expected to sit: beside the host executable, which
/// is where cargo puts both artifacts.
pub fn default_dll_path() -> Result<PathBuf> {
    let exe = std::env::current_exe().context("locating the host executable")?;
    let dir = exe
        .parent()
        .ok_or_else(|| anyhow!("host executable has no parent directory"))?;
    Ok(dir.join("buildozer_bootstrap.dll"))
}

impl Worker {
    /// End a worker whose launch failed before it was resumed.
    ///
    /// Closing the handles is not enough: a `CREATE_SUSPENDED` process nobody
    /// resumes lives for good, holding its image open and every handle it
    /// inherited — for a serving worker, its ends of the host's pipes. So every
    /// error between a successful `CreateProcessW` and a successful resume comes
    /// through here. The wait is bounded because a process that could not be
    /// terminated will never exit by itself either. True once the process is gone.
    pub(crate) fn abandon(&self) -> bool {
        let p = handle(&self.process);
        unsafe { windows_sys::Win32::System::Threading::TerminateProcess(p, 1) };
        unsafe { WaitForSingleObject(p, 10_000) == WAIT_OBJECT_0 }
    }

    /// The process, for waiting on it and reading its exit code.
    pub fn process_handle(&self) -> HANDLE {
        handle(&self.process)
    }

    /// Let the target's own code run, from its entry point onward.
    pub fn resume(&self) -> Result<()> {
        // -1 signals failure; any other value is the previous suspend count, which
        // must be exactly 1 for a CREATE_SUSPENDED process nobody else touched.
        let prev = unsafe { ResumeThread(handle(&self.thread)) };
        if prev == u32::MAX {
            bail!("ResumeThread failed: {}", last_error());
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// A worker that stays alive and serves jobs over a pipe
// ---------------------------------------------------------------------------

/// A live worker with the serve loop running, ready to be handed jobs.
pub struct Serving {
    process: OwnedHandle,
    _thread: OwnedHandle,
    /// Commands out. Dropping it is what tells a worker to exit if it is blocked
    /// in a read.
    commands: Option<File>,
    results: File,
    /// Whatever the worker wrote to its own stderr, kept so a worker that dies
    /// without reporting can still explain itself.
    tail: Arc<Mutex<Tail>>,
    drain: Option<std::thread::JoinHandle<()>>,
    pub pid: u32,
    /// Whether it can run streamed jobs, as it said in `Ready`.
    pub stdio: buildozer_common::StdioSupport,
    next_id: u64,
}

/// Launch a worker for streamed jobs (`buildozer serve`), put in `job` (the server's
/// kill-on-close job object) while still suspended, and wait until its serve loop is
/// live.
///
/// Returns once the worker has sent `Ready`, so a returned `Serving` is one whose
/// entry patch fired on `main` — a worker whose patch failed to arm, or that was not
/// called as `main`, exits instead, and shows up here as an error rather than as jobs
/// that mysteriously run cold.
///
/// Its own stdin is the read end of an empty pipe whose write end is already closed.
/// That is what a lit RUN line without a redirection gets cold, and the CRT records
/// the kind of handle at startup (`FPIPE`, against `FDEV` for `NUL`); a streamed
/// job's own handles replace it, but nothing a static constructor saw should differ
/// from a cold child's.
///
/// The job is joined before the worker runs a single instruction, so a server
/// killed in the middle of a launch takes this worker with it too.
pub fn start_serving_streamed(s: &Spawn, job: HANDLE) -> Result<Serving> {
    check_spawnable(s)?;
    let pipes = Pipes::create()?;

    let w = spawn_suspended(s, &pipes, job)?;
    // The child's ends are the child's now: it inherited its copies when
    // CreateProcessW returned. Holding copies would keep the host's reads from ever
    // seeing end-of-file when the worker dies, which is the signal a lost job is
    // detected by.
    let host = pipes.into_host_ends();
    // Drained from before the injection, not after the resume: the bootstrap's
    // DllMain writes its log to this pipe synchronously, under the loader lock,
    // while `inject` waits for it. Past the pipe's 4 KB buffer, an undrained pipe
    // would block DllMain and the launch would never return.
    let tail = Arc::new(Mutex::new(Tail::new()));
    let drain = spawn_drain(File::from(host.stdio), Arc::clone(&tail), s.forward_output);
    if let Err(e) = inject(handle(&w.process), s.dll).and_then(|()| w.resume()) {
        // Once the process is gone the host holds no write end, so the join
        // returns; a process that outlived its termination is left to its drain.
        if w.abandon() {
            let _ = drain.join();
        }
        return Err(e);
    }

    let mut serving = Serving {
        process: w.process,
        _thread: w.thread,
        commands: Some(File::from(host.commands)),
        results: File::from(host.results),
        tail,
        drain: Some(drain),
        pid: 0,
        stdio: Default::default(),
        next_id: 0,
    };

    match wire::recv::<_, buildozer_common::WorkerToHost>(&mut serving.results) {
        Ok(Some(buildozer_common::WorkerToHost::Ready { pid, stdio })) => {
            serving.pid = pid;
            serving.stdio = stdio;
            Ok(serving)
        }
        Ok(Some(other)) => bail!("worker sent {other:?} before it was ready"),
        Ok(None) => {
            let code = serving.wait_for_exit();
            // Its last lines may still be in the pipe: read them before quoting.
            serving.join_drain();
            bail!(
                "the worker exited ({code}) without becoming ready — the dispatch was \
                 probably not armed.{}",
                serving.tail_text()
            )
        }
        Err(e) => bail!("reading the worker's first message failed: {e}"),
    }
}

impl Serving {
    /// Ask the worker to take its post-init snapshot and arm the between-job reset.
    ///
    /// Blocks until it answers, because everything after depends on knowing whether
    /// the reset is live: a worker that could not arm refuses every job, and the
    /// server must know that before it sends one.
    ///
    /// A failure to *arm* is not an error here — it comes back as
    /// `SnapshotInfo { armed: false, note }`. An error means the worker went away.
    pub fn snapshot(&mut self) -> Result<SnapshotInfo> {
        let Some(commands) = self.commands.as_mut() else {
            bail!("this worker has already been shut down");
        };
        if wire::send(commands, &HostToWorker::Snapshot).is_err() {
            bail!("the worker was gone before it could be asked to snapshot");
        }
        match wire::recv::<_, buildozer_common::WorkerToHost>(&mut self.results) {
            Ok(Some(buildozer_common::WorkerToHost::Snapshotted(info))) => Ok(info),
            Ok(Some(other)) => {
                bail!("worker sent {other:?} instead of a snapshot acknowledgement")
            }
            Ok(None) => {
                let code = self.wait_for_exit();
                self.join_drain();
                bail!("the worker exited ({code}) while snapshotting{}", self.tail_text())
            }
            Err(e) => bail!("reading the snapshot acknowledgement failed: {e}"),
        }
    }

    /// Ask the worker to finish, and wait for it. Consumes the worker.
    pub fn shutdown(mut self) -> Result<i32> {
        if let Some(mut c) = self.commands.take() {
            // Best effort: a worker that already died has nothing to be told.
            let _ = wire::send(&mut c, &HostToWorker::Shutdown);
            let _ = c.flush();
            // Closing is the backstop — a worker blocked in a read sees EOF.
            drop(c);
        }
        let code = self.wait_for_exit();
        self.join_drain();
        Ok(code)
    }

    /// Drop the worker without waiting for it to finish anything.
    ///
    /// Used after an outcome that retires the worker, where it is already exiting of
    /// its own accord: closing the command pipe is enough, and waiting for the
    /// process is what makes the retirement observable rather than a leaked handle.
    pub fn retire(mut self) -> i32 {
        self.commands.take();
        let code = self.wait_for_exit();
        self.join_drain();
        code
    }

    /// A fresh job id, for a caller that builds its own [`buildozer_common::JobRequest`].
    pub fn next_job_id(&mut self) -> u64 {
        self.next_id += 1;
        self.next_id
    }

    /// Send one message.
    pub fn send(&mut self, msg: &HostToWorker) -> Result<()> {
        let Some(commands) = self.commands.as_mut() else {
            bail!("this worker has already been shut down");
        };
        wire::send(commands, msg).map_err(|e| anyhow!("sending to worker {}: {e}", self.pid))
    }

    /// Receive one message; `None` when the worker has gone.
    pub fn recv(&mut self) -> Result<Option<buildozer_common::WorkerToHost>> {
        wire::recv(&mut self.results).map_err(|e| anyhow!("reading from worker {}: {e}", self.pid))
    }

    /// The worker's process handle, borrowed.
    pub fn process_handle(&self) -> HANDLE {
        handle(&self.process)
    }

    /// Whether the process has exited.
    pub fn has_exited(&self) -> bool {
        let r = unsafe { WaitForSingleObject(handle(&self.process), 0) };
        r == 0
    }

    /// Kill the worker and wait for it. Used when a streamed job's client has gone.
    pub fn kill(self) -> i32 {
        unsafe { windows_sys::Win32::System::Threading::TerminateProcess(handle(&self.process), 1) };
        self.retire()
    }

    /// The worker's own handle count, or 0.
    pub fn handle_count(&self) -> u32 {
        let mut n = 0u32;
        match unsafe {
            windows_sys::Win32::System::Threading::GetProcessHandleCount(handle(&self.process), &mut n)
        } {
            0 => 0,
            _ => n,
        }
    }

    /// Everything the worker wrote to its own stderr so far, as a suffix note.
    pub fn tail_text(&self) -> String {
        let t = self.tail.lock().unwrap_or_else(|e| e.into_inner());
        let text = t.text();
        if text.trim().is_empty() {
            String::new()
        } else {
            format!("\n--- worker output ---\n{text}")
        }
    }

    fn wait_for_exit(&self) -> i32 {
        unsafe { WaitForSingleObject(handle(&self.process), INFINITE) };
        exit_code_of(&self.process).unwrap_or(-1)
    }

    fn join_drain(&mut self) {
        if let Some(d) = self.drain.take() {
            // The worker is gone, so its write end is closed and the reader is at
            // end-of-file; this cannot block.
            let _ = d.join();
        }
    }
}

/// What a process's memory costs, in bytes, from one `GetProcessMemoryInfo` call:
/// what `buildozer serve --status` reports for itself and for each idle worker.
///
/// * **`working_set`** is what the process costs right now.
/// * **`private_working_set`** is the part of it no other process shares, so that a
///   mapping shared by every worker is not counted once per worker.
///   `PROCESS_MEMORY_COUNTERS_EX2::PrivateWorkingSetSize` needs Windows 10 2004 or
///   newer; `None` means the OS declined the `EX2` shape, and `working_set` is the
///   fallback.
#[derive(Debug, Clone, Copy, Default)]
pub struct WorkerMemory {
    pub working_set: u64,
    /// `None` when the OS does not support the `EX2` counters — see [`WorkerMemory`].
    pub private_working_set: Option<u64>,
}

/// Read `process`'s memory counters, preferring the shape that separates private
/// working set from shared.
pub fn memory_of(process: HANDLE) -> WorkerMemory {
    // EX2 first. It is a strict superset of EX, and an OS that does not know it fails
    // the call outright (ERROR_INVALID_PARAMETER) rather than filling in part of it,
    // so there is no half-populated struct to guard against.
    let mut ex2: PROCESS_MEMORY_COUNTERS_EX2 = unsafe { std::mem::zeroed() };
    ex2.cb = std::mem::size_of::<PROCESS_MEMORY_COUNTERS_EX2>() as u32;
    let ok = unsafe {
        GetProcessMemoryInfo(
            process,
            &mut ex2 as *mut PROCESS_MEMORY_COUNTERS_EX2 as *mut PROCESS_MEMORY_COUNTERS,
            ex2.cb,
        )
    };
    if ok != 0 {
        return WorkerMemory {
            working_set: ex2.WorkingSetSize as u64,
            private_working_set: Some(ex2.PrivateWorkingSetSize as u64),
        };
    }

    let mut ex: PROCESS_MEMORY_COUNTERS_EX = unsafe { std::mem::zeroed() };
    ex.cb = std::mem::size_of::<PROCESS_MEMORY_COUNTERS_EX>() as u32;
    let ok = unsafe {
        GetProcessMemoryInfo(
            process,
            &mut ex as *mut PROCESS_MEMORY_COUNTERS_EX as *mut PROCESS_MEMORY_COUNTERS,
            ex.cb,
        )
    };
    // Both shapes fail once the process has exited, where zero is the honest answer:
    // there is nothing left to measure, and a dead worker costs nothing.
    if ok == 0 {
        return WorkerMemory::default();
    }
    WorkerMemory {
        working_set: ex.WorkingSetSize as u64,
        private_working_set: None,
    }
}

/// Forward a worker's own stderr to ours, keeping a bounded tail.
///
/// Forwarding matters because the bootstrap's diagnostics — "armed dispatch at ...",
/// "hooked GetCommandLineW" — go there, and they are how an unarmed worker is
/// diagnosed.
/// The tail matters because a worker that dies has already had its pipe drained by
/// this thread, so without a copy its last words would be gone.
///
/// The pipe is always drained even when `forward` is false, and for two reasons: a
/// worker whose output pipe filled up would block in `WriteFile` forever, and the tail
/// is what every failure path reports. So [`Spawn::forward_output`] chooses whether a
/// *healthy* worker is heard from, never whether a failing one can explain itself.
fn spawn_drain(
    mut pipe: File,
    tail: Arc<Mutex<Tail>>,
    forward: bool,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        use std::io::Read;
        let mut buf = [0u8; 8192];
        loop {
            match pipe.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    tail.lock().unwrap_or_else(|e| e.into_inner()).push(&buf[..n]);
                    if forward {
                        let _ = std::io::stderr().write_all(&buf[..n]);
                    }
                }
            }
        }
    })
}

/// The last few KB a worker wrote. Bounded because a worker in a diagnostic loop
/// must not grow the host's memory.
struct Tail {
    buf: Vec<u8>,
}

impl Tail {
    const CAP: usize = 16 * 1024;

    fn new() -> Tail {
        Tail { buf: Vec::new() }
    }

    fn push(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
        if self.buf.len() > Self::CAP {
            // Keep the end: the interesting part of a failure is always last.
            self.buf.drain(..self.buf.len() - Self::CAP);
        }
    }

    fn text(&self) -> String {
        String::from_utf8_lossy(&self.buf).into_owned()
    }
}

/// The pipe ends plus a stdin, in the moment before the child exists.
struct Pipes {
    cmd_read: OwnedHandle,
    cmd_write: OwnedHandle,
    res_read: OwnedHandle,
    res_write: OwnedHandle,
    stdio_read: OwnedHandle,
    stdio_write: OwnedHandle,
    /// A *duplicate* of [`Pipes::stdio_write`], handed to the child as its stderr
    /// while the original is its stdout.
    ///
    /// Both streams deliberately share one pipe, which the host reads to surface the
    /// worker's own diagnostics. But the worker finds the C runtime's table of file
    /// descriptors by looking for its three standard handles in it, and it refuses
    /// to serve when they are not three distinct values (the bootstrap's `stdio`).
    /// The two values refer to the same pipe, so the host still reads one stream.
    stdio_write_dup: OwnedHandle,
    /// The child's stdin: the read end of an empty, closed pipe.
    stdin: OwnedHandle,
}

/// The ends the host keeps once the child has them.
struct HostEnds {
    commands: OwnedHandle,
    results: OwnedHandle,
    stdio: OwnedHandle,
}

impl Pipes {
    fn create() -> Result<Pipes> {
        // The write end is dropped at once: a read sees end-of-file.
        let stdin = pipe().context("creating the worker's stdin pipe")?.0;
        let (cmd_read, cmd_write) = pipe().context("creating the command pipe")?;
        let (res_read, res_write) = pipe().context("creating the result pipe")?;
        let (stdio_read, stdio_write) = pipe().context("creating the worker's output pipe")?;
        let stdio_write_dup = dup(&stdio_write).context("duplicating the output pipe's write end")?;
        Ok(Pipes {
            cmd_read,
            cmd_write,
            res_read,
            res_write,
            stdio_read,
            stdio_write,
            stdio_write_dup,
            stdin,
        })
    }

    /// The child's ends, in the order the child needs to be told about them.
    fn child_ends(&self) -> [HANDLE; 5] {
        [
            handle(&self.cmd_read),
            handle(&self.res_write),
            handle(&self.stdio_write),
            handle(&self.stdio_write_dup),
            handle(&self.stdin),
        ]
    }

    fn into_host_ends(self) -> HostEnds {
        HostEnds { commands: self.cmd_write, results: self.res_read, stdio: self.stdio_read }
    }
}

/// An anonymous pipe whose ends are **not** inheritable.
///
/// Not inheritable by default, and flipped only for the moment of a spawn (see
/// [`spawn_suspended`]), because `bInheritHandles` is all-or-nothing: every
/// inheritable handle in the host goes to the child. With a pool, that would hand
/// worker A a write end of worker B's pipes — and then B's death would never look
/// like end-of-file to the host, because A is still holding the pipe open. That is a
/// hang, not a diagnostic.
fn pipe() -> Result<(OwnedHandle, OwnedHandle)> {
    let mut read: HANDLE = std::ptr::null_mut();
    let mut write: HANDLE = std::ptr::null_mut();
    if unsafe { CreatePipe(&mut read, &mut write, std::ptr::null(), 0) } == 0 {
        bail!("CreatePipe failed: {}", last_error());
    }
    Ok(unsafe {
        (
            OwnedHandle::from_raw_handle(read as _),
            OwnedHandle::from_raw_handle(write as _),
        )
    })
}

/// A second, non-inheritable handle to the same object.
fn dup(h: &OwnedHandle) -> Result<OwnedHandle> {
    let me = unsafe { windows_sys::Win32::System::Threading::GetCurrentProcess() };
    let mut copy: HANDLE = std::ptr::null_mut();
    let ok = unsafe {
        windows_sys::Win32::Foundation::DuplicateHandle(
            me,
            handle(h),
            me,
            &mut copy,
            0,
            // Not inheritable here; `spawn_suspended` flips that for the moment of
            // the spawn, like every other handle the child gets.
            0,
            windows_sys::Win32::Foundation::DUPLICATE_SAME_ACCESS,
        )
    };
    if ok == 0 || copy.is_null() {
        bail!("DuplicateHandle failed: {}", last_error());
    }
    Ok(unsafe { OwnedHandle::from_raw_handle(copy as _) })
}

/// Serializes the window in which handles are inheritable, which is process-wide
/// state. Held only across `CreateProcessW`.
///
/// **It excludes worker spawns from each other and from nothing else.** A process
/// started through `std::process::Command` (`run`'s cold run, and the server and
/// the unhooked ninja of `buildozer ninja`) takes the standard library's own
/// `CREATE_PROCESS_LOCK` and also calls `CreateProcessW` with `bInheritHandles`
/// set. The two locks know nothing of each other, so such a spawn that ran inside
/// this window would inherit this worker's pipe ends — and the reverse, a worker
/// inheriting the pipes `std` made inheritable for its child.
///
/// What keeps that from happening is an invariant, not this lock: **the two kinds
/// of spawn never overlap in one host process.** If that stops holding, the failure
/// is a hang rather than an error: the stray process keeps a worker's result pipe
/// open, so that worker's death never reads as end-of-file and the host waits on it
/// for as long as the stray lives (and a `std` child's stdout pipe would likewise
/// stay open while a worker holds it). The fix at that point is one lock around
/// both kinds of spawn, or an explicit `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` so each
/// child inherits only its own handles.
static SPAWN: Mutex<()> = Mutex::new(());

/// `job`, when given, is a job object the process is put in while still suspended.
/// A failure to assign it is ignored: the worker still runs, only without the job's
/// guarantee that it dies with its owner.
fn spawn_suspended(s: &Spawn, pipes: &Pipes, job: HANDLE) -> Result<Worker> {
    let image = wide(s.image.as_os_str());
    let mut cmdline = wide_string(&command_line(s.image, s.args));
    let cwd = s.cwd.map(|p| wide(p.as_os_str()));
    let env = environment_block(s.dispatch, pipes, s.env, s.base_env);

    let mut si: STARTUPINFOW = unsafe { std::mem::zeroed() };
    si.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
    // Both output streams go to one pipe, but through *two handles*: see
    // [`Pipes::stdio_write_dup`].
    si.dwFlags |= STARTF_USESTDHANDLES;
    si.hStdInput = handle(&pipes.stdin);
    si.hStdOutput = handle(&pipes.stdio_write);
    si.hStdError = handle(&pipes.stdio_write_dup);
    let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };

    let guard = SPAWN.lock().unwrap_or_else(|e| e.into_inner());
    for h in pipes.child_ends() {
        set_inheritable(h, true)?;
    }

    // lpApplicationName is the image, and lpCommandLine starts with it too, as
    // argv[0]; `args` follow (see `command_line`).
    let ok = unsafe {
        CreateProcessW(
            image.as_ptr(),
            cmdline.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            1, // inherit handles — see `pipe()` for why the set is kept minimal
            CREATION_FLAGS,
            env.as_ptr() as *const c_void,
            cwd.as_ref().map_or(std::ptr::null(), |c| c.as_ptr()),
            &si,
            &mut pi,
        )
    };
    let spawn_error = last_error();

    for h in pipes.child_ends() {
        let _ = set_inheritable(h, false);
    }
    drop(guard);

    if ok == 0 {
        bail!("CreateProcessW({}) failed: {spawn_error}", s.image.display());
    }

    // Owned from here on, so both handles close on every path out.
    let w = unsafe {
        Worker {
            process: OwnedHandle::from_raw_handle(pi.hProcess as _),
            thread: OwnedHandle::from_raw_handle(pi.hThread as _),
        }
    };
    unsafe { AssignProcessToJobObject(job, handle(&w.process)) };
    Ok(w)
}

/// Create `image` suspended, with `args` after it, the environment block `env`
/// (UTF-16, `NAME=value` entries, double-NUL terminated), this process's directory
/// and this process's own standard handles, as an inheriting child of a console
/// program gets them: for `buildozer ninja`, whose ninja must see the console and
/// the redirections it would see started directly. [`inject`] and
/// [`Worker::resume`] do the rest, as for a worker.
///
/// The standard handles are passed as inheritable duplicates, as
/// `std::process::Command` passes an inherited stream; nothing else of this process
/// is inheritable at that point.
pub fn launch_suspended(image: &Path, args: &[String], env: &[u16]) -> Result<Worker> {
    use windows_sys::Win32::Foundation::{DuplicateHandle, DUPLICATE_SAME_ACCESS};
    use windows_sys::Win32::System::Console::{GetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE};
    use windows_sys::Win32::System::Threading::GetCurrentProcess;

    let image_w = wide(image.as_os_str());
    let mut cmdline = wide_string(&command_line(image, args));
    let me = unsafe { GetCurrentProcess() };
    let mut dups: Vec<OwnedHandle> = Vec::new();
    let mut std_handles = [std::ptr::null_mut(); 3];
    for (i, id) in [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE].into_iter().enumerate() {
        let h = unsafe { GetStdHandle(id) };
        if h.is_null() || h == INVALID_HANDLE_VALUE {
            continue;
        }
        let mut out: HANDLE = std::ptr::null_mut();
        // Reason: a handle of this process, duplicated within it, inheritable.
        if unsafe { DuplicateHandle(me, h, me, &mut out, 0, 1, DUPLICATE_SAME_ACCESS) } != 0 {
            std_handles[i] = out;
            dups.push(unsafe { OwnedHandle::from_raw_handle(out as _) });
        } else {
            std_handles[i] = h;
        }
    }
    let mut si: STARTUPINFOW = unsafe { std::mem::zeroed() };
    si.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = std_handles[0];
    si.hStdOutput = std_handles[1];
    si.hStdError = std_handles[2];
    let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
    let guard = SPAWN.lock().unwrap_or_else(|e| e.into_inner());
    // Reason: NUL-terminated strings and a double-NUL-terminated block that outlive
    // the call; `cmdline` is mutable as CreateProcessW requires.
    let ok = unsafe {
        CreateProcessW(
            image_w.as_ptr(),
            cmdline.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            1,
            CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT,
            env.as_ptr() as *const c_void,
            std::ptr::null(),
            &si,
            &mut pi,
        )
    };
    let spawn_error = last_error();
    drop(guard);
    drop(dups);
    if ok == 0 {
        bail!("CreateProcessW({}) failed: {spawn_error}", image.display());
    }
    // Reason: the handles CreateProcessW just returned, owned from here on.
    Ok(unsafe {
        Worker {
            process: OwnedHandle::from_raw_handle(pi.hProcess as _),
            thread: OwnedHandle::from_raw_handle(pi.hThread as _),
        }
    })
}

fn set_inheritable(h: HANDLE, yes: bool) -> Result<()> {
    let flag = if yes { HANDLE_FLAG_INHERIT } else { 0 };
    if unsafe { SetHandleInformation(h, HANDLE_FLAG_INHERIT, flag) } == 0 {
        bail!("SetHandleInformation failed: {}", last_error());
    }
    Ok(())
}

fn check_spawnable(s: &Spawn) -> Result<()> {
    if s.args.is_empty() {
        bail!("a worker needs a launch argument (the serve marker), which the tool rejects if it ever runs it");
    }
    if !s.dll.is_file() {
        bail!(
            "bootstrap DLL not found at {} — build it with `cargo build -p buildozer-bootstrap`",
            s.dll.display()
        );
    }
    Ok(())
}

/// Load `dll` into `process` by running `LoadLibraryW` on a remote thread.
pub(crate) fn inject(process: HANDLE, dll: &Path) -> Result<()> {
    let path = wide(dll.as_os_str());
    let bytes = std::mem::size_of_val(&path[..]);

    let remote = unsafe {
        VirtualAllocEx(process, std::ptr::null(), bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE)
    };
    if remote.is_null() {
        bail!("VirtualAllocEx in the worker failed: {}", last_error());
    }
    // From here every early return must release `remote`, so the work is wrapped and
    // the free happens once, after.
    let result = inject_inner(process, remote, dll, &path, bytes);
    unsafe { VirtualFreeEx(process, remote, 0, MEM_RELEASE) };
    result
}

fn inject_inner(
    process: HANDLE,
    remote: *mut c_void,
    dll: &Path,
    path: &[u16],
    bytes: usize,
) -> Result<()> {
    let mut written = 0usize;
    let ok = unsafe {
        WriteProcessMemory(process, remote, path.as_ptr() as *const c_void, bytes, &mut written)
    };
    if ok == 0 || written != bytes {
        bail!("WriteProcessMemory of the DLL path failed: {}", last_error());
    }

    let load = load_library_w()?;
    let thread = unsafe {
        CreateRemoteThread(process, std::ptr::null(), 0, Some(load), remote, 0, std::ptr::null_mut())
    };
    if thread.is_null() || thread == INVALID_HANDLE_VALUE {
        bail!("CreateRemoteThread failed: {}", last_error());
    }
    let thread = unsafe { OwnedHandle::from_raw_handle(thread as _) };

    if unsafe { WaitForSingleObject(handle(&thread), INFINITE) } == WAIT_FAILED {
        bail!("waiting for the injected thread failed: {}", last_error());
    }

    // The thread returned whatever LoadLibraryW returned, truncated to 32 bits: the
    // low half of the module handle. That is not the answer to "did it load" — see
    // `judge_injection` — so the worker itself is asked.
    let mut code: u32 = 0;
    if unsafe { GetExitCodeThread(handle(&thread), &mut code) } == 0 {
        bail!("GetExitCodeThread failed: {}", last_error());
    }
    let exited = exited_with(process);
    let present = if exited.is_none() { module_loaded(process, dll) } else { None };
    judge_injection(code, exited, present).map_err(|why| anyhow!(why))
}

/// Whether the bootstrap is in the worker, from what is known once the injected
/// thread has ended.
///
/// `code` is that thread's exit code, `exited` the worker's own exit code if the
/// process is gone, `present` whether the DLL is in its module list (`None` when the
/// list could not be read).
///
/// The exit code alone would be wrong in both directions. It is the low 32 bits of a
/// 64-bit `HMODULE`, so a DLL mapped at a multiple of 4 GiB reads as a failed load; a
/// DLL keeps one base per boot, so that is every launch until the next reboot or
/// rebuild, not one in 65536. And a worker that dies while the DLL loads ends the
/// thread with the *process's* exit code, which is rarely 0, so that reads as a
/// successful load and the failure surfaces later as a handshake that never comes.
/// Hence the order here: a dead worker first, then the module list, and the exit
/// code only when the list cannot be read.
///
/// `GetLastError` is the host's, so it says nothing about a failed load; the usual
/// cause is a missing dependency of the DLL itself.
fn judge_injection(code: u32, exited: Option<u32>, present: Option<bool>) -> Result<(), String> {
    if let Some(exit) = exited {
        return Err(format!(
            "the worker exited with code {exit} ({exit:#010x}) while the bootstrap DLL \
             was loading"
        ));
    }
    match present {
        Some(true) => Ok(()),
        None if code != 0 => Ok(()),
        Some(false) => Err("LoadLibraryW failed inside the worker — the DLL or one of its \
                            dependencies could not be loaded"
            .into()),
        None => Err("LoadLibraryW returned 0 in its low 32 bits inside the worker and the \
                     worker's module list could not be read — the DLL or one of its \
                     dependencies could not be loaded, most likely"
            .into()),
    }
}

/// The exit code of `process` if it has ended, without waiting for it.
///
/// A zero-timeout wait rather than `GetExitCodeProcess` alone: 259 is both
/// `STILL_ACTIVE` and an exit code a process may choose.
fn exited_with(process: HANDLE) -> Option<u32> {
    if unsafe { WaitForSingleObject(process, 0) } != WAIT_OBJECT_0 {
        return None;
    }
    let mut code: u32 = 0;
    (unsafe { GetExitCodeProcess(process, &mut code) } != 0).then_some(code)
}

/// Whether a module with `dll`'s file name is loaded in `process`, or `None` when
/// its module list cannot be read.
///
/// By file name, compared without case: the loader records the path it resolved,
/// which need not be spelled like the one `LoadLibraryW` was given.
fn module_loaded(process: HANDLE, dll: &Path) -> Option<bool> {
    let want = dll.file_name()?.to_string_lossy().to_lowercase();
    let each = std::mem::size_of::<HMODULE>();
    let mut modules: Vec<HMODULE> = vec![std::ptr::null_mut(); 256];
    // The list can grow between two calls; a few rounds are plenty for a process
    // whose only running thread has just ended.
    for _ in 0..4 {
        let mut needed = 0u32;
        let ok = unsafe {
            EnumProcessModulesEx(
                process,
                modules.as_mut_ptr(),
                (modules.len() * each) as u32,
                &mut needed,
                LIST_MODULES_ALL,
            )
        };
        if ok == 0 {
            return None;
        }
        let count = needed as usize / each;
        if count > modules.len() {
            modules.resize(count + 16, std::ptr::null_mut());
            continue;
        }
        modules.truncate(count);
        let mut name = [0u16; 512];
        let mut unnamed = false;
        for &module in &modules {
            let n = unsafe {
                GetModuleBaseNameW(process, module, name.as_mut_ptr(), name.len() as u32)
            } as usize;
            if n == 0 {
                unnamed = true;
            } else if String::from_utf16_lossy(&name[..n]).to_lowercase() == want {
                return Some(true);
            }
        }
        // A module whose name could not be read might have been the one.
        return if unnamed { None } else { Some(false) };
    }
    None
}

/// `LoadLibraryW` in the host, which is `LoadLibraryW` in the child too: `kernel32`
/// is mapped at the same base in every process for the life of a boot.
fn load_library_w() -> Result<unsafe extern "system" fn(*mut c_void) -> u32> {
    let module = unsafe { GetModuleHandleW(wide(OsStr::new("kernel32.dll")).as_ptr()) };
    if module.is_null() {
        bail!("GetModuleHandleW(kernel32.dll) failed: {}", last_error());
    }
    let proc = unsafe { GetProcAddress(module, c"LoadLibraryW".as_ptr() as *const u8) };
    match proc {
        // Both are `extern "system"` functions taking one pointer-sized argument and
        // returning one; the thread-routine shape is what CreateRemoteThread needs.
        // (The return widths differ — HMODULE vs DWORD — which is exactly why the
        // thread exit code carries only the low 32 bits of the handle.)
        Some(p) => Ok(unsafe {
            std::mem::transmute::<
                unsafe extern "system" fn() -> isize,
                unsafe extern "system" fn(*mut c_void) -> u32,
            >(p)
        }),
        None => bail!("GetProcAddress(LoadLibraryW) failed: {}", last_error()),
    }
}

/// The host's environment plus the dispatch handshake, and the pipe handles if this
/// is a serving worker.
///
/// Built explicitly rather than by setting variables in this process: the host runs
/// a worker *pool*, and mutating shared process state to configure one child would
/// reach every other child launched at the same time.
///
/// The pipe handle *values* travel this way because an inherited handle keeps its
/// numeric value in the child, and because the worker needs them before any pipe
/// could be read to learn them.
fn environment_block(
    d: &Dispatch,
    pipes: &Pipes,
    extra: &[(String, String)],
    base: Option<&[String]>,
) -> Vec<u16> {
    let inherited: Vec<(OsString, OsString)> = match base {
        // Entries without a `=` past the first character (which a drive variable
        // such as `=C:` may start with) are not variables; they are dropped.
        Some(base) => base
            .iter()
            .filter_map(|e| {
                let at = e.char_indices().skip(1).find(|&(_, c)| c == '=').map(|(i, _)| i)?;
                Some((OsString::from(&e[..at]), OsString::from(&e[at + 1..])))
            })
            .collect(),
        None => std::env::vars_os().collect(),
    };
    let mut entries: Vec<(OsString, OsString)> = inherited
        .into_iter()
        .filter(|(k, _)| {
            let k = k.to_string_lossy();
            // A launch-time override replaces the host's value rather than being
            // shadowed by it — a duplicate key in the block is ambiguous.
            !is_buildozer_var(&k) && !extra.iter().any(|(e, _)| e.eq_ignore_ascii_case(&k))
        })
        .collect();
    entries.extend(extra.iter().map(|(k, v)| (k.into(), v.into())));

    entries.push((benv::DISPATCH_RVA.into(), format!("{:X}", d.rva).into()));
    entries.push((benv::DISPATCH_PROLOGUE.into(), hex(&d.prologue).into()));
    if let Some(e) = &d.exit {
        entries.push((benv::EXIT_RVA.into(), format!("{:X}", e.exit).into()));
        entries.push((benv::EXIT_STUB.into(), hex(&e.stub).into()));
    }
    entries.push((benv::CMD_PIPE.into(), handle_value(&pipes.cmd_read).into()));
    entries.push((benv::RES_PIPE.into(), handle_value(&pipes.res_write).into()));

    let mut block = Vec::new();
    for (k, v) in entries {
        block.extend(k.encode_wide());
        block.push(b'=' as u16);
        block.extend(v.encode_wide());
        block.push(0);
    }
    block.push(0); // the block itself is double-NUL terminated
    block
}

/// Whether a variable is one of ours, and so must not be inherited from the host's
/// own environment. Without this, running buildozer *inside* a worker's environment
/// (or under a leftover export) would hand a child stale pipe handles.
fn is_buildozer_var(name: &str) -> bool {
    matches!(
        name,
        benv::DISPATCH_RVA
            | benv::DISPATCH_PROLOGUE
            | benv::CMD_PIPE
            | benv::RES_PIPE
            | benv::EXIT_RVA
            | benv::EXIT_STUB
    )
}

fn handle_value(h: &OwnedHandle) -> String {
    format!("{}", h.as_raw_handle() as isize)
}

pub fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02X}"));
    }
    s
}

/// Build the command line for a launched process: the image as argv[0], then `args`.
///
/// # Quoting
///
/// These are the MSVCRT rules `CommandLineToArgvW` implements: an argument needs
/// quoting if it is empty or contains a space, tab or quote; inside quotes, a run of
/// backslashes is doubled only when it precedes a quote — including the closing one
/// — and an embedded quote is then escaped with one more (`2n+1` in all).
///
/// argv[0] is deliberately *not* escaped the same way, because the CRT does not
/// unescape it: it reads to the first space, or to the closing quote if the first
/// character is a quote. Backslash runs in a path like `C:\t\bin\` must therefore
/// pass through untouched.
pub(crate) fn command_line(image: &Path, args: &[String]) -> String {
    let mut out = String::new();

    // argv[0]: the image, verbatim — quoted only if it must be, never escaped.
    let exe = image.to_string_lossy();
    if exe.is_empty() || exe.contains([' ', '\t']) {
        out.push('"');
        out.push_str(&exe);
        out.push('"');
    } else {
        out.push_str(&exe);
    }

    // argv[1..]: `args`.
    for a in args {
        out.push(' ');
        quote_arg(a, &mut out);
    }
    out
}

fn quote_arg(a: &str, out: &mut String) {
    if !a.is_empty() && !a.contains([' ', '\t', '"']) {
        out.push_str(a);
        return;
    }
    out.push('"');
    let mut backslashes = 0usize;
    for c in a.chars() {
        match c {
            '\\' => {
                backslashes += 1;
            }
            '"' => {
                // Escape the run that precedes the quote, then the quote itself: n
                // backslashes before a quote become 2n+1, which reads back as n
                // backslashes and a literal quote.
                for _ in 0..2 * backslashes + 1 {
                    out.push('\\');
                }
                backslashes = 0;
                out.push('"');
            }
            _ => {
                for _ in 0..backslashes {
                    out.push('\\');
                }
                backslashes = 0;
                out.push(c);
            }
        }
    }
    // A trailing run would otherwise escape the closing quote.
    for _ in 0..backslashes * 2 {
        out.push('\\');
    }
    out.push('"');
}

fn wide(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain(std::iter::once(0)).collect()
}

fn wide_string(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
}

fn handle(h: &OwnedHandle) -> HANDLE {
    h.as_raw_handle() as HANDLE
}

fn exit_code_of(process: &OwnedHandle) -> Result<i32> {
    let mut code: u32 = 0;
    if unsafe { GetExitCodeProcess(handle(process), &mut code) } == 0 {
        bail!("GetExitCodeProcess failed: {}", last_error());
    }
    if code == STILL_ACTIVE as u32 {
        // A tool is entitled to exit with 259, so this is ambiguous by construction
        // in the Win32 API. Every caller here has already waited for the process, so
        // read it as the exit code and say nothing.
    }
    Ok(code as i32)
}

fn last_error() -> String {
    let code = unsafe { GetLastError() };
    format!("{} (os error {code})", std::io::Error::from_raw_os_error(code as i32))
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::System::Threading::GetCurrentProcess;

    #[test]
    fn a_loaded_module_is_found_by_name_whatever_its_case_or_directory() {
        let me = unsafe { GetCurrentProcess() };
        assert_eq!(module_loaded(me, Path::new("KERNEL32.DLL")), Some(true));
        assert_eq!(module_loaded(me, Path::new(r"C:\nowhere\Kernel32.dll")), Some(true));
        assert_eq!(module_loaded(me, Path::new("buildozer_no_such_module.dll")), Some(false));
        // Nothing to look for is not "absent".
        assert_eq!(module_loaded(me, Path::new("")), None);
        // Nor is a process whose modules cannot be read.
        assert_eq!(module_loaded(std::ptr::null_mut(), Path::new("kernel32.dll")), None);
    }

    #[test]
    fn a_running_process_has_not_exited() {
        assert_eq!(exited_with(unsafe { GetCurrentProcess() }), None);
    }

    /// The real thing, on a process in the state a worker is in when it is injected:
    /// created suspended, its loader not yet run. The image is this test binary,
    /// which is never resumed, and the DLL one of the system's with nothing in its
    /// `DllMain`.
    #[test]
    fn a_dll_injected_into_a_suspended_process_is_seen_in_its_module_list() {
        let image = std::env::current_exe().unwrap();
        let system = PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join("System32");
        let dll = system.join("version.dll");
        // An empty environment block: the process never runs.
        let w = launch_suspended(&image, &["never-run".to_string()], &[0, 0]).unwrap();
        let process = handle(&w.process);

        let loaded = inject(process, &dll);
        let seen = module_loaded(process, &dll);
        let missing = system.join("buildozer_no_such_module.dll");
        let refused = inject(process, &missing);
        let absent = module_loaded(process, &missing);
        assert!(w.abandon(), "the suspended process would not end");

        loaded.unwrap();
        assert_eq!(seen, Some(true));
        let why = format!("{:#}", refused.unwrap_err());
        assert!(why.contains("LoadLibraryW failed"), "{why}");
        assert_eq!(absent, Some(false));
        // And once it is gone, that is what an injection reports.
        let why = format!("{:#}", inject(process, &dll).unwrap_err());
        assert!(why.contains("VirtualAllocEx") || why.contains("exited"), "{why}");
    }

    #[test]
    fn injection_is_judged_by_the_module_list_not_by_half_a_handle() {
        // A DLL mapped at a multiple of 4 GiB: the thread's code is 0 and the load
        // succeeded.
        assert!(judge_injection(0, None, Some(true)).is_ok());
        assert!(judge_injection(0x8000_0000, None, Some(true)).is_ok());
        // Not there is not there, whatever the thread returned.
        let why = judge_injection(0, None, Some(false)).unwrap_err();
        assert!(why.contains("LoadLibraryW failed"), "{why}");
        assert!(judge_injection(0x7ff8_0000, None, Some(false)).is_err());
        // A worker that died ended the thread with its own exit code, which the
        // exit code alone would read as a module handle.
        let why = judge_injection(0xC000_0005, Some(0xC000_0005), None).unwrap_err();
        assert!(why.contains("0xc0000005") && why.contains("exited"), "{why}");
        assert!(judge_injection(0, Some(0), Some(true)).is_err());
        // With no module list, the code is all there is.
        assert!(judge_injection(0x7ff8_0000, None, None).is_ok());
        let why = judge_injection(0, None, None).unwrap_err();
        assert!(why.contains("could not be read"), "{why}");
    }

    /// The command line for an image and `args`.
    fn cl(args: &[&str]) -> String {
        let image = Path::new(r"C:\t\bin\llvm.exe");
        command_line(image, &args.iter().map(|s| s.to_string()).collect::<Vec<_>>())
    }

    #[test]
    fn the_image_path_is_argv0_and_the_arguments_follow_it() {
        // argv[0] is the image's path as it stands, unquoted when it has no space;
        // the arguments follow in order.
        assert_eq!(
            cl(&["clang-cl", "/c", "foo.cpp"]),
            r"C:\t\bin\llvm.exe clang-cl /c foo.cpp"
        );
    }

    #[test]
    fn arguments_with_spaces_are_quoted() {
        assert_eq!(
            cl(&["clang-cl", r"/IC:\Program Files\inc"]),
            r#"C:\t\bin\llvm.exe clang-cl "/IC:\Program Files\inc""#
        );
    }

    #[test]
    fn a_trailing_backslash_is_doubled_inside_quotes() {
        // Otherwise the backslash escapes the closing quote and the argument
        // swallows the rest of the command line — the classic /I"path\" bug.
        assert!(cl(&["x", r"C:\Program Files\"]).ends_with(r#"x "C:\Program Files\\""#));
    }

    #[test]
    fn embedded_quotes_survive_the_round_trip() {
        // Real rc.exe entries in an LLVM build's compilation database look exactly
        // like this.
        assert!(cl(&["rc", r#"-DRC_FILE_VERSION="0""#])
            .ends_with(r#"rc "-DRC_FILE_VERSION=\"0\"""#));
    }

    #[test]
    fn backslashes_before_an_embedded_quote_become_2n_plus_1() {
        // n backslashes then a quote: the n must be doubled and the quote escaped
        // with one more, or `a\"b` reads back as `a\b` (the run eats the quote).
        assert!(cl(&["x", r#"a\"b"#]).ends_with(r#"x "a\\\"b""#));
        assert!(cl(&["x", r#"a\\"b"#]).ends_with(r#"x "a\\\\\"b""#));
        // And a run that does not precede a quote still passes through untouched.
        assert!(cl(&["x", r#"C:\d "q\" e\"#]).ends_with(r#"x "C:\d \"q\\\" e\\""#));
    }

    #[test]
    fn interior_backslashes_are_left_alone() {
        // Only a run that precedes a quote is doubled; a path separator is not.
        assert!(cl(&["x", r"a\b\c d"]).ends_with(r#"x "a\b\c d""#));
    }

    #[test]
    fn an_empty_argument_becomes_an_empty_quoted_string() {
        assert!(cl(&["x", ""]).ends_with(r#"x """#));
    }

    #[test]
    fn argv0_keeps_its_backslashes() {
        // The CRT does not unescape argv[0], so doubling here would corrupt a path.
        assert!(cl(&["clang-cl"]).starts_with(r"C:\t\bin\llvm.exe"));
        let spaced = command_line(Path::new(r"C:\Program Files\llvm.exe"), &["clang-cl".into()]);
        assert_eq!(spaced, r#""C:\Program Files\llvm.exe" clang-cl"#);
    }

    #[test]
    fn hex_is_uppercase_and_zero_padded() {
        assert_eq!(hex(&[0x48, 0x89, 0x0F, 0x00]), "48890F00");
    }

    #[test]
    fn our_own_variables_are_never_inherited() {
        // A stale BUILDOZER_CMD_PIPE in the host's environment would hand a child a
        // handle value that means something else entirely in its address space.
        assert!(is_buildozer_var(benv::CMD_PIPE));
        assert!(is_buildozer_var(benv::DISPATCH_RVA));
        assert!(!is_buildozer_var("INCLUDE"));
    }

    #[test]
    fn the_tail_keeps_the_end_not_the_beginning() {
        let mut t = Tail::new();
        t.push(&vec![b'a'; Tail::CAP]);
        t.push(b"the actual error");
        let text = t.text();
        assert_eq!(text.len(), Tail::CAP);
        assert!(text.ends_with("the actual error"), "a failure's last words matter most");
    }

    #[test]
    fn memory_counters_come_back_populated_and_the_private_set_is_the_smaller_one() {
        // Read the host itself: no worker needed. If `private_working_set` is present
        // it must be a *subset* of the working set.
        let me = unsafe { windows_sys::Win32::System::Threading::GetCurrentProcess() };
        let m = memory_of(me);
        assert!(m.working_set > 0, "a running process has a working set");
        if let Some(private) = m.private_working_set {
            assert!(private > 0);
            assert!(private <= m.working_set, "private working set is part of the working set");
        }
    }

    #[test]
    fn a_dead_process_costs_nothing_rather_than_erroring() {
        // A worker may be gone by the time it is read, so this path is normal rather
        // than exceptional: zero, not a panic and not a stale figure.
        let m = memory_of(std::ptr::null_mut());
        assert_eq!(m.working_set, 0);
        assert_eq!(m.private_working_set, None);
    }

    #[test]
    fn pipes_are_created_non_inheritable() {
        // The invariant the pool depends on: nothing is inheritable except during
        // the locked window around CreateProcessW.
        let (r, w) = pipe().unwrap();
        for h in [handle(&r), handle(&w)] {
            let mut flags = 0u32;
            let ok = unsafe {
                windows_sys::Win32::Foundation::GetHandleInformation(h, &mut flags)
            };
            assert_ne!(ok, 0, "GetHandleInformation failed");
            assert_eq!(flags & HANDLE_FLAG_INHERIT, 0);
        }
    }
}
