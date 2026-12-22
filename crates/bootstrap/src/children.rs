//! The processes a job starts: sent to other warm workers, or started as asked and
//! counted.
//!
//! A tool in a warm worker can start processes of its own: clang's driver starts
//! `clang -cc1` and the linker whenever a command needs more than one job
//! ([Driver.cpp:4786](../../llvm-project/clang/lib/Driver/Driver.cpp#L4786) turns
//! in-process cc1 off then), `/Yc` steps start a `-cc1 -emit-pch` and a
//! `-cc1 -emit-obj`, and `llvm-reduce` starts its interestingness test for every
//! candidate.
//!
//! The image's `CreateProcessW` is hooked. A call a worker can reproduce is sent to the `buildozer serve` that launched this worker, as a
//! `run` request like any client's, with the call's command line, working directory
//! (the job's own if the call gives none), environment (the job's own, as it is at
//! the call, if the call gives none) and standard handles. If the server accepts it,
//! the child runs in another warm worker, and the tool gets a stand-in for the
//! process (below). Anything else, the server's fallback included, is the real
//! `CreateProcessW` with the call's own arguments. Every call is noted, with why it
//! started cold; the notes go back with the job's result and the server adds them up.
//!
//! # The stand-in
//!
//! The server creates a manual-reset event for the child's run and duplicates it
//! into this process ([`RunRequest::exit_event`]). The tool's `hProcess` and
//! `hThread` are copies of it that can only be waited on, and its process id is an
//! odd number, which no process has. The server signals the event once it has
//! written the `exit` reply, and on every other way the run ends, so the tool's own
//! `WaitForSingleObject` (LLVM's `sys::Wait`) is what waits; no thread of ours does.
//! These imports of the image are hooked for a stand-in:
//!
//! * `GetExitCodeProcess` answers `STILL_ACTIVE` until the event is signalled, then
//!   reads the `exit` reply, already in the pipe, and keeps the code. If it cannot be
//!   read, the answer is 1, what `buildozer run` and `buildozer ninja` exit with for a
//!   job the server lost. It clears the last error (see the hook).
//! * `GetProcessTimes` and `K32GetProcessMemoryInfo` are not hooked: they fail on a
//!   stand-in, and LLVM's `sys::Wait`, which clang's driver always asks for
//!   statistics, then leaves them empty.
//! * `TerminateProcess` closes the connection, which is what the server takes as
//!   "kill the worker"; the event is signalled once it has. The code asked for is the
//!   exit code from then on. A child that had already ended is not terminated, and
//!   the call fails with access denied, as it does for a process that has exited.
//! * `CloseHandle` of `hProcess` forgets the stand-in. A child still running then
//!   keeps running, as a cold one would, until the job ends.
//!
//! At the end of the job a child still running is stopped (its connection closed)
//! and waited for, up to 10 s; a cold child would outlive its parent. A parent job
//! that is cancelled, or whose worker dies, takes its children with it the same way:
//! its connections close. A server that dies takes every worker with it (they are in
//! its job object, `KILL_ON_JOB_CLOSE`).
//!
//! ## Why not a read posted on the connection
//!
//! The event of an overlapped read posted on the child's connection, signalled when
//! the server's `exit` reply arrives, cannot be the stand-in. The read would be
//! posted on the tool's thread, and Windows cancels the I/O a thread issued when that
//! thread exits: a tool thread that ends before its child would see the child end.
//! Associating the pipe with an I/O completion port is said to make its I/O
//! independent of the issuing thread; it does not. On Windows 11 Pro 10.0.26300, a
//! read on the client end of a byte-mode named pipe (opened with
//! `FILE_FLAG_OVERLAPPED`), posted by a thread that then exited, stayed pending while
//! that thread lived and completed with `ERROR_OPERATION_ABORTED` (995) right after
//! its exit: with the pipe associated with a completion port and without, and with
//! the low bit of `hEvent` set (no packet queued) or clear (the packet queued was the
//! 995 completion). Hence the event the server signals.
//!
//! # What runs cold
//!
//! Everything that would have to be reproduced in a worker and could not be, or is
//! not worth it yet: creation flags other than `CREATE_UNICODE_ENVIRONMENT`, handles
//! not inherited, security attributes, a `STARTUPINFO` asking for more than the
//! standard handles, C runtime descriptors passed in `lpReserved2`, a console as a
//! standard handle, a call without an application name. Also a parent that reports
//! process statistics (`-fproc-stat-report`, `CC_PRINT_PROC_STAT`): a stand-in has no
//! times or memory counters to answer `GetProcessTimes` and
//! `K32GetProcessMemoryInfo` with, and none are invented. LLVM's `sys::Wait` leaves
//! the statistics empty when those calls fail
//! ([Program.inc:630](../../llvm-project/llvm/lib/Support/Windows/Program.inc#L630)),
//! but such children stay cold all the same. An option given in a response file is
//! not seen here. `llvm-symbolizer` (started while crashing) and the tools the lit
//! shim runs cold also start cold. So does every call when the server runs children
//! cold (`BUILDOZER_CHILDREN=cold` in its environment, or in the job's).
//!
//! # State
//!
//! The notes and the stand-ins live in this DLL's memory, which the reset does not
//! touch. The notes are taken at the end of each job. A real child the tool never
//! closed is not closed here: its handle is the tool's. A stand-in's
//! handles are this module's, closed at the end of the job if the tool has not.

use core::ffi::c_void;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::sync::{Mutex, OnceLock};

use buildozer_common::client::{self, Connection};
use buildozer_common::serve::{Reply, Request, RunRequest, PROTOCOL_VERSION};
use buildozer_common::{ChildNote, JobRequest};
use windows_sys::core::BOOL;
use windows_sys::Win32::Foundation::{
    DuplicateHandle, GetLastError, SetLastError, ERROR_ACCESS_DENIED, ERROR_ENVVAR_NOT_FOUND, FILETIME,
    HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
};
use windows_sys::Win32::Storage::FileSystem::{GetFileType, FILE_TYPE_CHAR, FILE_TYPE_DISK, FILE_TYPE_PIPE};
use windows_sys::Win32::System::Console::{
    GetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE,
};
use windows_sys::Win32::System::Environment::GetEnvironmentVariableW;
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetProcessTimes, WaitForSingleObject, CREATE_UNICODE_ENVIRONMENT, PROCESS_INFORMATION,
    STARTF_USESTDHANDLES, STARTUPINFOW,
};

type CreateProcessWFn = unsafe extern "system" fn(
    *const u16,
    *mut u16,
    *const c_void,
    *const c_void,
    BOOL,
    u32,
    *const c_void,
    *const u16,
    *const STARTUPINFOW,
    *mut PROCESS_INFORMATION,
) -> BOOL;

type GetExitCodeProcessFn = unsafe extern "system" fn(HANDLE, *mut u32) -> BOOL;

static REAL_CREATE_PROCESS_W: AtomicUsize = AtomicUsize::new(0);
static REAL_GET_EXIT_CODE_PROCESS: AtomicUsize = AtomicUsize::new(0);

/// A job is running: calls are noted.
static NOTING: AtomicBool = AtomicBool::new(false);
/// The job's command line asks for process statistics.
static STATS_ASKED: AtomicBool = AtomicBool::new(false);
/// How many process handles are waiting to be closed, so that `CloseHandle`, a hot
/// path, takes no lock when there are none.
static OPEN: AtomicUsize = AtomicUsize::new(0);

struct State {
    notes: Vec<ChildNote>,
    /// Process handles the tool holds, with the note each belongs to.
    open: Vec<(usize, usize)>,
}

static STATE: Mutex<State> = Mutex::new(State { notes: Vec::new(), open: Vec::new() });

fn state() -> std::sync::MutexGuard<'static, State> {
    STATE.lock().unwrap_or_else(|e| e.into_inner())
}

/// The server's pipe, from the launch environment ([`buildozer_common::env::CHILD_PIPE`]);
/// `None` runs every child cold.
static CHILD_PIPE: OnceLock<Option<String>> = OnceLock::new();
/// The job's [`JobRequest::job_only_env`], for its children's requests.
static JOB_ONLY_ENV: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// A child running in another warm worker, as the tool holds it.
struct StandIn {
    /// The handle values the tool was given as `hProcess` and `hThread`; 0 once it
    /// closed them.
    process: usize,
    thread: usize,
    /// This module's own copy of the event the server signals.
    event: OwnedHandle,
    /// The connection the `exit` reply comes on; closing it stops the child.
    conn: Option<Connection>,
    /// The exit code, once known.
    code: Option<u32>,
    /// Its note in [`State::notes`].
    note: usize,
}

static STAND_INS: Mutex<Vec<StandIn>> = Mutex::new(Vec::new());
/// How many stand-ins there are, so that the hooks take no lock when there are none.
static STAND_IN_COUNT: AtomicUsize = AtomicUsize::new(0);
/// The next process id given to a stand-in: odd, which no process id is.
static NEXT_FAKE_ID: AtomicU32 = AtomicU32::new(0x4000_0001);

fn stand_ins() -> std::sync::MutexGuard<'static, Vec<StandIn>> {
    STAND_INS.lock().unwrap_or_else(|e| e.into_inner())
}

/// `GetExitCodeProcess`'s answer for a process that has not exited.
const STILL_ACTIVE: u32 = 259;
/// The exit code of a child whose `exit` reply could not be read: what `buildozer
/// run` and `buildozer ninja` exit with for a job the server lost.
const LOST_CODE: u32 = 1;
/// The standard right to wait on an object.
const SYNCHRONIZE: u32 = 0x0010_0000;

/// Hook the image's `CreateProcessW` and `GetExitCodeProcess`. Before the snapshot,
/// like every other hook; the server's pipe is read now, from the launch environment
/// (a job's environment replaces it while the job runs).
pub fn install() {
    let pipe = std::env::var(buildozer_common::env::CHILD_PIPE).ok().filter(|p| !p.is_empty());
    match &pipe {
        Some(p) => log!(s "children of jobs go to ", s p),
        None => log!(s "children of jobs start cold: no server pipe was given"),
    }
    let _ = CHILD_PIPE.set(pipe);
    if let Some(real) = unsafe { crate::iat::hook(b"CreateProcessW", create_process_w_hook as *const c_void) } {
        REAL_CREATE_PROCESS_W.store(real as usize, Ordering::SeqCst);
    }
    if let Some(real) = unsafe { crate::iat::hook(b"GetExitCodeProcess", get_exit_code_process_hook as *const c_void) } {
        REAL_GET_EXIT_CODE_PROCESS.store(real as usize, Ordering::SeqCst);
    }
}

/// A job starts: note what it starts from now on.
pub fn begin_job(job: &JobRequest) {
    {
        let mut s = state();
        s.notes.clear();
        s.open.clear();
        OPEN.store(0, Ordering::SeqCst);
    }
    *JOB_ONLY_ENV.lock().unwrap_or_else(|e| e.into_inner()) = job.job_only_env.clone();
    STATS_ASKED.store(job.argv.iter().any(|a| a.contains("-fproc-stat-report")), Ordering::SeqCst);
    NOTING.store(true, Ordering::SeqCst);
}

/// The job ended: its notes, with the time of every child that has exited since.
///
/// A warm child still running is stopped first, and waited for up to 10 s, and the
/// stand-ins' handles are closed: the image's memory, which held their values, is
/// about to be reset. Called before the job's standard handles are closed, so that a
/// child stopped here no longer holds copies of them when the client is told.
pub fn end_job() -> Vec<ChildNote> {
    NOTING.store(false, Ordering::SeqCst);
    let left = {
        let mut v = stand_ins();
        STAND_IN_COUNT.store(0, Ordering::SeqCst);
        core::mem::take(&mut *v)
    };
    for mut si in left {
        if si.code.is_none() && !signalled(&si.event, 0) {
            log!(s "a warm child was still running at the end of its parent's job: stopping it");
            si.conn = None;
            signalled(&si.event, 10_000);
        }
        let _ = exit_code(&mut si);
        for h in [si.process, si.thread] {
            if h != 0 {
                // Reason: copies of the event this module made for the tool.
                unsafe { windows_sys::Win32::Foundation::CloseHandle(h as HANDLE) };
            }
        }
    }
    let mut s = state();
    take(&mut s)
}

/// [`end_job`] for a crashing or exiting process: nothing if the notes are busy. The
/// stand-ins are left as they are: the process is ending, and its connections close
/// with it, which stops the children.
pub fn end_job_without_blocking() -> Vec<ChildNote> {
    NOTING.store(false, Ordering::SeqCst);
    match STATE.try_lock() {
        Ok(mut s) => take(&mut s),
        Err(_) => Vec::new(),
    }
}

fn signalled(h: &OwnedHandle, ms: u32) -> bool {
    unsafe { WaitForSingleObject(h.as_raw_handle() as HANDLE, ms) == WAIT_OBJECT_0 }
}

/// The stand-in's exit code, if its run has ended: read from the `exit` reply the
/// first time, and the connection closed.
fn exit_code(si: &mut StandIn) -> Option<u32> {
    if let Some(c) = si.code {
        return Some(c);
    }
    if !signalled(&si.event, 0) {
        return None;
    }
    let (code, ms) = match si.conn.as_ref().map(|c| c.recv(None)) {
        Some(Ok(Some(Reply::Exit { code, ms, .. }))) => (code, Some(ms)),
        other => {
            let why = match other {
                None => "its connection was closed".to_string(),
                Some(Ok(r)) => format!("the server answered {r:?}"),
                Some(Err(e)) => format!("{e:?}"),
            };
            log!(s "the exit of a warm child could not be read, so it is reported as 1: ", s &why);
            (LOST_CODE, None)
        }
    };
    si.conn = None;
    si.code = Some(code);
    if let Some(n) = state().notes.get_mut(si.note) {
        n.ms = ms;
    }
    Some(code)
}

/// From the `TerminateProcess` hook ([`crate::containment`]): `Some` with the answer
/// if `h` is a stand-in.
pub fn terminate(h: HANDLE, code: u32) -> Option<BOOL> {
    if STAND_IN_COUNT.load(Ordering::Relaxed) == 0 {
        return None;
    }
    let mut v = stand_ins();
    let si = v.iter_mut().find(|si| si.process == h as usize)?;
    if exit_code(si).is_some() {
        unsafe { SetLastError(ERROR_ACCESS_DENIED) };
        return Some(0);
    }
    // The server sees the connection close, kills the child's worker and then
    // signals the event; the tool's wait ends there, with this code.
    si.code = Some(code);
    si.conn = None;
    Some(1)
}

/// Stand-in for the image's `GetExitCodeProcess`.
///
/// # Safety
/// Installed by [`install`] in place of `GetExitCodeProcess`, with its exact signature.
unsafe extern "system" fn get_exit_code_process_hook(h: HANDLE, code: *mut u32) -> BOOL {
    if STAND_IN_COUNT.load(Ordering::Relaxed) != 0 {
        let mut v = stand_ins();
        if let Some(si) = v.iter_mut().find(|si| si.process == h as usize) {
            let c = exit_code(si).unwrap_or(STILL_ACTIVE);
            drop(v);
            if !code.is_null() {
                unsafe { *code = c };
            }
            // Cleared: LLVM's `sys::Wait` reads the last error after this call and
            // skips its `CloseHandle` if it is `ERROR_INVALID_HANDLE`, which is what
            // the `GetProcessTimes` it calls first (clang's driver always asks for
            // statistics) leaves on a stand-in. A real process would have left the
            // error as it was.
            unsafe { SetLastError(0) };
            return 1;
        }
    }
    let real: GetExitCodeProcessFn = unsafe { core::mem::transmute(REAL_GET_EXIT_CODE_PROCESS.load(Ordering::Relaxed)) };
    unsafe { real(h, code) }
}

fn take(s: &mut State) -> Vec<ChildNote> {
    let open = core::mem::take(&mut s.open);
    OPEN.store(0, Ordering::SeqCst);
    for (h, i) in open {
        if let Some(n) = s.notes.get_mut(i) {
            n.ms = lifetime_ms(h as HANDLE);
        }
    }
    core::mem::take(&mut s.notes)
}

/// From the `CloseHandle` hook, before the close: a child's handle closing is when
/// its time is read.
pub fn on_close(h: HANDLE) {
    if STAND_IN_COUNT.load(Ordering::Relaxed) != 0 {
        let e = unsafe { GetLastError() };
        forget_stand_in(h);
        unsafe { SetLastError(e) };
    }
    if OPEN.load(Ordering::Relaxed) == 0 {
        return;
    }
    let e = unsafe { GetLastError() };
    {
        let mut s = state();
        if let Some(at) = s.open.iter().position(|&(o, _)| o == h as usize) {
            let (_, i) = s.open.swap_remove(at);
            OPEN.store(s.open.len(), Ordering::SeqCst);
            let ms = lifetime_ms(h);
            if let Some(n) = s.notes.get_mut(i) {
                n.ms = ms;
            }
        }
    }
    unsafe { SetLastError(e) };
}

/// The tool closes `h`: if it is a stand-in's process handle, the stand-in is
/// forgotten once its run has ended, and kept until the end of the job if not.
fn forget_stand_in(h: HANDLE) {
    let mut v = stand_ins();
    let Some(at) = v.iter().position(|si| si.process == h as usize || si.thread == h as usize) else {
        return;
    };
    let si = &mut v[at];
    if si.thread == h as usize {
        si.thread = 0;
    } else {
        si.process = 0;
        let _ = exit_code(si);
    }
    if si.process == 0 && si.thread == 0 && si.code.is_some() {
        v.swap_remove(at);
        STAND_IN_COUNT.store(v.len(), Ordering::SeqCst);
    }
}

/// From creation to exit, ms; `None` while the process runs.
fn lifetime_ms(h: HANDLE) -> Option<f64> {
    let zero = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
    let (mut created, mut exited, mut kernel, mut user) = (zero, zero, zero, zero);
    if unsafe { GetProcessTimes(h, &mut created, &mut exited, &mut kernel, &mut user) } == 0 {
        return None;
    }
    let t = |f: FILETIME| ((f.dwHighDateTime as u64) << 32) | f.dwLowDateTime as u64;
    let (c, x) = (t(created), t(exited));
    (x != 0 && x >= c).then(|| (x - c) as f64 / 10_000.0)
}

/// The program's file name, lower case: from the application name, else from the
/// command line's first word.
fn program_name(app: *const u16, cmd: *const u16) -> String {
    let path = if !app.is_null() {
        unsafe { wide(app) }
    } else if !cmd.is_null() {
        let line = unsafe { wide(cmd) };
        let line = line.trim_start();
        match line.strip_prefix('"') {
            Some(rest) => rest.split('"').next().unwrap_or("").to_string(),
            None => line.split([' ', '\t']).next().unwrap_or("").to_string(),
        }
    } else {
        String::new()
    };
    path.rsplit(['\\', '/']).next().unwrap_or("").to_lowercase()
}

/// # Safety
/// `p` must point at a NUL-terminated UTF-16 string.
unsafe fn wide(p: *const u16) -> String {
    let mut n = 0;
    while n < 32_768 && unsafe { *p.add(n) } != 0 {
        n += 1;
    }
    String::from_utf16_lossy(unsafe { core::slice::from_raw_parts(p, n) })
}

/// Whether the environment variable `name` exists in this process, empty or not, as
/// `getenv` sees it.
fn env_set(name: &str) -> bool {
    let w: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
    let mut buf = [0u16; 4];
    let n = unsafe { GetEnvironmentVariableW(w.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
    n != 0 || unsafe { GetLastError() } != ERROR_ENVVAR_NOT_FOUND
}

/// The child's standard handles: the call's, or this process's.
fn std_handles(si: &STARTUPINFOW) -> [HANDLE; 3] {
    match si.dwFlags & STARTF_USESTDHANDLES {
        0 => unsafe {
            [GetStdHandle(STD_INPUT_HANDLE), GetStdHandle(STD_OUTPUT_HANDLE), GetStdHandle(STD_ERROR_HANDLE)]
        },
        _ => [si.hStdInput, si.hStdOutput, si.hStdError],
    }
}

/// A Unicode environment block as `NAME=value` strings.
///
/// # Safety
/// `block` must point at a block of NUL-terminated strings ended by an empty one.
unsafe fn environment_block(block: *const u16) -> Vec<String> {
    let mut out = Vec::new();
    let mut p = block;
    loop {
        let mut n = 0usize;
        while unsafe { *p.add(n) } != 0 {
            n += 1;
        }
        if n == 0 {
            return out;
        }
        out.push(String::from_utf16_lossy(unsafe { core::slice::from_raw_parts(p, n) }));
        p = unsafe { p.add(n + 1) };
    }
}

/// Whether `env` says `BUILDOZER_CHILDREN=cold`.
fn says_cold(env: &[String]) -> bool {
    let name = buildozer_common::env::CHILDREN;
    env.iter().any(|e| {
        e.len() > name.len()
            && e[..name.len()].eq_ignore_ascii_case(name)
            && e.as_bytes()[name.len()] == b'='
            && e[name.len() + 1..].eq_ignore_ascii_case("cold")
    })
}

/// Send the call to the server. `Ok` with `pi` filled in for a stand-in if it took
/// the child; otherwise why not, and nothing was started.
///
/// # Safety
/// The arguments are `CreateProcessW`'s, already judged by [`cold_because`]: `app`
/// and `si` are not null, `env` is null or a Unicode block.
unsafe fn run_warm(
    app: *const u16,
    cmd: *const u16,
    env: *const c_void,
    cwd: *const u16,
    si: &STARTUPINFOW,
    pi: *mut PROCESS_INFORMATION,
) -> Result<StandIn, String> {
    let Some(pipe) = CHILD_PIPE.get().and_then(|p| p.as_deref()) else {
        return Err("the server runs children cold, or none launched this worker".into());
    };
    if pi.is_null() {
        return Err("no PROCESS_INFORMATION".into());
    }
    let program = unsafe { wide(app) };
    let line = match cmd.is_null() {
        true => format!("\"{program}\""),
        false => unsafe { wide(cmd) },
    };
    let argv = buildozer_common::cmdline::parse(&line);
    let cwd = match cwd.is_null() {
        true => std::env::current_dir().map_err(|e| format!("the current directory: {e}"))?,
        false => std::path::absolute(unsafe { wide(cwd) }).map_err(|e| format!("the directory asked for: {e}"))?,
    };
    let env = match env.is_null() {
        true => client::environment(),
        false => unsafe { environment_block(env as *const u16) },
    };
    if says_cold(&env) {
        return Err("BUILDOZER_CHILDREN=cold in the job's environment".into());
    }
    let [stdin, stdout, stderr] = std_handles(si).map(|h| h as u64);
    let req = RunRequest {
        version: PROTOCOL_VERSION,
        program,
        argv,
        cwd: cwd.to_string_lossy().into_owned(),
        env,
        stdin,
        stdout,
        stderr,
        command_line: Some(line),
        job_only_env: JOB_ONLY_ENV.lock().unwrap_or_else(|e| e.into_inner()).clone(),
        exit_event: true,
    };
    let conn = match client::connect(pipe) {
        Ok(Some(c)) => c,
        Ok(None) => return Err("no server on its pipe".into()),
        Err(e) => return Err(e),
    };
    conn.send(&Request::Run(req)).map_err(|e| format!("sending the request: {e}"))?;
    let event = match conn.recv(None) {
        Ok(Some(Reply::Accepted { exit_event: Some(h), .. })) => {
            // Reason: the server put this handle into this process for us.
            unsafe { OwnedHandle::from_raw_handle(h as usize as _) }
        }
        Ok(Some(Reply::Accepted { exit_event: None, .. })) => {
            // Closing the connection stops it; not seen from this server.
            return Err("the server took it without an exit event; stopped".into());
        }
        Ok(Some(Reply::Fallback { reason })) => return Err(format!("the server: {reason}")),
        Ok(Some(Reply::Error { message })) => return Err(format!("the server: {message}")),
        Ok(other) => return Err(format!("the server answered {other:?}")),
        Err(e) => return Err(format!("reading the server's answer: {e:?}")),
    };
    let copy = || {
        let me = unsafe { GetCurrentProcess() };
        let mut out: HANDLE = core::ptr::null_mut();
        // Reason: a handle this process owns, copied with only the right to wait.
        match unsafe { DuplicateHandle(me, event.as_raw_handle() as HANDLE, me, &mut out, SYNCHRONIZE, 0, 0) } {
            0 => None,
            _ => Some(out as usize),
        }
    };
    let (Some(process), Some(thread)) = (copy(), copy()) else {
        // Unlikely enough not to try harder: the child is stopped and runs cold.
        return Err("the exit event could not be copied; stopped".into());
    };
    let id = NEXT_FAKE_ID.fetch_add(2, Ordering::SeqCst);
    unsafe {
        (*pi).hProcess = process as HANDLE;
        (*pi).hThread = thread as HANDLE;
        (*pi).dwProcessId = id;
        (*pi).dwThreadId = id;
    }
    Ok(StandIn { process, thread, event, conn: Some(conn), code: None, note: usize::MAX })
}

/// The call, as far as a warm worker is concerned: `None` if one could take it.
#[allow(clippy::too_many_arguments)]
fn cold_because(
    program: &str,
    app: *const u16,
    process_attributes: *const c_void,
    thread_attributes: *const c_void,
    inherit: BOOL,
    flags: u32,
    env: *const c_void,
    si: *const STARTUPINFOW,
) -> Option<String> {
    if app.is_null() {
        return Some("no application name".into());
    }
    let other = flags & !CREATE_UNICODE_ENVIRONMENT;
    if other != 0 {
        return Some(format!("creation flags {other:#x}"));
    }
    if !env.is_null() && flags & CREATE_UNICODE_ENVIRONMENT == 0 {
        return Some("an ANSI environment".into());
    }
    if inherit == 0 {
        return Some("handles not inherited".into());
    }
    if !process_attributes.is_null() || !thread_attributes.is_null() {
        return Some("security attributes".into());
    }
    if si.is_null() {
        return Some("no STARTUPINFO".into());
    }
    let si = unsafe { &*si };
    let other = si.dwFlags & !STARTF_USESTDHANDLES;
    if other != 0 {
        return Some(format!("startup flags {other:#x}"));
    }
    if si.cbReserved2 != 0 || !si.lpReserved2.is_null() {
        return Some("C runtime descriptors in lpReserved2".into());
    }
    if !si.lpDesktop.is_null() || !si.lpTitle.is_null() {
        return Some("a desktop or a console title".into());
    }
    for h in std_handles(si) {
        if h.is_null() || h == INVALID_HANDLE_VALUE {
            return Some("a standard handle missing".into());
        }
        // As a streamed job's own handles are judged (`stdio::unusable`): a disk file,
        // a pipe or the null device. ninja gives its commands NUL as input.
        const FILE_DEVICE_NULL: u32 = 0x15;
        match unsafe { GetFileType(h) } {
            FILE_TYPE_DISK | FILE_TYPE_PIPE => {}
            FILE_TYPE_CHAR if crate::stdio::device_type(h) == Some(FILE_DEVICE_NULL) => {}
            FILE_TYPE_CHAR => return Some("a console as a standard handle".into()),
            _ => return Some("a standard handle that is not a file, a pipe or NUL".into()),
        }
    }
    if STATS_ASKED.load(Ordering::Relaxed) || env_set("CC_PRINT_PROC_STAT") {
        return Some("the parent reports process statistics".into());
    }
    let stem = program.strip_suffix(".exe").unwrap_or(program);
    if stem == "llvm-symbolizer" {
        return Some("llvm-symbolizer, started while crashing".into());
    }
    // The tools the lit shim runs cold (COLD_TOOLS in lit/buildozer_lit_shim.py).
    const COLD_TOOLS: [&str; 6] =
        ["lli", "lli-child-target", "llvm-jitlink", "llvm-jitlink-executor", "clang-repl", "c-index-test"];
    if COLD_TOOLS.contains(&stem) {
        return Some("a tool lit runs cold".into());
    }
    None
}

/// Stand-in for the image's `CreateProcessW`: the call as made, then a note.
///
/// # Safety
/// Installed by [`install`] in place of `CreateProcessW`, with its exact signature.
#[allow(clippy::too_many_arguments)]
unsafe extern "system" fn create_process_w_hook(
    app: *const u16,
    cmd: *mut u16,
    process_attributes: *const c_void,
    thread_attributes: *const c_void,
    inherit: BOOL,
    flags: u32,
    env: *const c_void,
    cwd: *const u16,
    si: *const STARTUPINFOW,
    pi: *mut PROCESS_INFORMATION,
) -> BOOL {
    let real: CreateProcessWFn = unsafe { core::mem::transmute(REAL_CREATE_PROCESS_W.load(Ordering::Relaxed)) };
    if !NOTING.load(Ordering::Relaxed) {
        return unsafe { real(app, cmd, process_attributes, thread_attributes, inherit, flags, env, cwd, si, pi) };
    }
    // Before the call: the standard handles are the caller's until it returns.
    let program = program_name(app, cmd);
    let mut why = cold_because(&program, app, process_attributes, thread_attributes, inherit, flags, env, si);
    if why.is_none() {
        let e = unsafe { GetLastError() };
        match unsafe { run_warm(app, cmd, env, cwd, &*si, pi) } {
            Ok(mut stand_in) => {
                {
                    let mut s = state();
                    s.notes.push(ChildNote { program, cold_because: String::new(), ms: None, warm: true });
                    stand_in.note = s.notes.len() - 1;
                }
                let mut v = stand_ins();
                v.push(stand_in);
                STAND_IN_COUNT.store(v.len(), Ordering::SeqCst);
                drop(v);
                unsafe { SetLastError(e) };
                return 1;
            }
            Err(reason) => why = Some(reason),
        }
        unsafe { SetLastError(e) };
    }
    let ok = unsafe { real(app, cmd, process_attributes, thread_attributes, inherit, flags, env, cwd, si, pi) };
    let e = unsafe { GetLastError() };
    let mut note = ChildNote { program, cold_because: why.unwrap_or_default(), ms: None, warm: false };
    if ok == 0 {
        note.cold_because = format!("CreateProcessW failed ({e})");
    }
    {
        let mut s = state();
        s.notes.push(note);
        if ok != 0 && !pi.is_null() {
            let i = s.notes.len() - 1;
            let h = unsafe { (*pi).hProcess } as usize;
            s.open.push((h, i));
            OPEN.store(s.open.len(), Ordering::SeqCst);
        }
    }
    unsafe { SetLastError(e) };
    ok
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::Storage::FileSystem::PIPE_ACCESS_DUPLEX;
    use windows_sys::Win32::System::Pipes::{ConnectNamedPipe, CreateNamedPipeW, PIPE_TYPE_BYTE, PIPE_WAIT};
    use std::os::windows::io::IntoRawHandle;
    use windows_sys::Win32::System::Threading::{CreateEventW, SetEvent, INFINITE};

    /// A server for one stand-in: it sends `exit` (if given) when told to, or waits
    /// for the client to close the connection, then signals the event, as
    /// `buildozer serve` does. Returns the stand-in and a sender that says "exit now".
    fn stand_in(tag: &str, exit: Option<u32>) -> (StandIn, std::sync::mpsc::Sender<()>, std::thread::JoinHandle<()>) {
        let name = format!(r"\\.\pipe\bz-standin-{tag}-{}", std::process::id());
        let wname: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
        let server = unsafe {
            CreateNamedPipeW(wname.as_ptr(), PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_WAIT, 1, 65536, 65536, 0, core::ptr::null())
        };
        assert_ne!(server, INVALID_HANDLE_VALUE);
        let event = unsafe { CreateEventW(core::ptr::null(), 1, 0, core::ptr::null()) };
        assert!(!event.is_null());
        let event = unsafe { OwnedHandle::from_raw_handle(event as _) };
        let ev = event.try_clone().unwrap();
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        let sh = server as usize;
        let t = std::thread::spawn(move || {
            unsafe { ConnectNamedPipe(sh as HANDLE, core::ptr::null_mut()) };
            let mut f = unsafe { std::fs::File::from_raw_handle(sh as _) };
            match exit {
                Some(code) => {
                    rx.recv().unwrap();
                    let reply = Reply::Exit { code, outcome: "returned".into(), ms: 12.5, timing: None };
                    buildozer_common::wire::send(&mut f, &reply).unwrap();
                }
                None => {
                    // Until the client closes its end.
                    let mut b = [0u8; 1];
                    let _ = std::io::Read::read(&mut f, &mut b);
                }
            }
            unsafe { SetEvent(ev.as_raw_handle() as HANDLE) };
            drop(f);
        });
        let conn = client::connect(&name).unwrap().unwrap();
        let dup = |h: &OwnedHandle| h.try_clone().unwrap().into_raw_handle() as usize;
        let si = StandIn { process: dup(&event), thread: 0, event, conn: Some(conn), code: None, note: usize::MAX };
        (si, tx, t)
    }

    fn add(si: StandIn) -> HANDLE {
        let h = si.process as HANDLE;
        let mut v = stand_ins();
        v.push(si);
        STAND_IN_COUNT.store(v.len(), Ordering::SeqCst);
        h
    }

    fn exit_code_of(h: HANDLE) -> u32 {
        let mut c = 0u32;
        assert_eq!(unsafe { get_exit_code_process_hook(h, &mut c) }, 1);
        c
    }

    /// The other tests here use no stand-in, so this one has the table to itself.
    #[test]
    fn a_stand_in_answers_as_a_process_does() {
        // The exit reply is read once the event is signalled, and kept.
        let (si, go, t) = stand_in("exit", Some(42));
        let h = add(si);
        assert_eq!(exit_code_of(h), STILL_ACTIVE);
        go.send(()).unwrap();
        assert_eq!(unsafe { WaitForSingleObject(h, 10_000) }, WAIT_OBJECT_0);
        assert_eq!(exit_code_of(h), 42);
        assert_eq!(exit_code_of(h), 42, "kept");
        // A process that has exited is not terminated.
        unsafe { SetLastError(0) };
        assert_eq!(terminate(h, 1), Some(0));
        assert_eq!(unsafe { GetLastError() }, ERROR_ACCESS_DENIED);
        on_close(h);
        unsafe { windows_sys::Win32::Foundation::CloseHandle(h) };
        assert!(stand_ins().is_empty(), "forgotten once closed and ended");
        t.join().unwrap();

        // `sys::Wait` with a timeout: the wait times out, `TerminateProcess(h, 1)`,
        // then an infinite wait, which ends when the server has seen the connection
        // close; the exit code is the one asked for.
        let (si, _go, t) = stand_in("terminate", None);
        let h = add(si);
        assert_eq!(unsafe { WaitForSingleObject(h, 100) }, windows_sys::Win32::Foundation::WAIT_TIMEOUT);
        assert_eq!(terminate(h, 1), Some(1));
        assert_eq!(unsafe { WaitForSingleObject(h, INFINITE) }, WAIT_OBJECT_0);
        assert_eq!(exit_code_of(h), 1);
        on_close(h);
        unsafe { windows_sys::Win32::Foundation::CloseHandle(h) };
        t.join().unwrap();

        // Closed while running: kept until the end of the job, which stops it.
        let (si, _go, t) = stand_in("orphan", None);
        let h = add(si);
        on_close(h);
        unsafe { windows_sys::Win32::Foundation::CloseHandle(h) };
        assert_eq!(stand_ins().len(), 1, "still running, so kept");
        let _ = end_job();
        assert!(stand_ins().is_empty());
        t.join().unwrap();
    }

    fn w(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(Some(0)).collect()
    }

    #[test]
    fn the_program_is_named_by_its_file_name() {
        let app = w(r"C:\t\bin\Clang-CL.exe");
        assert_eq!(program_name(app.as_ptr(), core::ptr::null()), "clang-cl.exe");
        let cmd = w(r#""C:\Program Files\x\lld-link" /out:a.exe"#);
        assert_eq!(program_name(core::ptr::null(), cmd.as_ptr()), "lld-link");
        let cmd = w(r"C:\t\FileCheck.exe a.ll");
        assert_eq!(program_name(core::ptr::null(), cmd.as_ptr()), "filecheck.exe");
    }
}
