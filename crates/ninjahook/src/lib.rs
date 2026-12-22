//! The hook `buildozer ninja` loads into `ninja.exe`: ninja's commands, run by warm
//! workers, without a process of their own.
//!
//! `buildozer ninja` starts ninja suspended, loads this DLL into it and resumes it.
//! `DllMain` redirects five imports of ninja's own image (`buildozer_common::iat`;
//! `KERNEL32.dll` is left alone, so this DLL's own calls are not redirected):
//!
//! * `CreateProcessA`, which ninja calls once per command, on its one main thread.
//! * `GetExitCodeProcess`, `GetProcessId`, `GenerateConsoleCtrlEvent` and
//!   `CloseHandle`: the four things ninja does with a process handle besides waiting
//!   on it.
//!
//! # A command, taken
//!
//! A call is taken only when it is clearly one this can run: no application name, the
//! standard handles given (`STARTF_USESTDHANDLES`, which ninja sets for every command
//! not in the `console` pool), handles inherited, no flags but
//! `CREATE_NEW_PROCESS_GROUP`, no environment or directory of its own, and a program
//! given with a path to an existing `.exe`. Everything else goes to the real
//! `CreateProcessA` on the calling thread, with unchanged arguments and the last
//! error it set (ninja treats `ERROR_FILE_NOT_FOUND` as a failed command, anything
//! else as fatal). Two programs are not run as they are named (see below): the
//! launcher `buildozer.exe run -- ...`, and the system's `cmd.exe /C "..."`.
//!
//! A taken call returns at once. It duplicates the three standard handles (ninja
//! closes its copies of the pipe end and `NUL` right after the call), answers with a
//! *stand-in*: an event for `hProcess` and another handle to it for `hThread`, and an
//! odd process id no real process has, and hands the command to a thread of its own.
//! That thread asks the server to run it warm, with the duplicated handles; when the
//! server says to run it cold, the thread starts it as an ordinary process itself.
//! Ninja's main thread never waits for the server or for a worker.
//!
//! Ninja learns that a command ended from its output pipe breaking, then waits on the
//! process handle and reads the exit code. So the thread, when the command is done,
//! stores the exit code and signals the stand-in *first*, and only then closes its
//! copies of the pipe end, which are the last ones (the worker closes its own at the
//! end of the job): ninja never finds the stand-in unsignalled.
//!
//! # Handle values, which Windows reuses
//!
//! A stand-in is known by its value in ninja, and ninja closes it after reading the
//! exit code. The `CloseHandle` hook forgets the stand-in before the real close, so
//! a real process handle that later gets the same value is never taken for it. The
//! thread signals its own handle to the event, never ninja's value.
//!
//! # Inheritance
//!
//! Ninja's `CreateProcessA` inherits every inheritable handle in the process. The
//! duplicates are made non-inheritable, so no other command can end up holding a pipe
//! end (ninja would then not see that command end until the other one did). A cold
//! fallback needs its handles inheritable: it lists them with
//! `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`, so it inherits nothing else, and makes them
//! inheritable only while holding [`INHERIT`] for reading; a call passed through to
//! the real `CreateProcessA` holds it for writing.
//!
//! # Ctrl+C
//!
//! Ninja sends `CTRL_BREAK_EVENT` to each running command's process group (it
//! creates them in groups of their own), then waits for each. For a stand-in the
//! hook cancels the command instead: a warm one by closing its connection, which the
//! server answers by killing the worker (and the thread waits until the worker is
//! gone); a cold one by passing the event on to the real process. Either way the
//! command ends with `STATUS_CONTROL_C_EXIT`, as a cold one would.
//!
//! # A command is a list of steps
//!
//! A job runs a sequence of [`Step`]s that share its output pipe, stopping at the
//! first that fails, whose exit code is the job's. The pipe ends are closed only after
//! the last step and after the exit code is stored, so ninja sees one command. A
//! cancel stops the step running and runs no other.
//!
//! * An ordinary command is one step.
//! * `buildozer.exe run -- PROGRAM ARGS` (a tree configured with buildozer as its
//!   compiler launcher), with nothing between `run` and `--`, is one step: PROGRAM,
//!   with the command line `buildozer run` would give it ([`cmdline::join`]). No
//!   `buildozer run` process is started.
//! * The system's `cmd.exe /C "..."` (CMake's `cd /D DIR && tool ARGS && cmake -E
//!   ...` lines) becomes the steps the line names, decided before anything runs
//!   ([`cmdline::parse_cmd_c`]): only `&&` between steps, nothing cmd.exe would
//!   interpret (`| < > ^ % !`, a lone `&`, `||`, parentheses, `@`), `cd /D DIR` to an
//!   existing directory and `cd .` as the only builtins, and every program given with
//!   a path to an existing `.exe`. Each step gets the directory and the environment
//!   cmd.exe would give it (`PROMPT`, `=X:`, `=ExitCode`); the hook's own directory
//!   never changes. Those variables, and the `=X:` ones of ninja's own commands, are
//!   named to the server as the job's only ([`job_only`]): left out of a worker's
//!   launch environment, so one pool serves a tool's steps in every folder and its
//!   plain commands. Any line not understood in full goes to the real cmd.exe,
//!   unchanged, as do all lines when cmd.exe has an `AutoRun` or its extensions off
//!   (the host checks the registry). `cmd.exe` itself is never started for a line
//!   taken.
//! * A step that is `cmake -E copy`, `copy_if_different` or `cmake_transform_depfile
//!   Ninja gccdepfile`, in the forms [`cmake::parse`] reads, is done here
//!   ([`cmake::run`]); anything it does not expect runs the real cmake.exe instead,
//!   having written nothing. `BUILDOZER_NINJA_REAL_CMAKE` turns this off. Other
//!   steps run warm, or cold as ordinary processes when the server will not pool
//!   their program (cmake.exe, for one).
//!
//! A warm tool keeps its `.exe` open while its worker lives. Within one build no
//! command can need to rewrite a tool that already ran: a tool's users depend on its
//! link, which ninja runs before them. Across builds the private server is gone. A
//! server named by `BUILDOZER_PIPE` outlives the build: relinking a tool it holds
//! fails until it is stopped.
//!
//! # When it runs
//!
//! `DllMain` only patches the import table: no allocation of note, no thread. The
//! configuration is read on the first `CreateProcessA`, on ninja's main thread, which
//! is also when its variable is deleted from ninja's environment.

#![allow(clippy::missing_safety_doc)]

mod cmake;

use buildozer_common::client::{self, Warm};
use buildozer_common::iat::{self, Hooked};
use buildozer_common::ninja::{HookConfig, HOOK_VAR};
use buildozer_common::serve::{RunRequest, PROTOCOL_VERSION};
use buildozer_common::cmdline::CmdStep;
use buildozer_common::{cmdline, image};
use windows_sys::core::BOOL;
use std::collections::HashMap;
use std::ffi::c_void;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::Instant;

use windows_sys::Win32::Foundation::{
    DuplicateHandle, GetLastError, SetHandleInformation, SetLastError, DUPLICATE_SAME_ACCESS,
    ERROR_FILE_NOT_FOUND, HANDLE, HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE, STILL_ACTIVE,
};
use windows_sys::Win32::Globalization::{MultiByteToWideChar, CP_ACP};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FindClose, FindFirstFileW, WriteFile, FILE_APPEND_DATA, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_DELETE,
    FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_ALWAYS, WIN32_FIND_DATAW,
};
use windows_sys::Win32::System::Environment::{GetCurrentDirectoryW, SetEnvironmentVariableW};
use windows_sys::Win32::System::LibraryLoader::DisableThreadLibraryCalls;
use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;
use windows_sys::Win32::System::Threading::{
    CreateEventW, CreateProcessW, DeleteProcThreadAttributeList, GetCurrentProcess, InitializeProcThreadAttributeList,
    OpenProcess, SetEvent, UpdateProcThreadAttribute, WaitForSingleObject, CREATE_NEW_PROCESS_GROUP,
    CREATE_UNICODE_ENVIRONMENT,
    EXTENDED_STARTUPINFO_PRESENT, INFINITE, LPPROC_THREAD_ATTRIBUTE_LIST, PROCESS_INFORMATION,
    PROCESS_SYNCHRONIZE, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, STARTF_USESTDHANDLES, STARTUPINFOA, STARTUPINFOEXW,
};

const DLL_PROCESS_ATTACH: u32 = 1;

/// `STATUS_CONTROL_C_EXIT`: how a command ninja interrupted ends, cold, and what
/// ninja reads as "interrupted".
const CONTROL_C_EXIT: u32 = 0xC000_013A;

type CreateProcessAFn = unsafe extern "system" fn(
    *const u8,
    *mut u8,
    *const SECURITY_ATTRIBUTES,
    *const SECURITY_ATTRIBUTES,
    BOOL,
    u32,
    *const c_void,
    *const u8,
    *const STARTUPINFOA,
    *mut PROCESS_INFORMATION,
) -> BOOL;
type CloseHandleFn = unsafe extern "system" fn(HANDLE) -> BOOL;
type GetExitCodeProcessFn = unsafe extern "system" fn(HANDLE, *mut u32) -> BOOL;
type GetProcessIdFn = unsafe extern "system" fn(HANDLE) -> u32;
type GenerateConsoleCtrlEventFn = unsafe extern "system" fn(u32, u32) -> BOOL;

/// The real functions, in [`buildozer_common::ninja::HOOKED`]'s order. Set once in
/// `DllMain`, before ninja's code runs.
static REAL: [AtomicUsize; 5] = [const { AtomicUsize::new(0) }; 5];

fn real_create_process_a() -> CreateProcessAFn {
    // Reason: stored from the slot `iat::hook_in` replaced, which held this function.
    unsafe { std::mem::transmute::<usize, CreateProcessAFn>(REAL[0].load(Ordering::Relaxed)) }
}
fn real_close_handle() -> CloseHandleFn {
    unsafe { std::mem::transmute::<usize, CloseHandleFn>(REAL[1].load(Ordering::Relaxed)) }
}
fn real_get_exit_code_process() -> GetExitCodeProcessFn {
    unsafe { std::mem::transmute::<usize, GetExitCodeProcessFn>(REAL[2].load(Ordering::Relaxed)) }
}
fn real_get_process_id() -> GetProcessIdFn {
    unsafe { std::mem::transmute::<usize, GetProcessIdFn>(REAL[3].load(Ordering::Relaxed)) }
}
fn real_generate_console_ctrl_event() -> GenerateConsoleCtrlEventFn {
    unsafe { std::mem::transmute::<usize, GenerateConsoleCtrlEventFn>(REAL[4].load(Ordering::Relaxed)) }
}

/// Standard DLL entry point.
///
/// Runs under the loader lock on `buildozer ninja`'s injected thread, with ninja's
/// own thread still suspended: patching the import table here is a few
/// `VirtualProtect`s and pointer stores. Returns FALSE when not every import could be
/// redirected, after putting back those that were, so the load fails and
/// `buildozer ninja` runs ninja plain.
///
/// # Safety
///
/// Called only by the Windows loader.
#[no_mangle]
pub unsafe extern "system" fn DllMain(module: *mut c_void, reason: u32, _reserved: *mut c_void) -> i32 {
    if reason == DLL_PROCESS_ATTACH {
        // Ninja makes threads only through this DLL; their notifications are of no use.
        unsafe { DisableThreadLibraryCalls(module) };
        return install() as i32;
    }
    1
}

/// Redirect every import in [`buildozer_common::ninja::HOOKED`], or none.
fn install() -> bool {
    let hooks: [(&[u8], *const c_void); 5] = [
        (b"CreateProcessA", create_process_a_hook as *const c_void),
        (b"CloseHandle", close_handle_hook as *const c_void),
        (b"GetExitCodeProcess", get_exit_code_process_hook as *const c_void),
        (b"GetProcessId", get_process_id_hook as *const c_void),
        (b"GenerateConsoleCtrlEvent", generate_console_ctrl_event_hook as *const c_void),
    ];
    let base = image::base();
    let mut done: [Option<Hooked>; 5] = [None; 5];
    for (i, (name, f)) in hooks.iter().enumerate() {
        // Reason: each replacement has the exact signature of the import it replaces
        // (the `*Fn` types above are the same signatures).
        match unsafe { iat::hook_in(base, name, *f) } {
            Ok(h) => {
                REAL[i].store(h.previous[0] as usize, Ordering::SeqCst);
                done[i] = Some(h);
            }
            Err(_) => {
                for j in 0..i {
                    if let Some(h) = &done[j] {
                        // Reason: `h` is what hook_in returned for this name and image.
                        unsafe { iat::restore_in(base, hooks[j].0, h) };
                    }
                }
                return false;
            }
        }
    }
    true
}

// ---------------------------------------------------------------------------
// Configuration and the per-process log
// ---------------------------------------------------------------------------

struct Config {
    pipe: String,
    /// Open for appending, one line per write.
    outputs: Vec<OwnedHandle>,
    exclude: Vec<String>,
    started: Instant,
    /// Run the `cmake -E` steps of a `cmd.exe /C` line with cmake.exe.
    real_cmake: bool,
    /// Why no `cmd.exe /C` line is interpreted, if none is.
    cmd_refused: Option<String>,
    /// The system's cmd.exe, lower case: the only one whose lines are interpreted.
    system_cmd: String,
}

static CONFIG: OnceLock<Option<Config>> = OnceLock::new();

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

/// The configuration, read once, on ninja's thread, at its first `CreateProcessA`;
/// its variable is deleted then, before any command could inherit it. `None` without
/// one, which passes every call through.
fn config() -> Option<&'static Config> {
    CONFIG
        .get_or_init(|| {
            let raw = std::env::var(HOOK_VAR).ok();
            let name = wide(HOOK_VAR);
            // Reason: a NUL-terminated name; a null value deletes the variable.
            unsafe { SetEnvironmentVariableW(name.as_ptr(), std::ptr::null()) };
            let c: HookConfig = serde_json::from_str(&raw?).ok()?;
            let outputs = [c.stats.as_deref(), c.log.as_deref()].into_iter().flatten().filter_map(open_append).collect();
            Some(Config {
                pipe: c.pipe,
                outputs,
                exclude: c.exclude,
                started: Instant::now(),
                real_cmake: c.real_cmake,
                cmd_refused: c.cmd_refused,
                system_cmd: system_cmd(),
            })
        })
        .as_ref()
}

/// `%SystemRoot%\System32\cmd.exe`, lower case; empty if the folder is not known.
fn system_cmd() -> String {
    let mut buf = [0u16; 520];
    // Reason: the buffer's length is passed with it.
    let n = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    if n == 0 || n >= buf.len() {
        return String::new();
    }
    format!("{}\\cmd.exe", String::from_utf16_lossy(&buf[..n])).to_lowercase()
}

fn open_append(path: &str) -> Option<OwnedHandle> {
    let p = wide(path);
    // Reason: a NUL-terminated path; no security attributes, so not inheritable.
    let h = unsafe {
        CreateFileW(
            p.as_ptr(),
            FILE_APPEND_DATA,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_ALWAYS,
            FILE_ATTRIBUTE_NORMAL,
            std::ptr::null_mut(),
        )
    };
    if h == INVALID_HANDLE_VALUE {
        return None;
    }
    // Reason: a handle this call just opened.
    Some(unsafe { OwnedHandle::from_raw_handle(h as _) })
}

/// One JSON line to each output, in one `WriteFile` each: appends of one write do
/// not interleave with another thread's.
fn record(c: &Config, mut line: serde_json::Value) {
    if c.outputs.is_empty() {
        return;
    }
    line["t"] = serde_json::json!((c.started.elapsed().as_secs_f64() * 1e3).round() / 1e3);
    let mut text = line.to_string();
    text.push('\n');
    for h in &c.outputs {
        let mut n = 0u32;
        // Reason: `text` outlives the synchronous write.
        unsafe { WriteFile(h.as_raw_handle() as HANDLE, text.as_ptr(), text.len() as u32, &mut n, std::ptr::null_mut()) };
    }
}

// ---------------------------------------------------------------------------
// Jobs and their stand-ins
// ---------------------------------------------------------------------------

/// One step of a job: one program, run warm or cold, or a `cmake -E` command done
/// here.
struct Step {
    program: PathBuf,
    argv: Vec<String>,
    /// The command line as the program gets it, and NUL-terminated UTF-16 for a cold
    /// start.
    line: String,
    line_w: Vec<u16>,
    /// Its directory, and NUL-terminated UTF-16.
    cwd: String,
    cwd_w: Vec<u16>,
    /// The environment of a step of a `cmd.exe /C` line: ninja's, with what cmd.exe
    /// adds, and the names of those of its variables that are the job's only (see
    /// [`job_only`]). `None`: ninja's own.
    env: Option<(Vec<String>, Vec<String>)>,
    /// The `cmake -E` command this step is, done here rather than by cmake.exe.
    cmake: Option<cmake::Op>,
}

impl Step {
    fn new(
        program: PathBuf,
        argv: Vec<String>,
        line: String,
        cwd: &str,
        env: Option<(Vec<String>, Vec<String>)>,
        cmake: Option<cmake::Op>,
    ) -> Step {
        let line_w = wide(&line);
        Step { program, argv, line, line_w, cwd: cwd.to_string(), cwd_w: wide(cwd), env, cmake }
    }
}

/// The standard handles of a job, as this DLL's own duplicates. `values` are the
/// three in order (stdout and stderr share one when ninja gave one handle for both);
/// `owned` holds each distinct one once.
struct Stdio {
    owned: Vec<OwnedHandle>,
    values: [HANDLE; 3],
}

// Reason: the handles are this process's and used from one thread at a time.
unsafe impl Send for Stdio {}

/// Where a job's steps came from.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Origin {
    /// ninja's command line, one program.
    Plain,
    /// `buildozer.exe run -- PROGRAM ...`: the program, without the launcher.
    Launcher,
    /// `cmd.exe /C "..."`: its steps, without cmd.exe.
    Cmd,
}

struct Plan {
    steps: Vec<Step>,
    stdio: Stdio,
    flags: u32,
    origin: Origin,
}

struct Job {
    fake_pid: u32,
    /// This DLL's own handle to the stand-in event; ninja has two others.
    done: OwnedHandle,
    finished: AtomicBool,
    code: AtomicU32,
    /// Signalled to cancel the job.
    cancel: OwnedHandle,
    state: Mutex<JobState>,
}

#[derive(Default)]
struct JobState {
    cancelled: bool,
    /// The cold process of the step running now, if any.
    child: Option<u32>,
}

impl Job {
    fn cancelled(&self) -> bool {
        lock(&self.state).cancelled
    }

    /// Ninja asked for this job to stop (`event` is what it would have sent).
    fn interrupt(&self, event: u32) {
        let mut s = lock(&self.state);
        s.cancelled = true;
        // Reason: our own event handle.
        unsafe { SetEvent(self.cancel.as_raw_handle() as HANDLE) };
        if let Some(pid) = s.child {
            // Reason: a process group this job created (CREATE_NEW_PROCESS_GROUP).
            unsafe { real_generate_console_ctrl_event()(event, pid) };
        }
    }

    /// Store the exit code and signal the stand-in. Before the job's pipe ends close.
    fn finish(&self, code: u32) {
        if self.finished.load(Ordering::SeqCst) {
            return;
        }
        self.code.store(code, Ordering::SeqCst);
        self.finished.store(true, Ordering::SeqCst);
        // Reason: our own event handle.
        unsafe { SetEvent(self.done.as_raw_handle() as HANDLE) };
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// The stand-ins ninja holds now, by their value in ninja.
static JOBS: Mutex<Vec<(usize, Arc<Job>)>> = Mutex::new(Vec::new());
/// `JOBS.len()`, read without the lock by the hooks on ninja's hot paths.
static LIVE: AtomicUsize = AtomicUsize::new(0);
/// Read-held while a cold start's handles are inheritable, write-held across every
/// call passed through to the real `CreateProcessA`, which inherits every inheritable
/// handle. Cold starts need not exclude one another: each lists the handles it
/// inherits, and only touches its own. A mutex here would make the cold starts wait
/// for one another, each for the milliseconds a `CreateProcessW` takes.
static INHERIT: RwLock<()> = RwLock::new(());
/// Stand-in process ids: odd, which no real process id is.
static NEXT_PID: AtomicU32 = AtomicU32::new(0x4000_0001);
static NEXT_ID: AtomicU64 = AtomicU64::new(1);

fn find(h: HANDLE) -> Option<Arc<Job>> {
    if LIVE.load(Ordering::SeqCst) == 0 {
        return None;
    }
    lock(&JOBS).iter().find(|(v, _)| *v == h as usize).map(|(_, j)| j.clone())
}

// ---------------------------------------------------------------------------
// The hooks
// ---------------------------------------------------------------------------

unsafe extern "system" fn close_handle_hook(h: HANDLE) -> BOOL {
    if LIVE.load(Ordering::SeqCst) > 0 {
        let mut jobs = lock(&JOBS);
        if let Some(at) = jobs.iter().position(|(v, _)| *v == h as usize) {
            // Forgotten before the value is freed for reuse by the close below.
            jobs.swap_remove(at);
            LIVE.store(jobs.len(), Ordering::SeqCst);
        }
    }
    unsafe { real_close_handle()(h) }
}

unsafe extern "system" fn get_exit_code_process_hook(h: HANDLE, code: *mut u32) -> BOOL {
    if let Some(job) = find(h) {
        if code.is_null() {
            unsafe { SetLastError(windows_sys::Win32::Foundation::ERROR_INVALID_PARAMETER) };
            return 0;
        }
        let v = match job.finished.load(Ordering::SeqCst) {
            true => job.code.load(Ordering::SeqCst),
            false => STILL_ACTIVE as u32,
        };
        // Reason: ninja's pointer, checked for null above.
        unsafe { *code = v };
        return 1;
    }
    unsafe { real_get_exit_code_process()(h, code) }
}

unsafe extern "system" fn get_process_id_hook(h: HANDLE) -> u32 {
    if let Some(job) = find(h) {
        return job.fake_pid;
    }
    unsafe { real_get_process_id()(h) }
}

unsafe extern "system" fn generate_console_ctrl_event_hook(event: u32, group: u32) -> BOOL {
    if group & 1 == 1 && LIVE.load(Ordering::SeqCst) > 0 {
        let job = lock(&JOBS).iter().find(|(_, j)| j.fake_pid == group).map(|(_, j)| j.clone());
        if let Some(job) = job {
            job.interrupt(event);
            return 1;
        }
    }
    unsafe { real_generate_console_ctrl_event()(event, group) }
}

#[allow(clippy::too_many_arguments)]
unsafe extern "system" fn create_process_a_hook(
    app: *const u8,
    cmd: *mut u8,
    pa: *const SECURITY_ATTRIBUTES,
    ta: *const SECURITY_ATTRIBUTES,
    inherit: BOOL,
    flags: u32,
    env: *const c_void,
    cwd: *const u8,
    si: *const STARTUPINFOA,
    pi: *mut PROCESS_INFORMATION,
) -> BOOL {
    let pass = |why: String, c: Option<&Config>| -> BOOL {
        let ok = {
            let _g = INHERIT.write().unwrap_or_else(|e| e.into_inner());
            // Reason: the caller's own arguments, unchanged.
            unsafe { real_create_process_a()(app, cmd, pa, ta, inherit, flags, env, cwd, si, pi) }
        };
        let err = unsafe { GetLastError() };
        if let Some(c) = c {
            let argv0 = unsafe { first_token(cmd) };
            record(c, serde_json::json!({"kind": "pass", "reason": why, "argv0": argv0, "created": ok != 0}));
        }
        unsafe { SetLastError(err) };
        ok
    };
    let Some(c) = config() else {
        return pass(String::new(), None);
    };
    // Reason: the arguments of a CreateProcessA call, read as CreateProcessA would.
    let read = std::panic::AssertUnwindSafe(|| unsafe { classify(c, app, cmd, pa, ta, inherit, flags, env, cwd, si) });
    let plan = match std::panic::catch_unwind(read) {
        Ok(Ok(plan)) => plan,
        Ok(Err(why)) => return pass(why, Some(c)),
        Err(_) => return pass("the hook failed to read the call".into(), Some(c)),
    };
    match unsafe { start(c, plan, pi) } {
        Ok(()) => 1,
        Err(why) => pass(why, Some(c)),
    }
}

/// The program token of a command line, for a log.
unsafe fn first_token(cmd: *const u8) -> String {
    if cmd.is_null() {
        return String::new();
    }
    let bytes = unsafe { std::ffi::CStr::from_ptr(cmd as *const i8) }.to_bytes();
    let line = String::from_utf8_lossy(bytes);
    cmdline::parse(&line).into_iter().next().unwrap_or_default()
}

/// Programs found before, by their spelling and the directory they were looked for
/// from: a positive answer only, so a program that is missing is looked for every
/// time.
static FOUND: Mutex<Option<HashMap<(String, String), PathBuf>>> = Mutex::new(None);
/// Programs the server said it will not pool, lower case: from then on passed
/// through, or run cold in a `cmd.exe` line.
static REFUSED: Mutex<Option<HashMap<String, String>>> = Mutex::new(None);
/// Directories `cd /D` went to, as written and as cmd.exe names them.
static DIRS: Mutex<Option<HashMap<String, String>>> = Mutex::new(None);

/// Whether this call is one to take, and if so the job it becomes.
#[allow(clippy::too_many_arguments)]
unsafe fn classify(
    c: &Config,
    app: *const u8,
    cmd: *mut u8,
    pa: *const SECURITY_ATTRIBUTES,
    ta: *const SECURITY_ATTRIBUTES,
    inherit: BOOL,
    flags: u32,
    env: *const c_void,
    cwd: *const u8,
    si: *const STARTUPINFOA,
) -> Result<Plan, String> {
    if !app.is_null() {
        return Err("an application name is given".into());
    }
    if cmd.is_null() {
        return Err("no command line".into());
    }
    if si.is_null() {
        return Err("no STARTUPINFO".into());
    }
    // Reason: a non-null STARTUPINFOA from the caller.
    let s = unsafe { &*si };
    if s.dwFlags & STARTF_USESTDHANDLES == 0 {
        return Err("no standard handles (the console pool)".into());
    }
    if s.dwFlags != STARTF_USESTDHANDLES
        || (s.cb as usize) < std::mem::size_of::<STARTUPINFOA>()
        || s.cbReserved2 != 0
        || !s.lpReserved2.is_null()
        || !s.lpDesktop.is_null()
        || !s.lpTitle.is_null()
    {
        return Err("a STARTUPINFO with more than standard handles".into());
    }
    if inherit == 0 || !pa.is_null() || !ta.is_null() || !env.is_null() || !cwd.is_null() {
        return Err("attributes, an environment or a directory of its own".into());
    }
    if flags & !CREATE_NEW_PROCESS_GROUP != 0 {
        return Err(format!("creation flags {flags:#x}"));
    }
    let handles = [s.hStdInput, s.hStdOutput, s.hStdError];
    if handles.iter().any(|h| h.is_null() || *h == INVALID_HANDLE_VALUE) {
        return Err("a standard handle is missing".into());
    }

    // As CreateProcessA converts it: from the ANSI code page, which ninja's manifest
    // makes UTF-8.
    let line_w = unsafe { ansi_to_wide(cmd) }.ok_or("the command line could not be converted")?;
    let line = String::from_utf16(&line_w[..line_w.len() - 1]).map_err(|_| "the command line is not valid UTF-16")?;
    let argv = cmdline::parse(&line);
    let cwd = current_dir().ok_or("the current directory could not be read")?;
    let program = find_program(&argv[0], &cwd)?;
    let stem = stem_of(&program);

    let (steps, origin) = if stem == "cmd" {
        if program.to_string_lossy().to_lowercase() != c.system_cmd {
            return Err("a cmd.exe that is not the system's".into());
        }
        if let Some(why) = &c.cmd_refused {
            return Err(format!("cmd.exe: {why}"));
        }
        let (_, rest) = cmdline::split_program(&line);
        (cmd_steps(c, rest, &cwd).map_err(|e| format!("cmd.exe: {e}"))?, Origin::Cmd)
    } else if stem == "buildozer" && argv.len() > 3 && argv[1] == "run" && argv[2] == "--" {
        // The launcher, unwrapped: its program gets the command line `buildozer run`
        // would give it.
        let inner = argv[3..].to_vec();
        let p = find_program(&inner[0], &cwd).map_err(|e| format!("buildozer run: {e}"))?;
        check_tool(c, &p)?;
        let line = cmdline::join(&inner);
        (vec![Step::new(p, inner, line, &cwd, None, None)], Origin::Launcher)
    } else {
        check_tool(c, &program)?;
        (vec![Step::new(program, argv, line, &cwd, None, None)], Origin::Plain)
    };

    let stdio = dup_stdio(handles).ok_or("a standard handle could not be duplicated")?;
    Ok(Plan { steps, stdio, flags, origin })
}

fn stem_of(program: &Path) -> String {
    program.file_stem().map(|s| s.to_string_lossy().to_lowercase()).unwrap_or_default()
}

/// The `.exe` that `token` names, from `dir`: a path is required (no search), and the
/// file must exist.
fn find_program(token: &str, dir: &str) -> Result<PathBuf, String> {
    if !token.contains(['\\', '/']) {
        return Err("a program without a path".into());
    }
    let key = (token.to_string(), dir.to_string());
    if let Some(p) = lock(&FOUND).get_or_insert_with(HashMap::new).get(&key) {
        return Ok(p.clone());
    }
    let p = Path::new(token);
    let p = if p.is_absolute() { p.to_path_buf() } else { Path::new(dir).join(p) };
    let p = std::path::absolute(p).map_err(|e| format!("{token}: {e}"))?;
    if !p.extension().is_some_and(|e| e.eq_ignore_ascii_case("exe")) {
        return Err("not an .exe".into());
    }
    if !p.is_file() {
        return Err("the program does not exist".into());
    }
    lock(&FOUND).get_or_insert_with(HashMap::new).insert(key, p.clone());
    Ok(p)
}

/// A program ninja starts itself is passed through when excluded, or when the server
/// refused it before.
fn check_tool(c: &Config, program: &Path) -> Result<(), String> {
    let stem = stem_of(program);
    if c.exclude.iter().any(|e| *e == stem) {
        return Err(format!("excluded: {stem}"));
    }
    let key = program.to_string_lossy().to_lowercase();
    if let Some(why) = lock(&REFUSED).as_ref().and_then(|m| m.get(&key)) {
        return Err(why.clone());
    }
    Ok(())
}

/// The steps of a `cmd.exe /C "..."` line (`rest` is what follows cmd.exe's token),
/// decided before anything runs, or why the line is for the real cmd.exe.
fn cmd_steps(c: &Config, rest: &str, cwd: &str) -> Result<Vec<Step>, String> {
    if !on_a_drive(cwd) {
        // cmd.exe would not start in it (a UNC path, say), and the steps' `=X:`
        // variable needs a drive letter.
        return Err("the current directory is not on a drive letter".into());
    }
    let parsed = cmdline::parse_cmd_c(rest)?;
    let base_env = client::environment();
    let mut dir = cwd.to_string();
    let mut ran_before = false;
    let mut steps = Vec::new();
    for s in parsed {
        match s {
            CmdStep::Stay => {}
            CmdStep::Cd(d) => dir = cd(&dir, &d)?,
            CmdStep::Run { program, line } => {
                let p = find_program(&program, &dir)?;
                let stem = stem_of(&p);
                if stem == "cmd" {
                    return Err("a cmd.exe inside".into());
                }
                if c.exclude.iter().any(|e| *e == stem) {
                    return Err(format!("excluded: {stem}"));
                }
                let argv = cmdline::parse(&line);
                let op = if stem == "cmake" {
                    match cmake::parse(&argv) {
                        Some(op) => Some(op),
                        None => {
                            return Err(match (argv.get(1).map(String::as_str), argv.get(2)) {
                                (Some("-E"), Some(what)) if what.starts_with("vs_link") => {
                                    format!("a link (cmake -E {what}), left to cmd.exe")
                                }
                                (Some("-E"), Some(what)) => format!("cmake -E {what} in a form left to cmd.exe"),
                                _ => "a cmake.exe step other than -E".into(),
                            })
                        }
                    }
                } else {
                    None
                };
                let env = cmd_env(&base_env, &dir, ran_before);
                steps.push(Step::new(p, argv, line, &dir, Some(env), op.filter(|_| !c.real_cmake)));
                ran_before = true;
            }
        }
    }
    if steps.is_empty() {
        return Err("no program to run".into());
    }
    Ok(steps)
}

/// The directory `cd /D d` goes to from `cur`, named as cmd.exe names it: each
/// component as it is on disk, the drive letter as written. Only a plain path to an
/// existing directory: anything else leaves the line to cmd.exe, whose message for
/// it is then the one ninja shows.
fn cd(cur: &str, d: &str) -> Result<String, String> {
    if d.contains(['/', '*', '?']) || d.ends_with('\\') || d.starts_with('\\') {
        return Err(format!("cd /D {d}: a directory this does not read"));
    }
    let b = d.as_bytes();
    let full = if b.len() > 2 && b[1] == b':' && b[2] == b'\\' {
        if !b[0].is_ascii_uppercase() {
            return Err(format!("cd /D {d}: a lower-case drive letter"));
        }
        d.to_string()
    } else if d.contains(':') {
        return Err(format!("cd /D {d}: a directory this does not read"));
    } else {
        format!("{cur}\\{d}")
    };
    if !on_a_drive(&full) {
        return Err(format!("cd /D {d}: a directory this does not read"));
    }
    if full[3..].split('\\').any(|c| c.is_empty() || c == "." || c == "..") {
        return Err(format!("cd /D {d}: a directory this does not read"));
    }
    if let Some(known) = lock(&DIRS).get_or_insert_with(HashMap::new).get(&full) {
        return Ok(known.clone());
    }
    if !Path::new(&full).is_dir() {
        return Err(format!("cd /D {d}: no such directory"));
    }
    let mut named = full[..2].to_string();
    for part in full[3..].split('\\') {
        named.push('\\');
        let probe = wide(&format!("{named}{part}"));
        // Reason: a NUL-terminated path; the data is written by the call.
        let mut data: WIN32_FIND_DATAW = unsafe { std::mem::zeroed() };
        let h = unsafe { FindFirstFileW(probe.as_ptr(), &mut data) };
        if h == INVALID_HANDLE_VALUE {
            return Err(format!("cd /D {d}: {part} could not be read"));
        }
        // Reason: the search handle just opened.
        unsafe { FindClose(h) };
        let n = data.cFileName.iter().position(|&u| u == 0).unwrap_or(data.cFileName.len());
        let on_disk = String::from_utf16_lossy(&data.cFileName[..n]);
        if !on_disk.eq_ignore_ascii_case(part) {
            return Err(format!("cd /D {d}: {part} is not named so on disk"));
        }
        named.push_str(&on_disk);
    }
    lock(&DIRS).get_or_insert_with(HashMap::new).insert(full, named.clone());
    Ok(named)
}

/// Whether `p` starts with an ASCII drive letter, a colon and a backslash.
fn on_a_drive(p: &str) -> bool {
    let b = p.as_bytes();
    b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\'
}

/// The name of an environment entry: up to the first `=` after its first character
/// (`=C:=C:\x` is `=C:`).
fn env_name(e: &str) -> &str {
    match e.char_indices().skip(1).find(|&(_, c)| c == '=') {
        Some((at, _)) => &e[..at],
        None => e,
    }
}

/// Insert `e` before the first entry whose name sorts after its own, as Windows
/// keeps an environment block: by name, case-insensitively.
fn insert_sorted(env: &mut Vec<String>, e: String) {
    let key = env_name(&e).to_uppercase();
    let at = env.iter().position(|x| env_name(x).to_uppercase() > key).unwrap_or(env.len());
    env.insert(at, e);
}

/// The names in `env` that the server must leave out of a worker's launch
/// environment, and so out of the choice of its pool: the `=X:` directories of the
/// drives and `=ExitCode`, which differ from step to step and which no static
/// constructor reads. The job itself still gets them. Ninja's own commands leave
/// out the same names, so that a tool's steps and its plain commands share a pool.
fn job_only(env: &[String]) -> Vec<String> {
    let mut names: Vec<String> = env.iter().map(|e| env_name(e)).filter(|n| n.starts_with('=')).map(str::to_string).collect();
    names.sort();
    names.dedup();
    names
}

/// What a program started by cmd.exe gets as its environment: cmd.exe's own, which is
/// ninja's with `PROMPT` set when it is not, `=X:` (cmd.exe's directory on drive X)
/// set to `dir`, and after a first program has run, `=ExitCode` of it (0, or the line
/// would have stopped). In ninja's order, the new ones where Windows would put them.
/// With it, the names that are the job's only: [`job_only`]'s, and `PROMPT` when it
/// was added here.
fn cmd_env(base: &[String], dir: &str, ran_before: bool) -> (Vec<String>, Vec<String>) {
    let drive = format!("={}:", dir.get(..1).unwrap_or("C").to_ascii_uppercase());
    let mut env: Vec<String> = base
        .iter()
        .filter(|e| {
            let n = env_name(e);
            !e.is_empty() && !n.eq_ignore_ascii_case(&drive) && !(ran_before && n.eq_ignore_ascii_case("=ExitCode"))
        })
        .cloned()
        .collect();
    let mut only = Vec::new();
    if !env.iter().any(|e| env_name(e).eq_ignore_ascii_case("PROMPT")) {
        insert_sorted(&mut env, "PROMPT=$P$G".into());
        only.push("PROMPT".to_string());
    }
    insert_sorted(&mut env, format!("{drive}={dir}"));
    if ran_before {
        insert_sorted(&mut env, "=ExitCode=00000000".into());
    }
    only.extend(job_only(&env));
    (env, only)
}

/// An environment as a CreateProcessW block: NUL-separated, NUL-terminated.
fn env_block(env: &[String]) -> Vec<u16> {
    let mut b: Vec<u16> = Vec::new();
    for e in env {
        b.extend(e.encode_utf16());
        b.push(0);
    }
    if env.is_empty() {
        b.push(0);
    }
    b.push(0);
    b
}

/// `cmd` in UTF-16, NUL-terminated, converted from the ANSI code page.
unsafe fn ansi_to_wide(cmd: *const u8) -> Option<Vec<u16>> {
    // Reason: a NUL-terminated string (-1); the first call only measures it.
    let n = unsafe { MultiByteToWideChar(CP_ACP, 0, cmd, -1, std::ptr::null_mut(), 0) };
    if n <= 0 {
        return None;
    }
    let mut w = vec![0u16; n as usize];
    let m = unsafe { MultiByteToWideChar(CP_ACP, 0, cmd, -1, w.as_mut_ptr(), n) };
    (m == n).then_some(w)
}

fn current_dir() -> Option<String> {
    let mut buf = vec![0u16; 520];
    loop {
        // Reason: the buffer's length is passed with it.
        let n = unsafe { GetCurrentDirectoryW(buf.len() as u32, buf.as_mut_ptr()) } as usize;
        if n == 0 {
            return None;
        }
        if n < buf.len() {
            return String::from_utf16(&buf[..n]).ok();
        }
        buf.resize(n + 1, 0);
    }
}

/// Duplicate ninja's three handles into non-inheritable handles of this DLL's own.
fn dup_stdio(h: [HANDLE; 3]) -> Option<Stdio> {
    let mut owned = Vec::new();
    let mut values = [std::ptr::null_mut(); 3];
    for i in 0..3 {
        if let Some(j) = (0..i).find(|&j| h[j] == h[i]) {
            values[i] = values[j];
            continue;
        }
        let d = dup(h[i], false)?;
        values[i] = d.as_raw_handle() as HANDLE;
        owned.push(d);
    }
    Some(Stdio { owned, values })
}

fn dup(h: HANDLE, inheritable: bool) -> Option<OwnedHandle> {
    let me = unsafe { GetCurrentProcess() };
    let mut out: HANDLE = std::ptr::null_mut();
    // Reason: a handle of this process, duplicated within it.
    if unsafe { DuplicateHandle(me, h, me, &mut out, 0, inheritable as BOOL, DUPLICATE_SAME_ACCESS) } == 0 {
        return None;
    }
    // Reason: a handle this call just made.
    Some(unsafe { OwnedHandle::from_raw_handle(out as _) })
}

fn event() -> Option<OwnedHandle> {
    // Reason: unnamed, manual-reset, not inheritable.
    let h = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
    if h.is_null() {
        return None;
    }
    // Reason: a handle this call just created.
    Some(unsafe { OwnedHandle::from_raw_handle(h as _) })
}

/// Make the stand-in, register it, start the job's thread, and fill in `pi`. On an
/// error nothing is left behind and the call is passed through.
unsafe fn start(c: &'static Config, plan: Plan, pi: *mut PROCESS_INFORMATION) -> Result<(), String> {
    if pi.is_null() {
        return Err("no PROCESS_INFORMATION".into());
    }
    let done = event().ok_or("CreateEventW failed")?;
    let cancel = event().ok_or("CreateEventW failed")?;
    let process = dup(done.as_raw_handle() as HANDLE, false).ok_or("DuplicateHandle failed")?;
    let thread = dup(done.as_raw_handle() as HANDLE, false).ok_or("DuplicateHandle failed")?;
    let job = Arc::new(Job {
        fake_pid: NEXT_PID.fetch_add(2, Ordering::SeqCst),
        done,
        finished: AtomicBool::new(false),
        code: AtomicU32::new(0),
        cancel,
        state: Mutex::new(JobState::default()),
    });
    let id = NEXT_ID.fetch_add(1, Ordering::SeqCst);
    let process_value = process.as_raw_handle() as usize;
    {
        let mut jobs = lock(&JOBS);
        jobs.push((process_value, job.clone()));
        LIVE.store(jobs.len(), Ordering::SeqCst);
    }
    let j = job.clone();
    let spawned = std::thread::Builder::new()
        .name(format!("bz-job-{id}"))
        .stack_size(256 * 1024)
        .spawn(move || run_job(c, id, j, plan));
    if let Err(e) = spawned {
        let mut jobs = lock(&JOBS);
        jobs.retain(|(v, _)| *v != process_value);
        LIVE.store(jobs.len(), Ordering::SeqCst);
        return Err(format!("a thread could not be started: {e}"));
    }
    // Reason: ninja's PROCESS_INFORMATION, checked for null above. Ninja owns the two
    // handles from here on and closes them.
    unsafe {
        (*pi).hProcess = process.as_raw_handle() as HANDLE;
        (*pi).hThread = thread.as_raw_handle() as HANDLE;
        (*pi).dwProcessId = job.fake_pid;
        (*pi).dwThreadId = 0;
    }
    std::mem::forget(process);
    std::mem::forget(thread);
    Ok(())
}

// ---------------------------------------------------------------------------
// A job's thread
// ---------------------------------------------------------------------------

/// What one step came to.
struct Ran {
    code: u32,
    /// `warm`, `cold`, `cmake` (done here), `cancelled`, `lost` or `failed` (a cold
    /// start that failed).
    kind: &'static str,
    reason: Option<String>,
    worker: Option<u32>,
    ms: f64,
}

/// Signals the stand-in with code 1 if the thread ends without having done so: a
/// panic must not leave ninja waiting for ever.
struct Finisher(Arc<Job>);

impl Drop for Finisher {
    fn drop(&mut self) {
        self.0.finish(1);
    }
}

/// The job's kind from its steps': the worst of them.
fn job_kind(kinds: &[&'static str]) -> &'static str {
    for k in ["cancelled", "lost", "failed", "cold"] {
        if kinds.contains(&k) {
            return k;
        }
    }
    "warm"
}

fn run_job(c: &'static Config, id: u64, job: Arc<Job>, plan: Plan) {
    let finisher = Finisher(job.clone());
    let t = Instant::now();
    let mut kinds = Vec::new();
    let mut reason = None;
    let mut last = None;
    for step in &plan.steps {
        let ran = run_step(c, &job, &plan, step);
        kinds.push(ran.kind);
        if reason.is_none() && ran.kind != "warm" && ran.kind != "cmake" {
            reason = ran.reason.clone();
        }
        let failed = ran.code != 0;
        last = Some((step, ran));
        if failed {
            break;
        }
    }
    let Some((step, ran)) = last else { return };
    let mut line = serde_json::json!({
        "kind": job_kind(&kinds), "job": id, "program": step.program, "code": ran.code,
        "reason": reason, "worker": ran.worker, "ms": (ran.ms * 1e3).round() / 1e3,
        "total_ms": (t.elapsed().as_secs_f64() * 1e6).round() / 1e3, "steps": kinds,
    });
    match plan.origin {
        Origin::Plain => {}
        Origin::Launcher => line["via"] = "buildozer run".into(),
        Origin::Cmd => line["via"] = "cmd.exe".into(),
    }
    record(c, line);
    // The exit code and the signal, then the last copies of the pipe end.
    job.finish(ran.code);
    drop(finisher);
    drop(plan);
}

fn run_step(c: &Config, job: &Job, plan: &Plan, step: &Step) -> Ran {
    let t = Instant::now();
    let ms = |t: Instant| t.elapsed().as_secs_f64() * 1e3;
    if job.cancelled() {
        return Ran { code: CONTROL_C_EXIT, kind: "cancelled", reason: None, worker: None, ms: 0.0 };
    }
    let mut why_cold = None;
    if let Some(op) = &step.cmake {
        match cmake::run(op, Path::new(&step.cwd)) {
            Ok(()) => return Ran { code: 0, kind: "cmake", reason: None, worker: None, ms: ms(t) },
            Err(why) => why_cold = Some(format!("cmake.exe ran: {why}")),
        }
    }
    // A program the server refused before runs cold at once (only a step of a
    // cmd.exe line gets here with one: ninja's own commands are passed through).
    let key = step.program.to_string_lossy().to_lowercase();
    // Bound first: the guard of a lock taken in an `if let` scrutinee would be held
    // through the whole block, here a cold run, serializing every one.
    let refused = lock(&REFUSED).as_ref().and_then(|m| m.get(&key)).cloned();
    if let Some(why) = refused {
        let (code, kind, failure) = run_cold(job, plan, step);
        return Ran { code, kind, reason: Some(failure.or(why_cold).unwrap_or(why)), worker: None, ms: ms(t) };
    }
    let (env, job_only_env) = match &step.env {
        Some((env, only)) => (env.clone(), only.clone()),
        None => {
            let env = client::environment();
            let only = job_only(&env);
            (env, only)
        }
    };
    let req = RunRequest {
        version: PROTOCOL_VERSION,
        program: step.program.to_string_lossy().into_owned(),
        argv: step.argv.clone(),
        cwd: step.cwd.clone(),
        env,
        stdin: plan.stdio.values[0] as u64,
        stdout: plan.stdio.values[1] as u64,
        stderr: plan.stdio.values[2] as u64,
        command_line: Some(step.line.clone()),
        job_only_env,
        exit_event: false,
    };
    let mut worker: Option<OwnedHandle> = None;
    let cancel = job.cancel.as_raw_handle() as HANDLE;
    let warm = client::run_request(&c.pipe, req, Some(cancel), |pid| {
        // Reason: a process id the server just named; the handle is checked.
        let h = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, pid) };
        if !h.is_null() {
            worker = Some(unsafe { OwnedHandle::from_raw_handle(h as _) });
        }
    });
    match warm {
        Warm::Exit { code, worker: pid, .. } => Ran { code, kind: "warm", reason: None, worker: Some(pid), ms: ms(t) },
        Warm::Cancelled { worker: pid } => {
            // The connection is closed: the server kills the worker. Ninja is told
            // only once it is gone, as it would be for a cold process.
            if let Some(w) = &worker {
                // Reason: our own handle to the worker process.
                unsafe { WaitForSingleObject(w.as_raw_handle() as HANDLE, 10_000) };
            }
            Ran { code: CONTROL_C_EXIT, kind: "cancelled", reason: None, worker: pid, ms: ms(t) }
        }
        Warm::Lost(why) => {
            write_to(plan.stdio.values[2], &format!("buildozer ninja: the server lost the job: {why}\n"));
            Ran { code: 1, kind: "lost", reason: Some(why), worker: None, ms: ms(t) }
        }
        Warm::Fallback(why) => {
            if why.starts_with("not poolable") || why.starts_with("not an absolute path") {
                lock(&REFUSED).get_or_insert_with(HashMap::new).insert(key, why.clone());
            }
            let (code, kind, failure) = run_cold(job, plan, step);
            Ran { code, kind, reason: Some(failure.or(why_cold).unwrap_or(why)), worker: None, ms: ms(t) }
        }
    }
}

/// Write `text` to a job's handle (best effort).
fn write_to(h: HANDLE, text: &str) {
    let mut n = 0u32;
    // Reason: a handle of this DLL's; `text` outlives the synchronous write.
    unsafe { WriteFile(h, text.as_ptr(), text.len() as u32, &mut n, std::ptr::null_mut()) };
}

/// Run a step as an ordinary process: its command line, directory and environment,
/// ninja's flags and handles. Returns the exit code, the kind, and a reason when
/// the process could not be started.
fn run_cold(job: &Job, plan: &Plan, step: &Step) -> (u32, &'static str, Option<String>) {
    if job.cancelled() {
        return (CONTROL_C_EXIT, "cancelled", None);
    }
    let mut line = step.line_w.clone();
    let env = step.env.as_ref().map(|(e, _)| env_block(e));
    let mut list = HandleList::new(&plan.stdio.owned);
    // Reason: zeroed is the documented initial state of these structures.
    let mut si: STARTUPINFOEXW = unsafe { std::mem::zeroed() };
    si.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
    si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    si.StartupInfo.hStdInput = plan.stdio.values[0];
    si.StartupInfo.hStdOutput = plan.stdio.values[1];
    si.StartupInfo.hStdError = plan.stdio.values[2];
    let Some(l) = list.as_mut() else {
        write_to(plan.stdio.values[2], "CreateProcess failed: the handle list could not be built\n");
        return (1, "failed", Some("the handle list could not be built".into()));
    };
    si.lpAttributeList = l.ptr();
    // Reason: zeroed is the documented initial state.
    let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
    let (ok, err) = {
        let _g = INHERIT.read().unwrap_or_else(|e| e.into_inner());
        for h in &plan.stdio.owned {
            // Reason: our own handles.
            unsafe { SetHandleInformation(h.as_raw_handle() as HANDLE, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) };
        }
        // Reason: a mutable NUL-terminated command line, a NUL-terminated directory,
        // and structures that outlive the call.
        let ok = unsafe {
            CreateProcessW(
                std::ptr::null(),
                line.as_mut_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                1,
                plan.flags | EXTENDED_STARTUPINFO_PRESENT | if env.is_some() { CREATE_UNICODE_ENVIRONMENT } else { 0 },
                env.as_ref().map_or(std::ptr::null(), |e| e.as_ptr() as *const c_void),
                step.cwd_w.as_ptr(),
                &si.StartupInfo,
                &mut pi,
            )
        };
        let err = unsafe { GetLastError() };
        for h in &plan.stdio.owned {
            unsafe { SetHandleInformation(h.as_raw_handle() as HANDLE, HANDLE_FLAG_INHERIT, 0) };
        }
        (ok, err)
    };
    drop(list);
    if ok == 0 {
        // What ninja itself says for a missing program; for any other error it stops
        // the build, which a command cannot do: the command fails with the message.
        let msg = match err {
            ERROR_FILE_NOT_FOUND => "CreateProcess failed: The system cannot find the file specified.\n".to_string(),
            e => format!("CreateProcess failed: {}\n", std::io::Error::from_raw_os_error(e as i32)),
        };
        write_to(plan.stdio.values[1], &msg);
        return (1, "failed", Some(msg.trim_end().to_string()));
    }
    // Reason: handles CreateProcessW just returned.
    let process = unsafe { OwnedHandle::from_raw_handle(pi.hProcess as _) };
    drop(unsafe { OwnedHandle::from_raw_handle(pi.hThread as _) });
    {
        let mut s = lock(&job.state);
        s.child = Some(pi.dwProcessId);
        if s.cancelled && plan.flags & CREATE_NEW_PROCESS_GROUP != 0 {
            // Ninja asked before the process existed: what it would have done.
            unsafe { real_generate_console_ctrl_event()(windows_sys::Win32::System::Console::CTRL_BREAK_EVENT, pi.dwProcessId) };
        }
    }
    let h = process.as_raw_handle() as HANDLE;
    // Reason: our own process handle.
    unsafe { WaitForSingleObject(h, INFINITE) };
    let mut code = 1u32;
    unsafe { real_get_exit_code_process()(h, &mut code) };
    lock(&job.state).child = None;
    (code, "cold", None)
}

/// A `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` of a job's handles.
struct HandleList {
    buf: Vec<u8>,
    handles: Vec<HANDLE>,
    initialized: bool,
}

impl HandleList {
    fn new(owned: &[OwnedHandle]) -> Option<Box<HandleList>> {
        let mut size = 0usize;
        // Reason: the first call only measures.
        unsafe { InitializeProcThreadAttributeList(std::ptr::null_mut(), 1, 0, &mut size) };
        let mut l = Box::new(HandleList {
            buf: vec![0u8; size],
            handles: owned.iter().map(|h| h.as_raw_handle() as HANDLE).collect(),
            initialized: false,
        });
        let p = l.ptr();
        // Reason: a buffer of the size asked for.
        if unsafe { InitializeProcThreadAttributeList(p, 1, 0, &mut size) } == 0 {
            return None;
        }
        l.initialized = true;
        // Reason: the handle array lives in the same box as the list, as long as it.
        let ok = unsafe {
            UpdateProcThreadAttribute(
                p,
                0,
                PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
                l.handles.as_ptr() as *const c_void,
                l.handles.len() * std::mem::size_of::<HANDLE>(),
                std::ptr::null_mut(),
                std::ptr::null(),
            )
        };
        if ok == 0 {
            return None;
        }
        Some(l)
    }

    fn ptr(&mut self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
        self.buf.as_mut_ptr() as LPPROC_THREAD_ATTRIBUTE_LIST
    }
}

impl Drop for HandleList {
    fn drop(&mut self) {
        if self.initialized {
            let p = self.ptr();
            // Reason: initialized in `new`, deleted once.
            unsafe { DeleteProcThreadAttributeList(p) };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strings(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    /// What the server launches a worker with: `env` less the job-only names.
    fn launch(env: &[String], only: &[String]) -> Vec<String> {
        env.iter().filter(|e| !only.iter().any(|o| o.eq_ignore_ascii_case(env_name(e)))).cloned().collect()
    }

    #[test]
    fn a_step_gets_cmd_exe_s_variables_as_job_only_ones() {
        let base = strings(&["=C:=C:\\ninja", "=ExitCode=00000001", "ALLUSERSPROFILE=x", "PATH=p", "Path2=q", "TEMP=t"]);
        let (env, only) = cmd_env(&base, "C:\\b\\dir", false);
        assert_eq!(
            env,
            strings(&["=C:=C:\\b\\dir", "=ExitCode=00000001", "ALLUSERSPROFILE=x", "PATH=p", "Path2=q", "PROMPT=$P$G", "TEMP=t"])
        );
        assert_eq!(only, strings(&["PROMPT", "=C:", "=ExitCode"]));
        let (env, only) = cmd_env(&base, "D:\\other", true);
        assert_eq!(
            env,
            strings(&["=C:=C:\\ninja", "=D:=D:\\other", "=ExitCode=00000000", "ALLUSERSPROFILE=x", "PATH=p", "Path2=q", "PROMPT=$P$G", "TEMP=t"])
        );
        assert_eq!(only, strings(&["PROMPT", "=C:", "=D:", "=ExitCode"]));
        // Every step and every plain command of ninja's launches with the same
        // environment: one pool per tool, whatever the folder.
        let plain = launch(&base, &job_only(&base));
        assert_eq!(plain, strings(&["ALLUSERSPROFILE=x", "PATH=p", "Path2=q", "TEMP=t"]));
        for (dir, ran) in [("C:\\a", false), ("C:\\b", true), ("E:\\c", true)] {
            let (env, only) = cmd_env(&base, dir, ran);
            assert_eq!(launch(&env, &only), plain, "{dir}");
        }
        // A PROMPT of ninja's own is kept, and is not the job's only.
        let mut with_prompt = base.clone();
        with_prompt.insert(5, "PROMPT=$G".into());
        let (env, only) = cmd_env(&with_prompt, "C:\\a", false);
        assert!(env.contains(&"PROMPT=$G".to_string()) && !env.contains(&"PROMPT=$P$G".to_string()));
        assert!(!only.contains(&"PROMPT".to_string()));
        assert_eq!(launch(&env, &only), launch(&with_prompt, &job_only(&with_prompt)));
    }

    #[test]
    fn non_ascii_and_empty_entries_are_read_by_characters() {
        let base = strings(&["", "=", "é=1", "ÉTÉ=été", "Zé=ü=ö", "=C:=C:\\ü", "日本=語"]);
        let (env, only) = cmd_env(&base, "C:\\ü\\x", true);
        assert!(!env.iter().any(String::is_empty), "{env:?}");
        assert!(env.contains(&"=C:=C:\\ü\\x".to_string()) && !env.contains(&"=C:=C:\\ü".to_string()));
        for e in ["é=1", "ÉTÉ=été", "Zé=ü=ö", "日本=語", "=ExitCode=00000000", "PROMPT=$P$G"] {
            assert!(env.contains(&e.to_string()), "{e} in {env:?}");
        }
        assert_eq!(env_name("Zé=ü=ö"), "Zé");
        assert_eq!(env_name("é"), "é");
        assert_eq!(env_name(""), "");
        assert_eq!(env_name("="), "=");
        assert!(only.contains(&"=C:".to_string()) && only.contains(&"=ExitCode".to_string()));
        let mut sorted = launch(&base[1..], &job_only(&base[1..]));
        let mut got = launch(&env, &only);
        sorted.sort();
        got.sort();
        assert_eq!(got, sorted);
        assert!(!on_a_drive("\\\\server\\share") && !on_a_drive("é:\\x") && !on_a_drive("C:") && on_a_drive("c:\\"));
        assert!(cd("\\\\server\\share", "x").is_err());
    }

    /// With `BUILDOZER_TEST_CMD_LINES=<lines>;<dir>;<out.json>`: decide each
    /// `cmd.exe /C` line of the file (one per line) as the hook would from `dir`, and
    /// write, per line, its steps (`program` or `cmake`) or why it is left to cmd.exe.
    /// Nothing runs.
    #[test]
    fn decide_the_cmd_lines_of_a_file_when_asked() {
        let Ok(spec) = std::env::var("BUILDOZER_TEST_CMD_LINES") else { return };
        let [lines, dir, out] = spec.split(';').collect::<Vec<_>>()[..] else { panic!("lines;dir;out") };
        let c = Config {
            pipe: String::new(),
            outputs: Vec::new(),
            exclude: Vec::new(),
            started: Instant::now(),
            real_cmake: false,
            cmd_refused: None,
            system_cmd: system_cmd(),
        };
        let text = std::fs::read_to_string(lines).unwrap();
        let mut results = Vec::new();
        for line in text.lines().filter(|l| !l.is_empty()) {
            let (program, rest) = cmdline::split_program(line);
            let p = find_program(&cmdline::parse(program)[0], dir);
            let r = match p {
                Ok(p) if p.to_string_lossy().to_lowercase() == c.system_cmd => match cmd_steps(&c, rest, dir) {
                    Ok(steps) => serde_json::json!({"steps": steps.iter().map(|s| if s.cmake.is_some() {
                        "cmake".to_string()
                    } else {
                        stem_of(&s.program)
                    }).collect::<Vec<_>>()}),
                    Err(why) => serde_json::json!({"left": why}),
                },
                Ok(_) => serde_json::json!({"left": "not the system's cmd.exe"}),
                Err(why) => serde_json::json!({"left": why}),
            };
            results.push(serde_json::json!({"line": line, "result": r}));
        }
        std::fs::write(out, serde_json::to_string_pretty(&results).unwrap()).unwrap();
    }
}
