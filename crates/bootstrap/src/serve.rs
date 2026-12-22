//! The serve loop: what `main` becomes, permanently.
//!
//! The one-shot entry patch hands us control on the C runtime's call of `main`, after
//! the static constructors have run. Instead of running the launch command line, this
//! takes the thread and never gives it back: read a job, call `main` for it, report
//! it, reset, repeat.
//!
//! # The job runs on the thread `main` was called on
//!
//! Not a fresh thread per job, and not a worker thread. Two reasons:
//!
//! * rpmalloc keeps its heap in a `tls_model("initial-exec")` thread-local, so a
//!   new thread means a new, cold thread heap.
//! * The snapshot covers *the serve thread's* static-TLS block. One long-lived
//!   thread is what makes that a single, stable region.
//!
//! # A job is `main` called again
//!
//! `InitLLVM` runs inside each job: it discards the argv it is called with and
//! re-reads the process command line, so the job's argv is published through
//! [`crate::cmdline`] for the duration of the call, and `argv[0]` is then rewritten
//! by `InitLLVM` from [`crate::identity`]'s answer, exactly as it is cold.
//!
//! `main` returning runs `llvm_shutdown()`, which destroys every `ManagedStatic`, the
//! `cl::opt` registry among them; options registered by static constructors are not
//! registered a second time, so the next job in that process would die in option
//! parsing. **A worker survives a job only by being restored to a snapshot taken
//! before its first one**; without one armed it refuses every job
//! ([`MAIN_NEEDS_A_SNAPSHOT`]).
//!
//! # Driver or plain executable: the worker does not need to know
//!
//! The image may be the llvm-driver or a plain tool such as `opt.exe`, and the worker
//! is not told which. It does not have to be, because neither kind looks at anything
//! the worker does not answer: a job's program is chosen by `argv[0]` *as `InitLLVM`
//! rebuilds it* — the directory the command line gives, joined to the file name
//! `GetModuleFileNameW` gives — and the driver then dispatches on that, while a
//! plain tool ignores it. So the rule is one rule for both:
//!
//! * The worker answers to the job's program ([`crate::identity`] accepted the
//!   impersonation, which the host always asks for and which holds when the program
//!   is the image's own file — the image, or a hardlink or symlink to it,
//!   [`crate::identity::is_the_image`]), or the job's `argv[0]` already names the
//!   image itself and no impersonation was asked for. Then the job's argv is passed
//!   **as it stands** and the process sees exactly the command line and module name a
//!   cold run of that program would: `clang-cl.exe /c a.cpp` reaches the driver's
//!   `clang-cl`, `opt.exe -O2 a.ll` reaches `opt`, and `llvm.exe clang-cl /c a.cpp`
//!   reaches the driver's own subcommand form.
//! * Otherwise the job asks to be a program this worker cannot answer as, and it is
//!   refused before anything runs ([`runs_as_asked`]), with the worker kept.
//!
//! The program must be the very file the image was loaded from (compared by volume
//! and file ID, links followed), not merely a file beside it: an `opt.exe` worker
//! given `llc.exe` jobs from the same `bin` directory would otherwise run `opt`'s
//! `main` on `llc` command lines and report success. A byte-identical copy, such as a
//! build tree's `clang-cl.exe` copied from `clang.exe`, is refused when named as a
//! job's program unless it is the image itself; serve the copy as the image instead.

use core::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, AtomicUsize, Ordering};

use buildozer_common::{HostToWorker, JobOutcome, JobRequest, JobResult, WorkerToHost};
use windows_sys::Win32::System::Performance::{QueryPerformanceCounter, QueryPerformanceFrequency};
use windows_sys::Win32::System::Threading::GetCurrentProcessId;

use crate::Dispatch;

/// Absolute address of `main`, once the entry patch has been lifted.
static DISPATCH: AtomicUsize = AtomicUsize::new(0);

/// `main`'s third argument, as the CRT passed it on the launch call: `envp`. Handed
/// back unchanged on every job, since it describes the process, not the invocation.
static ENVP: AtomicUsize = AtomicUsize::new(0);

/// Why a worker is retired when nothing restores it — see the module docs.
const MAIN_NEEDS_A_SNAPSHOT: &str = "main() runs llvm_shutdown() when it returns, and no \
    snapshot from before the worker's first job is armed to undo that";

/// Whether a job is in flight, and which one. Plain atomics rather than a lock,
/// because [`report_fatal`] reads them from a crashing thread that must not block.
static JOB_ID: AtomicU64 = AtomicU64::new(0);
static JOB_LIVE: AtomicBool = AtomicBool::new(false);
static JOB_STARTED: AtomicI64 = AtomicI64::new(0);

/// Set once a result has been sent for the current job, so the two containment
/// layers cannot both report it. They can genuinely both fire: LLVM's crash path
/// prints a stack trace and then exits, so a crash can arrive as an exception
/// *and* as an `ExitProcess`.
static REPORTED: AtomicBool = AtomicBool::new(false);

/// Take the thread and serve jobs until the host says stop. Never returns.
///
/// `main` is where the image's `main` lives, and `envp` the launch call's own third
/// argument, handed back unchanged on every job that does not bring its own.
pub fn run(main: *mut u8, envp: *const u8) -> ! {
    DISPATCH.store(main as usize, Ordering::SeqCst);
    ENVP.store(envp as usize, Ordering::SeqCst);

    let Some(mut commands) = crate::ipc::open() else {
        // `run` is only called when the host gave the pipes, so failing to adopt
        // them means the handshake is broken and there is no way to report anything.
        // Die loudly instead of running jobs nobody will read.
        log!(s "serve mode was requested but the pipes could not be opened");
        std::process::exit(2);
    };

    crate::containment::install();
    // Before any snapshot, like every other hook: on this image the IAT lives in
    // read-only `.rdata` so a restore could not undo one, but that is a property of
    // this image rather than of the format.
    crate::identity::install();
    // The handles a job leaves open are closed by the reset; tracking starts when the
    // snapshot is armed, so installing here sees nothing until then.
    crate::handles::install();
    // The processes a job starts: sent to other warm workers, or started as asked.
    crate::children::install();
    if !crate::cmdline::install() {
        // Not survivable, unlike the hooks above: `InitLLVM` would read the launch
        // line back on every job, so each one would run `--buildozer-serve` and
        // fail. Refusing to become a worker is the honest outcome.
        log!(s "GetCommandLineW not hooked - a job's arguments cannot reach main");
        std::process::exit(2);
    }

    let stdio = crate::stdio::install(ENVP.load(Ordering::SeqCst));
    if !stdio.ok {
        log!(s "streamed jobs will be refused: ", s &stdio.why);
    }
    // After the atexit table was looked for (above), before any snapshot: the
    // patch is in `.text`, which the reset does not cover, and it stays for the
    // worker's life.
    crate::exits::install();

    crate::ipc::send(&WorkerToHost::Ready { pid: unsafe { GetCurrentProcessId() }, stdio });

    loop {
        match commands.recv() {
            Ok(Some(HostToWorker::Run(job))) => {
                if !run_streamed(&job) {
                    break;
                }
            }
            Ok(Some(HostToWorker::Snapshot)) => {
                // Always answered, including on failure — the host is waiting, and
                // "could not arm, here is why" is a result, not a silence.
                if !crate::ipc::send(&WorkerToHost::Snapshotted(crate::snapshot::arm())) {
                    break;
                }
            }
            Ok(Some(HostToWorker::Shutdown)) | Ok(None) => break,
            Err(e) => {
                log!(s "reading the command pipe failed: ", s &e.to_string());
                break;
            }
        }
    }

    // A clean exit, so the CRT flushes and `main` is simply never returned to. The
    // `ManagedStatic` graph is torn down here and only here.
    std::process::exit(0)
}

/// Publish a result and clear the in-flight state.
fn finish(result: JobResult) -> bool {
    JOB_LIVE.store(false, Ordering::SeqCst);
    if REPORTED.swap(true, Ordering::SeqCst) {
        // Containment already sent one. Only reachable if a fatal path let
        // `main` return anyway, which no exit path does — but sending a second
        // result for one job would desynchronize the host permanently.
        return true;
    }
    crate::ipc::send(&WorkerToHost::Done(result))
}

/// Run one job as a fresh `main`, with its command line published for `InitLLVM`.
///
/// `cells` is passed too, although `InitLLVM` replaces it: `PrettyStackTraceProgram`
/// records the argv `main` was *called* with before that happens, and a crash report
/// should name this job's arguments, as a cold one names its own.
///
/// # Safety
///
/// `main` must be the image's `main`, and `cells` a NULL-terminated array of `argc`
/// NUL-terminated strings that outlives the call.
///
/// Returns `main`'s code, and how the job ended when `main` did not return but
/// called `exit` or terminated the process in a way [`crate::exits`] could take back
/// to here.
unsafe fn call_main(
    main: Dispatch,
    argc: i32,
    cells: &mut [*mut u8],
    line: &[String],
    raw_line: Option<&str>,
    envp: *const u8,
) -> (i32, Option<crate::exits::Ending>) {
    match raw_line {
        Some(raw) => crate::cmdline::set_raw(raw),
        None => crate::cmdline::set(line),
    }
    crate::terminators::begin();
    let (exit_code, ending) = unsafe { crate::exits::call_main(main, argc, cells.as_mut_ptr(), envp) };
    // What `exit` would run next: the destructors the job registered with `atexit`,
    // such as the one that flushes `fouts()`. See [`crate::terminators`]. A job that
    // called `exit` had them run there, and one that terminated has none run, as cold.
    if ending.is_none() {
        crate::terminators::run();
    }
    crate::cmdline::clear();
    (exit_code, ending)
}

/// The outcome of a job whose `main` came back to the serve loop.
fn outcome_of(ending: Option<crate::exits::Ending>, code: i32) -> JobOutcome {
    match ending {
        None => JobOutcome::Returned,
        Some(e) => JobOutcome::Exited { api: e.api().into(), code: code as u32, survived: true },
    }
}

/// Whether a result was already sent for the job in flight: then an exit is not
/// one to come back from ([`crate::exits`]).
pub fn already_reported() -> bool {
    REPORTED.load(Ordering::SeqCst)
}

/// The job's identity, set for the call, or why the job cannot be run as asked.
///
/// The answer decides which program runs, so it is given only for the image's own
/// file under another name: beside a plain `opt.exe` sits `llc.exe`, which a rule by
/// directory alone would let `opt` pretend to be. And the job's argv is passed as it
/// stands, so the name the image answers to has to be the program the job names
/// ([`runs_as_asked`]). On `Err` the identity is clear.
fn take_identity(job: &JobRequest) -> Result<(), String> {
    let mut not_the_image: Option<String> = None;
    let impersonating = match &job.impersonate {
        Some(path) => match crate::identity::is_the_image(path) {
            Ok(true) => crate::identity::set(path),
            Ok(false) => {
                not_the_image = Some(format!("{path} is a different file from the image"));
                false
            }
            Err(e) => {
                not_the_image = Some(e);
                false
            }
        },
        None => false,
    };
    if let Err(why) = runs_as_asked(job, impersonating, not_the_image.as_deref()) {
        crate::identity::clear();
        return Err(why);
    }
    Ok(())
}

/// Run one job: on the client's own standard handles, with its whole environment,
/// and with the reset after the result rather than before it.
///
/// The conversation with the host is `Started` or `Refused`, then for a started job
/// `Done`, then — only if `main` returned, or the job's exit was survived
/// ([`crate::exits`]) — `Reset`. Any other exit, and a crash, is reported by
/// [`report_fatal`] as for any job, and the worker dies with it, which closes the
/// job's handles.
///
/// Returns false when the host can no longer be told anything.
fn run_streamed(job: &JobRequest) -> bool {
    let received = now();
    // The worker's own directory, to go back to after each job: the current
    // directory is a handle the process holds open, and the reset does not touch it
    // (it lives in the process parameters, not in the image's memory). Left on the
    // job's directory, an idle worker keeps it from being deleted, which a cold
    // process that has exited would not do: lit's ThinLTO/X86/dtlto/dtlto.ll runs
    // `rm -rf` on the directory its previous RUN line ran in.
    static HOME: std::sync::OnceLock<Option<std::path::PathBuf>> = std::sync::OnceLock::new();
    let home = HOME.get_or_init(|| std::env::current_dir().ok());
    let go_home = || {
        if let Some(h) = home {
            let _ = std::env::set_current_dir(h);
        }
    };
    let handles = job.stdio;
    let refuse = |why: String| {
        go_home();
        crate::stdio::discard(handles);
        crate::ipc::send(&WorkerToHost::Refused { id: job.id, reason: why })
    };
    if !crate::snapshot::is_armed() {
        return refuse(format!("no snapshot is armed: {MAIN_NEEDS_A_SNAPSHOT}"));
    }
    let cwd = plain_path(&job.cwd);
    if let Err(e) = std::env::set_current_dir(&cwd) {
        return refuse(format!("could not enter {}: {e}", cwd.display()));
    }
    if let Err(why) = take_identity(job) {
        return refuse(why);
    }
    let argv = match Argv::build(&job.argv) {
        Ok(a) => a,
        Err(e) => {
            crate::identity::clear();
            return refuse(e);
        }
    };
    let streams = match crate::stdio::begin(handles, &job.env_block) {
        Ok(s) => s,
        Err(e) => {
            crate::identity::clear();
            return refuse(e);
        }
    };

    REPORTED.store(false, Ordering::SeqCst);
    JOB_ID.store(job.id, Ordering::SeqCst);
    JOB_STARTED.store(now(), Ordering::SeqCst);
    if !crate::ipc::send(&WorkerToHost::Started { id: job.id }) {
        crate::stdio::end(streams, true);
        crate::identity::clear();
        go_home();
        return false;
    }
    JOB_LIVE.store(true, Ordering::SeqCst);
    crate::children::begin_job(job);

    let dispatch: Dispatch = unsafe { core::mem::transmute(DISPATCH.load(Ordering::SeqCst)) };
    let mut cells = argv.cells;
    let envp = streams.envp();
    let called = now();
    let (exit_code, ending) =
        unsafe { call_main(dispatch, argv.argc, &mut cells, &job.argv, job.command_line.as_deref(), envp) };
    let returned = now();

    // Before the job's handles are closed: a warm child still running holds copies.
    let children = crate::children::end_job();
    // Before the result: closing the job's handles is what gives the client's reader
    // its end-of-file, and the client exits as soon as it has the result.
    let flush = ending != Some(crate::exits::Ending::Terminate);
    let ended = crate::stdio::end(streams, flush);
    let closed = now();
    crate::identity::clear();
    go_home();
    let duration_ms = elapsed_ms(JOB_STARTED.load(Ordering::SeqCst));
    let result = JobResult {
        id: job.id,
        exit_code,
        duration_ms,
        outcome: outcome_of(ending, exit_code),
        qpc: Some([received, called, returned, closed]),
        children,
    };
    if !finish(result) {
        return false;
    }

    let (reset, retire) = match crate::snapshot::reset() {
        Ok(stats) => (stats, None),
        Err(why) => {
            log!(s "reset refused: ", s &why);
            (None, Some(why))
        }
    };
    crate::ipc::send(&WorkerToHost::Reset(buildozer_common::ResetReport {
        id: job.id,
        reset,
        retire: retire.or(ended.retire),
        stdio_closed: ended.closed,
    }))
}

/// Report the job that was running when the process decided to die.
///
/// Called from [`crate::containment`] on both of its layers, on whatever thread got
/// there. Returns normally; the caller then lets the process die. Nothing here
/// blocks, and nothing here tries to keep the worker alive: by the time it is
/// called the exits a worker can survive have been taken back ([`crate::exits`]).
pub fn report_fatal(outcome: JobOutcome) {
    if !JOB_LIVE.load(Ordering::SeqCst) {
        // No job in flight: an exit during startup or shutdown, which belongs to
        // the worker rather than to any job.
        return;
    }
    if REPORTED.swap(true, Ordering::SeqCst) {
        return;
    }

    // The job's reader gets its end-of-file now rather than when the process is
    // finally gone.
    crate::stdio::close_for_exit();
    let exit_code = match &outcome {
        // Both carry the code the tool asked for. A crash code is a status word,
        // not a small integer, so it is preserved bit-for-bit rather than clamped.
        JobOutcome::Exited { code, .. } | JobOutcome::Crashed { code } => *code as i32,
        JobOutcome::Returned => 0,
    };

    crate::ipc::send_without_blocking(&WorkerToHost::Done(JobResult {
        id: JOB_ID.load(Ordering::SeqCst),
        exit_code,
        duration_ms: elapsed_ms(JOB_STARTED.load(Ordering::SeqCst)),
        outcome,
        qpc: None,
        children: crate::children::end_job_without_blocking(),
    }));
}

/// A job's argv, in the shape `main` wants.
///
/// The strings are owned mutable byte buffers, not `CString`s cast to `*mut`: argv
/// is `char **` and a tool is entitled to write through it.
struct Argv {
    argc: i32,
    cells: Vec<*mut u8>,
    /// Keeps the storage the cells point at alive for the call.
    _owned: Vec<Vec<u8>>,
}

impl Argv {
    fn build(args: &[String]) -> Result<Argv, String> {
        if args.is_empty() {
            return Err("a job needs at least argv[0]".to_string());
        }
        let mut owned: Vec<Vec<u8>> = Vec::with_capacity(args.len());
        for a in args {
            if a.as_bytes().contains(&0) {
                return Err(format!("argument contains an embedded NUL: {a:?}"));
            }
            let mut bytes = a.clone().into_bytes();
            bytes.push(0);
            owned.push(bytes);
        }
        let mut cells: Vec<*mut u8> = owned.iter_mut().map(|b| b.as_mut_ptr()).collect();
        cells.push(core::ptr::null_mut()); // a real argv is NULL-terminated
        Ok(Argv { argc: args.len() as i32, cells, _owned: owned })
    }
}

/// Whether `main`, called with this job's argv, runs the program the job names.
///
/// `InitLLVM` rebuilds `argv[0]` from the module name the image answers with, so
/// that name — the impersonated path, or the image's own — is what the job runs
/// as. Agreeing with the stem of the job's `argv[0]` is the condition, and it does
/// not depend on what kind of image this is. See the module docs.
///
/// `not_the_image` is set when the job asked to be impersonated as a file that is
/// not the image's own (a different program, or a copy). Such a job is refused even
/// if the stems agree: it names another binary, and running this one in its place
/// is exactly the silent substitution the check exists to prevent.
fn runs_as_asked(
    job: &JobRequest,
    impersonating: bool,
    not_the_image: Option<&str>,
) -> Result<(), String> {
    let asked = job.argv.first().map(String::as_str).unwrap_or("");
    let image = || {
        std::env::current_exe()
            .map(|p| p.to_string_lossy().into_owned())
            .map_err(|e| format!("this worker cannot name its own image: {e}"))
    };
    if let Some(why) = not_the_image {
        return Err(format!(
            "this worker serves {} and cannot run the job as {asked}: {why}. The name the \
             image answers to chooses the program, so it answers only to its own file (a \
             hardlink or symlink to it). Point the job's program at the image, or at a \
             link to it.",
            image()?
        ));
    }
    let answers = match (&job.impersonate, impersonating) {
        (Some(path), true) => path.clone(),
        _ => image()?,
    };
    if same_program(asked, &answers) {
        return Ok(());
    }
    let because = match &job.impersonate {
        None => "the job did not ask to be impersonated".to_string(),
        Some(p) => format!(
            "impersonating {p} was refused (see the worker log: it must be a file beside the image)"
        ),
    };
    Err(format!(
        "this worker would run the job as {answers}, not as {asked}: InitLLVM rebuilds \
         argv[0] from the name the image answers to, and {because}. Point the job's program at the image, or at a link to it beside the image."
    ))
}

/// Whether two program paths name the same program, as `InitLLVM` and the
/// llvm-driver see it: by file name less a `.exe`, ignoring ASCII case and the
/// directory.
///
/// Only `.exe` comes off. Taking off any extension would turn lit's `ld64.lld` into
/// `ld64` while the image answers to `ld64.lld.exe`, and refuse every `ld64.lld` job
/// of lld's suite; lld itself drops only `.exe`.
fn same_program(a: &str, b: &str) -> bool {
    fn stem(p: &str) -> &str {
        let name = p.rsplit(['\\', '/']).next().unwrap_or(p);
        match name.len().checked_sub(4) {
            Some(at) if at > 0 && name.is_char_boundary(at) && name[at..].eq_ignore_ascii_case(".exe") => &name[..at],
            _ => name,
        }
    }
    let (a, b) = (stem(a), stem(b));
    !a.is_empty() && a.eq_ignore_ascii_case(b)
}

/// Drop a `\\?\` prefix, because a cold process would not have one.
///
/// **Any client can send one.** `Path::canonicalize` returns a verbatim path on
/// Windows, so any client that resolves a directory the obvious way hands one over.
/// The two ways a working directory gets set then disagree:
///
/// * Cold, `CreateProcessW`'s `lpCurrentDirectory` **normalizes** it, so the child
///   sees `C:\dir`.
/// * Warm, `SetCurrentDirectoryW` keeps it, so the tool sees `\\?\C:\dir`.
///
/// Most artifacts never notice. A **precompiled header does**: it serializes the
/// directory it was created in, so the same compile would produce a `.pch` that
/// differs cold-versus-warm while being perfectly reproducible cold-versus-cold — which
/// is the shape of a real reuse bug and hard to tell apart from one. Debug info
/// embeds paths too, so `/Z7` and `/Zi` are the same exposure.
///
/// Nothing is lost by stripping. The current directory lives in the PEB with a
/// `MAX_PATH` limit, so a verbatim path could not be one anyway, and matching what
/// `CreateProcessW` does is the definition of right here: the cold process is the
/// oracle.
fn plain_path(p: &std::path::Path) -> std::path::PathBuf {
    let s = p.as_os_str().to_string_lossy();
    // Only the plain drive-letter form. `\\?\UNC\server\share` must keep its prefix,
    // since stripping it would leave `UNC\server\share`, which names nothing.
    match s.strip_prefix(r"\\?\") {
        Some(rest) if !rest.starts_with("UNC\\") => std::path::PathBuf::from(rest),
        _ => p.to_path_buf(),
    }
}

/// `QueryPerformanceCounter` rather than `Instant`, because [`report_fatal`] needs
/// the start time out of an atomic on a thread that may be mid-crash, and an
/// `Instant` is not an integer.
fn now() -> i64 {
    let mut t = 0i64;
    unsafe { QueryPerformanceCounter(&mut t) };
    t
}

fn elapsed_ms(since: i64) -> f64 {
    let mut freq = 0i64;
    unsafe { QueryPerformanceFrequency(&mut freq) };
    if freq == 0 || since == 0 {
        return 0.0;
    }
    (now() - since) as f64 * 1000.0 / freq as f64
}

/// The same clock, for [`crate::snapshot`] to time itself with.
///
/// Shared rather than duplicated so the reset time it reports is on the same clock
/// as the job duration it is a fraction of — two clocks would make the ratio a
/// coincidence.
pub fn now_qpc() -> i64 {
    now()
}

pub fn elapsed_ms_since(started: i64) -> f64 {
    elapsed_ms(started)
}

/// Milliseconds between two counter readings.
pub fn elapsed_between(from: i64, to: i64) -> f64 {
    let mut freq = 0i64;
    unsafe { QueryPerformanceFrequency(&mut freq) };
    if freq == 0 {
        return 0.0;
    }
    (to - from) as f64 * 1000.0 / freq as f64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn argv_is_null_terminated_and_counts_only_real_arguments() {
        let a = Argv::build(&["clang-cl".into(), "/c".into(), "x.cpp".into()]).unwrap();
        assert_eq!(a.argc, 3, "argc must not count the NULL terminator");
        assert_eq!(a.cells.len(), 4);
        assert!(a.cells[3].is_null());
    }

    #[test]
    fn argv_strings_are_nul_terminated_and_writable() {
        let a = Argv::build(&["rc".into()]).unwrap();
        let bytes = unsafe { core::slice::from_raw_parts(a.cells[0], 3) };
        assert_eq!(bytes, b"rc\0");
    }

    #[test]
    fn an_embedded_nul_is_refused_rather_than_silently_truncating_an_argument() {
        // Truncating would hand the tool a different command line than the host
        // recorded, and the job would look like it succeeded at the wrong thing.
        assert!(Argv::build(&["clang-cl".into(), "/DA=\0B".into()]).is_err());
    }

    #[test]
    fn an_empty_argv_is_refused() {
        assert!(Argv::build(&[]).is_err());
    }

    fn request(argv0: &str, impersonate: Option<&str>) -> JobRequest {
        JobRequest {
            id: 1,
            argv: vec![argv0.to_string(), "/c".into(), "a.cpp".into()],
            cwd: std::path::PathBuf::from(r"C:\b"),
            impersonate: impersonate.map(str::to_string),
            stdio: [0; 3],
            env_block: Vec::new(),
            command_line: None,
            job_only_env: Vec::new(),
        }
    }

    #[test]
    fn programs_are_the_same_by_stem_whatever_the_directory_case_or_extension() {
        assert!(same_program(r"C:\t\bin\clang-cl.exe", r"D:\x\CLANG-CL.EXE"));
        assert!(same_program("clang-cl", r"C:\t\bin\clang-cl.exe"));
        assert!(same_program("C:/t/bin/opt.exe", r"C:\t\bin\opt"));
        assert!(!same_program(r"C:\t\bin\clang.exe", r"C:\t\bin\clang-cl.exe"));
        assert!(!same_program(r"C:\t\bin\llvm.exe", r"C:\t\bin\llvm-mc.exe"));
        assert!(!same_program("", r"C:\t\bin\opt.exe"));
        // A name with a dot of its own: only `.exe` is not part of it.
        assert!(same_program("ld64.lld", r"c:\t\bin\ld64.lld.exe"));
        assert!(same_program("ld.lld", r"C:\t\bin\LD.LLD.EXE"));
        assert!(!same_program("ld64.lld", r"C:\t\bin\ld64.exe"));
        assert!(!same_program("ld.lld", r"C:\t\bin\ld64.lld.exe"));
    }

    #[test]
    fn an_impersonated_job_runs_as_it_stands() {
        let p = r"C:\t\bin\clang-cl.exe";
        assert_eq!(runs_as_asked(&request(p, Some(p)), true, None), Ok(()));
    }

    #[test]
    fn a_job_naming_another_file_is_refused_even_with_the_same_stem() {
        // The case this guards against: an `opt.exe` worker given `llc.exe` jobs from
        // the same directory would run them as `opt` and report success. And a
        // same-named binary elsewhere is another build, not this one.
        let me = std::env::current_exe().unwrap().to_string_lossy().into_owned();
        let p = r"D:\other\llc.exe";
        let err = runs_as_asked(&request(p, Some(p)), false, Some("a different file")).unwrap_err();
        assert!(err.contains("a different file") && err.contains("link to it"), "{err}");
        let other_me = format!(r"D:\other\{}", me.rsplit('\\').next().unwrap());
        let r = request(&other_me, Some(&other_me));
        assert!(runs_as_asked(&r, false, Some("a different file")).is_err());
    }

    #[test]
    fn a_job_naming_the_image_itself_needs_no_impersonation() {
        // Here the "image" is this test executable.
        let me = std::env::current_exe().unwrap().to_string_lossy().into_owned();
        assert_eq!(runs_as_asked(&request(&me, None), false, None), Ok(()));
        // The driver's subcommand form names the image too.
        let mut r = request(&me, None);
        r.argv.insert(1, "clang-cl".into());
        assert_eq!(runs_as_asked(&r, false, None), Ok(()));
    }

    #[test]
    fn a_job_the_worker_cannot_answer_as_is_refused_and_says_why() {
        let p = r"D:\elsewhere\clang-cl.exe";
        let err = runs_as_asked(&request(p, Some(p)), false, None).unwrap_err();
        assert!(err.contains("refused") && err.contains("beside the image"), "{err}");
        let err = runs_as_asked(&request(p, None), false, None).unwrap_err();
        assert!(err.contains("did not ask"), "{err}");
    }

    #[test]
    fn a_verbatim_working_directory_is_normalized_like_a_cold_process() {
        // The bug this encodes: a `.pch` serializes the directory it was built in,
        // so a warm worker keeping `\\?\` would produce an artifact that differs from
        // a cold compile while being reproducible against itself.
        use std::path::{Path, PathBuf};
        assert_eq!(plain_path(Path::new(r"\\?\C:\build\obj")), PathBuf::from(r"C:\build\obj"));
        assert_eq!(plain_path(Path::new(r"C:\build\obj")), PathBuf::from(r"C:\build\obj"));
        // A UNC verbatim path must keep its prefix: `UNC\srv\share` names nothing.
        assert_eq!(
            plain_path(Path::new(r"\\?\UNC\srv\share\obj")),
            PathBuf::from(r"\\?\UNC\srv\share\obj")
        );
    }
}
