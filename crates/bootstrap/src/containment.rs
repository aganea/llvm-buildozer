//! Making a tool that decides to end the process report first.
//!
//! A cold invocation is allowed to die however it likes: the parent reads the exit
//! code from the corpse. A warm worker cannot — if the tool kills the process, the
//! host is left holding a job it will never hear about. So the two ways a tool ends
//! a process are intercepted, the in-flight job is reported over the pipe, and only
//! then is the process allowed to die.
//!
//! # Two layers, and what each one actually catches
//!
//! **Process exits — the `ExitProcess` / `TerminateProcess` imports.** Both are
//! real KERNEL32 imports of the shipped image, so both are reachable via
//! [`crate::iat`]. Between them they cover every exit path the toolchain has:
//! the static CRT's `exit`, `_exit`, `_Exit` and `quick_exit`, which all end in
//! `ExitProcess` after the CRT's own teardown (`exit.cpp`, `common_exit`), and
//! `llvm::sys::Process::ExitNoCleanup`, which is literally
//! `TerminateProcess(GetCurrentProcess(), rc)` — the path lld takes on a fatal link
//! error, since `lld_main` runs with `exitEarly=true`. `exit` itself is caught at
//! its entry, and that `TerminateProcess` before it reports, by [`crate::exits`],
//! which returns to the serve loop where that is sound.
//!
//! **Everything else — our own unhandled-exception filter.** Access violations, and
//! also `abort()`: `InitLLVM` → `PrintStackTraceOnErrorSignal` →
//! `DisableSystemDialogsOnCrash` installs `signal(SIGABRT, HandleAbort)`, and
//! `HandleAbort` is `LLVM_BUILTIN_TRAP`. So `report_fatal_error`, `llvm_unreachable`
//! and every assertion arrive here as an *exception*, not as an exit. The same
//! function also clears `_CALL_REPORTFAULT`, which is what keeps the CRT off the
//! `__fastfail` path — a fast fail bypasses every handler in user mode and would
//! not be catchable at all.
//!
//! # Why a top-level filter and not SEH or a vectored handler
//!
//! Rust has no `__try`/`__except`, so "SEH around the tool call" is not directly
//! expressible. The two available substitutes are not equivalent:
//!
//! * A **vectored** handler (`AddVectoredExceptionHandler`) runs *before* any
//!   frame-based handler, so it would steal exceptions the tool intended to handle
//!   itself — including `CrashRecoveryContext`'s `__try`, which is how clang
//!   produces a crash reproducer. LLVM's own source calls VEH out for exactly this
//!   and prefers SEH "because it's way better".
//! * A replacement **top-level filter** runs *last*, only once every frame-based
//!   handler has declined. It preempts nothing, which makes it the faithful choice.
//!
//! And it composes with LLVM rather than displacing it:
//! `SetUnhandledExceptionFilter` hands back the filter it replaced, which is
//! `Signals.inc`'s `LLVMUnhandledExceptionFilter`. Calling that first keeps the
//! stack trace, the temp-file cleanup and the minidump policy exactly as a cold
//! crash would have them, and only then do we report and let the process go.
//!
//! # Staying on top when `InitLLVM` runs inside the job
//!
//! `InitLLVM` runs inside every job, and
//! `PrintStackTraceOnErrorSignal` calls `SetUnhandledExceptionFilter` there — on the
//! first job, and with the reset on, on every job, because the flag that says "done"
//! is image state the reset puts back. Left alone that would displace this filter
//! with LLVM's and a crash would reach the host as a dead worker, not a result.
//!
//! So the image's own import of `SetUnhandledExceptionFilter` is answered here: the
//! filter it asks for becomes the one ours chains to, and ours stays installed. The
//! same reasoning covers `SetConsoleCtrlHandler`, which the same function calls: the
//! console's handler list is process state outside the image, so a registration
//! repeated after every reset would grow it by one entry per job for the worker's
//! whole life. A repeat of a registration that is still in force is acknowledged
//! without being made again.
//!
//! # What is deliberately absent
//!
//! A middle layer, an installed `llvm::install_fatal_error_handler`, is
//! **not implementable source-free**: it is a mangled C++ symbol in a static binary
//! with no exports and no PDB, so there is no address to call. It is also not
//! needed. `report_fatal_error` with no handler installed calls `abort()`, which the
//! paragraph above traces to our filter — the interception simply happens two frames
//! further down, without a symbol.
//!
//! # Recovery is reporting, not resumption
//!
//! Nothing here returns to the serve loop. Both layers report and then let the
//! process die, because a worker that reached either one cannot be reused: by the
//! `ExitProcess` import the CRT has torn itself down, and after a crash nothing is
//! known about the state. The exits a worker does survive are taken before they get
//! here, by [`crate::exits`], which owns the saved context and the jump back.

use core::ffi::c_void;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use buildozer_common::JobOutcome;
use windows_sys::core::BOOL;
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::System::Diagnostics::Debug::{
    SetUnhandledExceptionFilter, EXCEPTION_POINTERS,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcessId, GetProcessId};

/// Continue at the faulting instruction. Only ever returned for the informational
/// codes below.
const EXCEPTION_CONTINUE_EXECUTION: i32 = -1;
/// Let the OS terminate the process, which is what it was going to do anyway and
/// what `LLVMUnhandledExceptionFilter` itself returns.
const EXCEPTION_EXECUTE_HANDLER: i32 = 1;

/// `GetCurrentProcess()`'s pseudo-handle, which is what the CRT and
/// `Process::ExitNoCleanup` pass.
const CURRENT_PROCESS: isize = -1;

type ExitProcessFn = unsafe extern "system" fn(u32);
type TerminateProcessFn = unsafe extern "system" fn(HANDLE, u32) -> BOOL;
type FilterFn = unsafe extern "system" fn(*const EXCEPTION_POINTERS) -> i32;

type SetConsoleCtrlHandlerFn = unsafe extern "system" fn(usize, BOOL) -> BOOL;

static REAL_EXIT_PROCESS: AtomicUsize = AtomicUsize::new(0);
static REAL_TERMINATE_PROCESS: AtomicUsize = AtomicUsize::new(0);
static REAL_SET_CTRL_HANDLER: AtomicUsize = AtomicUsize::new(0);
/// The console handler the image has registered, and how many repeats of that
/// registration were acknowledged without being made — so that as many removals can
/// be acknowledged the same way and the image's count still comes out right.
static CTRL_HANDLER: AtomicUsize = AtomicUsize::new(0);
static CTRL_REPEATS: AtomicUsize = AtomicUsize::new(0);
/// `LLVMUnhandledExceptionFilter`, obtained as the return value of replacing it.
static LLVM_FILTER: AtomicUsize = AtomicUsize::new(0);
/// Set once a crash reached [`unhandled_filter`]; never cleared, the worker ends.
static CRASHING: AtomicBool = AtomicBool::new(false);

/// Whether a crash is being handled.
pub fn crashing() -> bool {
    CRASHING.load(Ordering::SeqCst)
}

/// Install both layers. Idempotent in effect but meant to be called once, from the
/// serve loop before the first job.
///
/// A layer that fails to install is reported and skipped rather than fatal: the
/// worker still runs jobs correctly, it just loses the ability to report the ones
/// that end violently — which the host's own worker-death handling covers, more
/// coarsely.
pub fn install() {
    match unsafe { crate::iat::hook(b"ExitProcess", exit_process_hook as *const c_void) } {
        Some(real) => REAL_EXIT_PROCESS.store(real as usize, Ordering::SeqCst),
        None => log!(s "no ExitProcess hook - an exit() will lose its job result"),
    }
    match unsafe { crate::iat::hook(b"TerminateProcess", terminate_process_hook as *const c_void) }
    {
        Some(real) => REAL_TERMINATE_PROCESS.store(real as usize, Ordering::SeqCst),
        None => log!(s "no TerminateProcess hook - lld's fatal path will lose its job result"),
    }

    // Whatever comes back is LLVM's filter, installed by InitLLVM long before we
    // got here. Keeping it is what preserves cold-crash fidelity.
    let previous = unsafe { SetUnhandledExceptionFilter(Some(unhandled_filter)) };
    match previous {
        Some(f) => {
            LLVM_FILTER.store(f as usize, Ordering::SeqCst);
            log!(s "chained LLVM's unhandled-exception filter at ", hex f as usize as u64);
        }
        // Not fatal, and worth saying out loud: it means InitLLVM did not install
        // one, so a crash will produce no stack trace.
        None => log!(s "no previous unhandled-exception filter to chain to"),
    }

    // From here on the image's requests change what ours chains to, not who is on
    // top. See the module docs; failing costs crash *reporting* and nothing else.
    let hook = set_unhandled_filter_hook as *const c_void;
    if unsafe { crate::iat::hook(b"SetUnhandledExceptionFilter", hook) }.is_none() {
        log!(s "no SetUnhandledExceptionFilter hook - InitLLVM may displace the crash filter");
    }
    let hook = set_console_ctrl_handler_hook as *const c_void;
    match unsafe { crate::iat::hook(b"SetConsoleCtrlHandler", hook) } {
        Some(real) => REAL_SET_CTRL_HANDLER.store(real as usize, Ordering::SeqCst),
        None => log!(s "no SetConsoleCtrlHandler hook - a reset worker re-registers per job"),
    }
}

/// Stand-in for the image's `SetUnhandledExceptionFilter`.
///
/// Records the filter the image wants as the one [`unhandled_filter`] calls first,
/// and answers with the one it replaces there — which is what the real API would
/// have returned had the image been alone. The real top-level filter is not touched.
/// A null request is honoured the same way: the image asked for "no filter of mine",
/// and that is what it gets, with ours still reporting the job.
///
/// # Safety
///
/// Installed by [`install`] in place of `SetUnhandledExceptionFilter`, with its exact
/// signature; a filter pointer and `usize` are the same thing to this ABI.
unsafe extern "system" fn set_unhandled_filter_hook(filter: usize) -> usize {
    LLVM_FILTER.swap(filter, Ordering::SeqCst)
}

/// Stand-in for the image's `SetConsoleCtrlHandler`.
///
/// Passes everything through except a repeat of the one registration it is keeping
/// track of, and the removals that pair with those repeats.
///
/// # Safety
///
/// Installed by [`install`] in place of `SetConsoleCtrlHandler`, with its exact
/// signature.
unsafe extern "system" fn set_console_ctrl_handler_hook(handler: usize, add: BOOL) -> BOOL {
    let tracked = handler != 0 && CTRL_HANDLER.load(Ordering::SeqCst) == handler;
    if tracked && add != 0 {
        CTRL_REPEATS.fetch_add(1, Ordering::SeqCst);
        return 1; // TRUE
    }
    if tracked && CTRL_REPEATS.load(Ordering::SeqCst) > 0 {
        CTRL_REPEATS.fetch_sub(1, Ordering::SeqCst);
        return 1; // TRUE
    }

    let real = REAL_SET_CTRL_HANDLER.load(Ordering::SeqCst);
    if real == 0 {
        return 0; // FALSE
    }
    let real: SetConsoleCtrlHandlerFn = unsafe { core::mem::transmute(real) };
    let ok = unsafe { real(handler, add) };
    if ok != 0 && handler != 0 {
        // A second, different handler simply takes the slot: only one registration
        // is tracked, and the one being repeated is by construction the latest.
        CTRL_HANDLER.store(if add != 0 { handler } else { 0 }, Ordering::SeqCst);
        CTRL_REPEATS.store(0, Ordering::SeqCst);
    }
    ok
}

/// Stand-in for the image's `ExitProcess` — the end of the static CRT's `exit`,
/// `_exit` and `quick_exit`, after their teardown.
///
/// # Safety
///
/// Installed by [`install`] in place of `ExitProcess`, with its exact signature.
unsafe extern "system" fn exit_process_hook(code: u32) {
    crate::serve::report_fatal(JobOutcome::Exited {
        api: "ExitProcess".into(),
        code,
        survived: false,
    });

    let real = REAL_EXIT_PROCESS.load(Ordering::SeqCst);
    if real != 0 {
        let real: ExitProcessFn = unsafe { core::mem::transmute(real) };
        unsafe { real(code) };
    }
    // `ExitProcess` does not return, so neither does this. Should the call above be
    // missing, falling through would resume the tool as if nothing happened, in a
    // process that has already reported its result — so end it here instead.
    unreachable_exit(code);
}

/// Stand-in for the image's `TerminateProcess` — `llvm::sys::Process::ExitNoCleanup`,
/// which is lld's exit path, and the CRT's own fail-fast fallbacks.
///
/// Only a request aimed at *this* process is a job outcome. A tool terminating some
/// child it spawned is ordinary work and must pass through untouched, or the first
/// tool to kill a subprocess would be reported as a crashed job.
///
/// # Safety
///
/// Installed by [`install`] in place of `TerminateProcess`, with its exact
/// signature.
unsafe extern "system" fn terminate_process_hook(process: HANDLE, code: u32) -> BOOL {
    if targets_this_process(process) {
        // Returns only if the job's `main` cannot be left from here; see
        // [`crate::exits`].
        crate::exits::on_terminate(code);
        crate::serve::report_fatal(JobOutcome::Exited {
            api: "TerminateProcess".into(),
            code,
            survived: false,
        });
    }

    // A child running in another warm worker, through its stand-in.
    if let Some(answer) = crate::children::terminate(process, code) {
        return answer;
    }

    let real = REAL_TERMINATE_PROCESS.load(Ordering::SeqCst);
    if real == 0 {
        return 0; // FALSE
    }
    let real: TerminateProcessFn = unsafe { core::mem::transmute(real) };
    unsafe { real(process, code) }
}

/// Whether `process` names the process we are running in.
fn targets_this_process(process: HANDLE) -> bool {
    if process as isize == CURRENT_PROCESS {
        return true;
    }
    // A real handle to self is legal too, and `GetProcessId` is the only way to
    // tell. It fails on a handle without QUERY rights, which cannot be a handle to
    // self obtained by this process — so treating failure as "not us" is right.
    let pid = unsafe { GetProcessId(process) };
    pid != 0 && pid == unsafe { GetCurrentProcessId() }
}

/// Last-chance filter: every frame-based handler has already declined.
///
/// # Safety
///
/// Installed by [`install`] via `SetUnhandledExceptionFilter`; `info` is the
/// kernel's exception pointers and is only read.
unsafe extern "system" fn unhandled_filter(info: *const EXCEPTION_POINTERS) -> i32 {
    let code = unsafe { exception_code(info) };

    // A debugger-print or set-thread-name exception is not a crash. These normally
    // never reach a top-level filter (kernel32 wraps them in its own handler), but
    // treating one as a job failure would be a spectacular false positive, so
    // resume instead — which is what the absent debugger would have done.
    if is_informational(code) {
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    // From here the worker is going down: an exit from LLVM's filter or anything it
    // calls must not take the serve loop back up ([`crate::exits`]).
    CRASHING.store(true, Ordering::SeqCst);

    // LLVM's filter first, so its stack trace lands on this job's stderr
    // and its `Cleanup()` removes the temp files a cold crash would have removed.
    let llvm = LLVM_FILTER.load(Ordering::SeqCst);
    if llvm != 0 {
        let llvm: FilterFn = unsafe { core::mem::transmute(llvm) };
        unsafe { llvm(info) };
    }

    crate::serve::report_fatal(JobOutcome::Crashed { code });
    EXCEPTION_EXECUTE_HANDLER
}

unsafe fn exception_code(info: *const EXCEPTION_POINTERS) -> u32 {
    if info.is_null() {
        return 0;
    }
    let record = unsafe { (*info).ExceptionRecord };
    if record.is_null() {
        return 0;
    }
    // `NTSTATUS` is signed; the status words this is compared against are not.
    unsafe { (*record).ExceptionCode as u32 }
}

/// Codes that carry information rather than a failure.
fn is_informational(code: u32) -> bool {
    matches!(
        code,
        0x4001_0006 // DBG_PRINTEXCEPTION_C      — OutputDebugStringA
            | 0x4001_000A // DBG_PRINTEXCEPTION_WIDE_C — OutputDebugStringW
            | 0x406D_1388 // MS_VC_EXCEPTION           — set thread name
    )
}

/// End the process when the real exit API is unavailable.
///
/// Reached only if hooking `ExitProcess` succeeded but reading the saved pointer
/// back did not, which cannot happen — but the alternative to handling it is
/// returning into a tool that asked to be dead.
fn unreachable_exit(code: u32) -> ! {
    std::process::exit(code as i32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_current_process_pseudo_handle_is_recognized() {
        // This is the handle the CRT and Process::ExitNoCleanup actually pass; if
        // it were not recognized, lld's fatal path would go unreported.
        assert!(targets_this_process(CURRENT_PROCESS as HANDLE));
    }

    #[test]
    fn an_unrelated_handle_is_not_this_process() {
        // A tool killing a child it spawned must pass straight through.
        assert!(!targets_this_process(core::ptr::null_mut()));
    }

    #[test]
    fn the_images_filter_request_changes_the_chain_and_reports_what_it_replaced() {
        LLVM_FILTER.store(0x1000, Ordering::SeqCst);
        assert_eq!(unsafe { set_unhandled_filter_hook(0x2000) }, 0x1000);
        assert_eq!(LLVM_FILTER.load(Ordering::SeqCst), 0x2000);
        // Repeating the request, as a reset worker's InitLLVM does, is harmless.
        assert_eq!(unsafe { set_unhandled_filter_hook(0x2000) }, 0x2000);
        LLVM_FILTER.store(0, Ordering::SeqCst);
    }

    #[test]
    fn informational_codes_are_not_crashes() {
        assert!(is_informational(0x4001_0006));
        assert!(is_informational(0x406D_1388));
        assert!(!is_informational(0xC000_0005), "access violation");
        assert!(!is_informational(0xC000_001D), "illegal instruction — LLVM_BUILTIN_TRAP");
        assert!(!is_informational(0x8000_0003), "breakpoint");
    }
}
