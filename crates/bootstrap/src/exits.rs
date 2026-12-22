//! Surviving a job that ends the process.
//!
//! Without this module a job that calls `exit` (or lld's `TerminateProcess` of itself)
//! is reported by [`crate::containment`] and then really ends the process, and the
//! server launches a replacement, at about 300 ms of wall time each under load. In a
//! check-llvm run that is more than a quarter of all worker launches. Here a worker
//! instead abandons the job's stack, returns to its serve loop as though `main` had
//! returned the exit code, and resets itself as after any return.
//!
//! # Where an exit is caught: `exit`'s entry, not `ExitProcess`
//!
//! The static UCRT's `exit` (`exit.cpp`, `common_exit`) tears the C runtime down
//! before it reaches the `ExitProcess` import: it runs the main thread's
//! `thread_local` destructors and the **whole** `atexit` table — including the
//! destructors of the image's own global objects, registered before the snapshot —
//! then the C pre-terminators (`__acrt_uninitialize_stdio`, which flushes and closes
//! every stream, the locale, console and `tmpfile` terminators) and the terminators,
//! and only then `exit_or_terminate_process` calls `ExitProcess`. Resuming the serve
//! loop from the import hook would mean trusting the reset to undo all of that; it
//! puts the image's memory back, but not a handle the teardown closed or state a
//! terminator changed outside the image. So the hook sits on `exit`'s first
//! instruction, where nothing has been torn down yet, and the job is then exactly a
//! `main` that returned `code`: cold, `return code` from `main` *is* `exit(code)`
//! (`__scrt_common_main_seh`), so the warm worker does for an `exit` what it already
//! does after a return — the job's own `atexit` entries
//! ([`crate::terminators`], run here, on the job's stack, as `exit` would run them),
//! the C `stdout` left buffered ([`crate::stdio::end`]), the reset.
//!
//! The one difference from a return is the frames between `main` and `exit`: they are
//! abandoned without being unwound, which is what a process exit does to them too.
//! An object half-built when `exit` was called, a lock one of them holds, a heap
//! block allocated and not yet linked anywhere — all of it lives in the image's
//! writable sections, the serve thread's TLS block, the rpmalloc pool or the private
//! heap, which the reset restores to the snapshot wholesale ([`crate::snapshot`],
//! [`crate::heap`], [`crate::private_heap`]),
//! so none of it is looked at again. That is why surviving is sound on this image
//! shape and why it needs the reset: the host refuses images whose allocator the reset
//! does not cover (`pe::allocator_not_covered`), so the image has no heap outside it.
//!
//! `exit` is not an import. The host finds it in the CRT's startup code — the
//! function `__scrt_common_main_seh` calls with `main`'s result — checks its shape
//! (`common_exit(code, full cleanup, terminate)`, its sibling `_exit` the same with
//! no cleanup, and `common_exit` reaching the `ExitProcess` import), and passes its
//! RVA and bytes ([`buildozer_common::env::EXIT_RVA`]); see the host's
//! `entry::find_exit`. The worker patches it only if the mapped bytes are those.
//!
//! # `TerminateProcess` of itself
//!
//! `llvm::sys::Process::ExitNoCleanup` — lld's `exitLld`, after its own
//! `llvm_shutdown()` — skips the C runtime: no `atexit`, no stdio flush, nothing.
//! [`on_terminate`] survives it under the same conditions, running nothing on the
//! way out, and the C `stdout` buffer is dropped rather than written, as cold.
//! Only small codes are survived: the CRT's own `TerminateProcess` calls
//! (`__report_gsfailure`, `_invoke_watson` without fast-fail support) pass a status
//! word after memory corruption, and those keep ending the worker.
//!
//! # What keeps ending the worker
//!
//! Crashes, `abort` (an exception, or `_exit(3)`), assertions, `_exit`, `_Exit` and
//! `quick_exit` (they reach `ExitProcess` after the CRT's terminators, see above).
//! And every exit for which one of these does not hold ([`may_survive`]):
//!
//! * the exit is on the serve thread, inside a job's `main` called through
//!   [`call_main`]: anywhere else there is no frame to go back to;
//! * no crash is being handled and nothing was reported for the job yet;
//! * the snapshot is armed, so there is a reset to discard the job's state;
//! * no thread started by the job is alive, no work went to a real thread pool, and
//!   no emulated work is queued or running: cold, `ExitProcess` kills them where they
//!   stand, and a worker that returned would let them run on after the result;
//! * the loader lock is not this thread's (an exit from a `DllMain` or TLS callback);
//! * the thread has no CET shadow stack, which the jump below would contradict;
//! * the worker is not itself calling into the image: an `atexit` entry that exits
//!   while [`exit_hook`] runs the job's ones goes on to the real `exit`.
//!
//! When one does not hold, the real `exit` runs (through a copy of its displaced
//! first instructions) and containment reports at `ExitProcess`, as for any exit that
//! ends the worker.
//!
//! # Getting back
//!
//! [`call_main`] calls `main` through `bz_call_main`, a small function in assembly
//! that saves the non-volatile registers (`rbx`, `rbp`, `rdi`, `rsi`, `r12`-`r15`,
//! `xmm6`-`xmm15`) in its own frame, and the stack pointer, `MXCSR` and the x87
//! control word in [`Jump`]. `bz_resume` puts the stack pointer back, resets the
//! floating-point state and the direction flag, and enters `bz_call_main`'s epilogue,
//! which restores the rest and returns to [`call_main`] as if `main` had returned —
//! with a flag saying it did not. Its frame has unwind information (`.seh_*`), so an
//! exception unhandled in `main` still reaches the top-level filter through it.

use core::cell::UnsafeCell;
use core::ffi::c_void;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU8, AtomicUsize, Ordering};

use windows_sys::Win32::System::Diagnostics::Debug::FlushInstructionCache;
use windows_sys::Win32::System::Memory::{
    VirtualAlloc, VirtualFree, VirtualProtect, VirtualQuery, MEMORY_BASIC_INFORMATION, MEM_COMMIT,
    MEM_FREE, MEM_RELEASE, MEM_RESERVE, PAGE_EXECUTE, PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE,
    PAGE_EXECUTE_WRITECOPY, PAGE_PROTECTION_FLAGS, PAGE_READWRITE,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, GetCurrentThreadId};

use crate::Dispatch;

/// What `bz_call_main` saves for `bz_resume`. The offsets are used by the assembly.
#[repr(C)]
pub struct Jump {
    rsp: u64,     // +0
    mxcsr: u32,   // +8
    fpucw: u16,   // +12
    _pad: u16,
}

struct JumpSlot(UnsafeCell<Jump>);
// Written by `bz_call_main` and read by `bz_resume`, both on the serve thread only.
unsafe impl Sync for JumpSlot {}
static JUMP: JumpSlot = JumpSlot(UnsafeCell::new(Jump { rsp: 0, mxcsr: 0, fpucw: 0, _pad: 0 }));

// `C-unwind`: an exception raised in `main` passes through `bz_call_main` on its way to
// the top-level filter, and the tests unwind a panic through it.
extern "C-unwind" {
    /// `main(argc, argv, envp)`, returning `code | resumed << 32`.
    fn bz_call_main(main: usize, argc: i32, argv: *mut *mut u8, envp: *const u8, jump: *mut Jump) -> u64;
    /// Back into the `bz_call_main` that saved `jump`, which returns `code`, resumed.
    fn bz_resume(jump: *const Jump, code: i32) -> !;
}

// See the module docs. Entry: rcx = main, rdx = argc, r8 = argv, r9 = envp, and the
// fifth argument at [rsp+0x28]. Eight pushes (0x40) and 0xC8 bytes put rsp on a
// 16-byte boundary with 0x20 of shadow space for `main` and room for xmm6-xmm15.
core::arch::global_asm!(
    ".text",
    ".p2align 4",
    ".globl bz_call_main",
    ".def bz_call_main",
    ".scl 2",
    ".type 32",
    ".endef",
    ".seh_proc bz_call_main",
    "bz_call_main:",
    "push rbp",
    ".seh_pushreg rbp",
    "push rbx",
    ".seh_pushreg rbx",
    "push rsi",
    ".seh_pushreg rsi",
    "push rdi",
    ".seh_pushreg rdi",
    "push r12",
    ".seh_pushreg r12",
    "push r13",
    ".seh_pushreg r13",
    "push r14",
    ".seh_pushreg r14",
    "push r15",
    ".seh_pushreg r15",
    "sub rsp, 0xC8",
    ".seh_stackalloc 0xC8",
    "movaps xmmword ptr [rsp + 0x20], xmm6",
    ".seh_savexmm xmm6, 0x20",
    "movaps xmmword ptr [rsp + 0x30], xmm7",
    ".seh_savexmm xmm7, 0x30",
    "movaps xmmword ptr [rsp + 0x40], xmm8",
    ".seh_savexmm xmm8, 0x40",
    "movaps xmmword ptr [rsp + 0x50], xmm9",
    ".seh_savexmm xmm9, 0x50",
    "movaps xmmword ptr [rsp + 0x60], xmm10",
    ".seh_savexmm xmm10, 0x60",
    "movaps xmmword ptr [rsp + 0x70], xmm11",
    ".seh_savexmm xmm11, 0x70",
    "movaps xmmword ptr [rsp + 0x80], xmm12",
    ".seh_savexmm xmm12, 0x80",
    "movaps xmmword ptr [rsp + 0x90], xmm13",
    ".seh_savexmm xmm13, 0x90",
    "movaps xmmword ptr [rsp + 0xA0], xmm14",
    ".seh_savexmm xmm14, 0xA0",
    "movaps xmmword ptr [rsp + 0xB0], xmm15",
    ".seh_savexmm xmm15, 0xB0",
    ".seh_endprologue",
    "mov rax, qword ptr [rsp + 0x130]",
    "mov qword ptr [rax], rsp",
    "stmxcsr dword ptr [rax + 8]",
    "fnstcw word ptr [rax + 12]",
    "mov r10, rcx",
    "mov ecx, edx",
    "mov rdx, r8",
    "mov r8, r9",
    "call r10",
    "xor edx, edx",
    "bz_call_main_resumed:",
    "mov eax, eax",
    "shl rdx, 32",
    "or rax, rdx",
    "movaps xmm6, xmmword ptr [rsp + 0x20]",
    "movaps xmm7, xmmword ptr [rsp + 0x30]",
    "movaps xmm8, xmmword ptr [rsp + 0x40]",
    "movaps xmm9, xmmword ptr [rsp + 0x50]",
    "movaps xmm10, xmmword ptr [rsp + 0x60]",
    "movaps xmm11, xmmword ptr [rsp + 0x70]",
    "movaps xmm12, xmmword ptr [rsp + 0x80]",
    "movaps xmm13, xmmword ptr [rsp + 0x90]",
    "movaps xmm14, xmmword ptr [rsp + 0xA0]",
    "movaps xmm15, xmmword ptr [rsp + 0xB0]",
    "add rsp, 0xC8",
    "pop r15",
    "pop r14",
    "pop r13",
    "pop r12",
    "pop rdi",
    "pop rsi",
    "pop rbx",
    "pop rbp",
    "ret",
    ".seh_endproc",
    "",
    ".p2align 4",
    ".globl bz_resume",
    ".def bz_resume",
    ".scl 2",
    ".type 32",
    ".endef",
    "bz_resume:",
    "mov rsp, qword ptr [rcx]",
    "cld",
    "fninit",
    "fldcw word ptr [rcx + 12]",
    "ldmxcsr dword ptr [rcx + 8]",
    "mov eax, edx",
    "mov edx, 1",
    "jmp bz_call_main_resumed",
);

/// How a job's `main` ended when it did not return.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ending {
    /// The C runtime's `exit`, caught at its entry; the job's `atexit` entries ran.
    Exit,
    /// `TerminateProcess` of this process; nothing ran.
    Terminate,
}

impl Ending {
    /// The `api` of [`buildozer_common::JobOutcome::Exited`].
    pub fn api(self) -> &'static str {
        match self {
            Ending::Exit => "exit",
            Ending::Terminate => "TerminateProcess",
        }
    }
}

const NONE: u8 = 0;
const EXIT: u8 = 1;
const TERMINATE: u8 = 2;
/// How the `main` that `bz_resume` went back into ended. Set just before the jump.
static ENDING: AtomicU8 = AtomicU8::new(NONE);

/// Whether a job's `main` is running under [`call_main`], so [`JUMP`] is live.
static IN_MAIN: AtomicBool = AtomicBool::new(false);
/// The serve thread, the only one with a frame to go back to.
static SERVE_THREAD: AtomicU32 = AtomicU32::new(0);
/// Set while this worker calls into the image on its own account (the job's
/// `atexit` entries): an exit from there is not one this module can return from.
static OWN_CALL: AtomicBool = AtomicBool::new(false);

/// Set by [`install`]: before it, there is no serve loop to return to.
static INSTALLED: AtomicBool = AtomicBool::new(false);

/// `exit`'s first instructions, which the patch displaces: `xor r8d, r8d` and
/// `xor edx, edx`, followed by the `jmp common_exit` that stays in place.
const EXIT_HEAD: [u8; 5] = [0x45, 0x33, 0xC0, 0x33, 0xD2];
/// The whole stub: those, then `jmp rel32`.
const EXIT_STUB_LEN: usize = 10;

/// The page the patched `exit` jumps to; and in it, the real `exit`.
static LANDING: AtomicUsize = AtomicUsize::new(0);
static REAL_EXIT: AtomicUsize = AtomicUsize::new(0);

/// Hook `exit`, if the host found it.
///
/// From the serve loop, before the snapshot, on the serve thread.
/// Every failure leaves `exit` as it is, and says why.
pub fn install() {
    SERVE_THREAD.store(unsafe { GetCurrentThreadId() }, Ordering::SeqCst);
    INSTALLED.store(true, Ordering::SeqCst);
    match unsafe { patch_exit() } {
        Ok(at) => log!(s "exit() at ", hex at, s " returns to the serve loop"),
        Err(why) => log!(s "exit() is not hooked (", s why, s ") - a job that calls it ends the worker"),
    }
}

/// Find, check and patch `exit`. Returns its address.
unsafe fn patch_exit() -> Result<usize, &'static str> {
    use buildozer_common::env::{EXIT_RVA, EXIT_STUB};
    let rva = std::env::var(EXIT_RVA).map_err(|_| "the host did not locate it")?;
    let rva = u32::from_str_radix(&rva, 16).map_err(|_| "BUILDOZER_EXIT_RVA is not hex")?;
    let stub = std::env::var(EXIT_STUB).map_err(|_| "BUILDOZER_EXIT_STUB is missing")?;
    let expected = parse_hex(&stub).ok_or("BUILDOZER_EXIT_STUB is not hex")?;
    if expected.len() != EXIT_STUB_LEN || expected[..5] != EXIT_HEAD || expected[5] != 0xE9 {
        return Err("BUILDOZER_EXIT_STUB is not common_exit(code, 0, 0)");
    }
    let base = crate::image::base() as usize;
    if rva == 0 || base == 0 {
        return Err("no image base or RVA");
    }
    let at = base + rva as usize;
    if !is_code(at, EXIT_STUB_LEN) {
        return Err("the RVA is not committed executable code");
    }
    let actual = unsafe { core::slice::from_raw_parts(at as *const u8, EXIT_STUB_LEN) };
    if actual != expected.as_slice() {
        return Err("the mapped bytes differ from the file's");
    }

    let page = alloc_near(at).ok_or("no page within 2 GB of it for the jump")?;
    // +0: jmp qword [rip+0] -> exit_hook.  +16: the displaced head, then back to
    // exit+5, where `jmp common_exit` still is.
    let mut code = [0xCCu8; 64];
    code[0..14].copy_from_slice(&jmp_abs(exit_hook as *const () as usize));
    code[16..21].copy_from_slice(&EXIT_HEAD);
    code[21..35].copy_from_slice(&jmp_abs(at + EXIT_HEAD.len()));
    unsafe { core::ptr::copy_nonoverlapping(code.as_ptr(), page as *mut u8, code.len()) };
    let mut old: PAGE_PROTECTION_FLAGS = 0;
    if unsafe { VirtualProtect(page as *mut c_void, 4096, PAGE_EXECUTE_READ, &mut old) } == 0 {
        unsafe { VirtualFree(page as *mut c_void, 0, MEM_RELEASE) };
        return Err("the jump page could not be made executable");
    }
    unsafe { FlushInstructionCache(GetCurrentProcess(), page as *const c_void, code.len()) };
    LANDING.store(page, Ordering::SeqCst);
    REAL_EXIT.store(page + 16, Ordering::SeqCst);

    let rel = (page as i64) - (at as i64 + 5);
    let rel = i32::try_from(rel).map_err(|_| "the jump page is out of rel32 range")?;
    let mut jmp = [0u8; 5];
    jmp[0] = 0xE9;
    jmp[1..].copy_from_slice(&rel.to_le_bytes());
    if !unsafe { crate::write_code(at as *mut u8, &jmp) } {
        return Err("VirtualProtect refused the write");
    }
    Ok(at)
}

/// `jmp qword [rip+0]` and the target.
fn jmp_abs(target: usize) -> [u8; 14] {
    let mut p = [0u8; 14];
    p[0] = 0xFF;
    p[1] = 0x25;
    p[6..].copy_from_slice(&(target as u64).to_le_bytes());
    p
}

fn parse_hex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok()).collect()
}

fn is_code(at: usize, len: usize) -> bool {
    let mut mbi: MEMORY_BASIC_INFORMATION = unsafe { core::mem::zeroed() };
    let size = core::mem::size_of::<MEMORY_BASIC_INFORMATION>();
    if unsafe { VirtualQuery(at as *const c_void, &mut mbi, size) } != size || mbi.State != MEM_COMMIT {
        return false;
    }
    let exec = matches!(
        mbi.Protect,
        PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY
    );
    exec && (mbi.BaseAddress as usize + mbi.RegionSize).saturating_sub(at) >= len
}

/// A committed read-write page whose distance to `near` fits a `rel32`, or `None`.
///
/// Free regions are tried at the allocation granularity, below `near` first. A
/// region in use is skipped whole (to its allocation base going down, past its end
/// going up), so a large image costs a handful of queries rather than one per 64 KB.
fn alloc_near(near: usize) -> Option<usize> {
    const GRAN: usize = 0x1_0000;
    const REACH: usize = 0x7FF0_0000;
    let query = |a: usize| -> Option<MEMORY_BASIC_INFORMATION> {
        let mut mbi: MEMORY_BASIC_INFORMATION = unsafe { core::mem::zeroed() };
        let size = core::mem::size_of::<MEMORY_BASIC_INFORMATION>();
        (unsafe { VirtualQuery(a as *const c_void, &mut mbi, size) } == size).then_some(mbi)
    };
    let try_at = |a: usize| -> Option<usize> {
        let p = unsafe { VirtualAlloc(a as *const c_void, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE) };
        (p as usize == a).then_some(a).or_else(|| {
            if !p.is_null() {
                unsafe { VirtualFree(p, 0, MEM_RELEASE) };
            }
            None
        })
    };
    let start = near & !(GRAN - 1);
    let mut a = start.checked_sub(GRAN)?;
    while near - a < REACH {
        let mbi = query(a)?;
        if mbi.State == MEM_FREE {
            if let Some(p) = try_at(a) {
                return Some(p);
            }
            a = a.checked_sub(GRAN)?;
        } else {
            let base = (mbi.AllocationBase as usize).min(a) & !(GRAN - 1);
            a = base.checked_sub(GRAN)?;
        }
    }
    let mut a = start + GRAN;
    while a - near < REACH {
        let mbi = query(a)?;
        if mbi.State == MEM_FREE {
            if let Some(p) = try_at(a) {
                return Some(p);
            }
            a += GRAN;
        } else {
            let end = mbi.BaseAddress as usize + mbi.RegionSize;
            a = (end.max(a + 1) + GRAN - 1) & !(GRAN - 1);
        }
    }
    None
}

/// Call a job's `main`. Returns its code, and how it ended when it did not return.
///
/// # Safety
///
/// As for calling `main` itself: `main` is the image's `main`, `argv` a
/// NULL-terminated array of `argc` strings and `envp` an environment array, all
/// outliving the call. On the serve thread only.
pub unsafe fn call_main(main: Dispatch, argc: i32, argv: *mut *mut u8, envp: *const u8) -> (i32, Option<Ending>) {
    ENDING.store(NONE, Ordering::SeqCst);
    IN_MAIN.store(true, Ordering::SeqCst);
    let r = unsafe { bz_call_main(main as usize, argc, argv, envp, JUMP.0.get()) };
    IN_MAIN.store(false, Ordering::SeqCst);
    let code = r as u32 as i32;
    if r >> 32 == 0 {
        return (code, None);
    }
    let ending = match ENDING.swap(NONE, Ordering::SeqCst) {
        TERMINATE => Ending::Terminate,
        _ => Ending::Exit,
    };
    (code, Some(ending))
}

/// Why this exit, on this thread, now, cannot be survived — or `Ok`. See the module
/// docs; nothing here allocates or keeps a lock past its return.
fn may_survive() -> Result<(), &'static str> {
    if !INSTALLED.load(Ordering::SeqCst) {
        return Err("the worker is not serving yet");
    }
    if !IN_MAIN.load(Ordering::SeqCst) || unsafe { GetCurrentThreadId() } != SERVE_THREAD.load(Ordering::SeqCst) {
        return Err("not on the serve thread inside a job's main");
    }
    if OWN_CALL.load(Ordering::SeqCst) {
        return Err("called from the job's atexit entries, which the worker was running");
    }
    if crate::containment::crashing() || crate::serve::already_reported() {
        return Err("a crash is being handled, or the job's result was already sent");
    }
    if !crate::heap::armed() {
        return Err("no snapshot is armed to reset the worker to");
    }
    if loader_lock_is_mine() {
        return Err("this thread holds the loader lock");
    }
    if shadow_stack_enabled() {
        return Err("the thread has a CET shadow stack");
    }
    match crate::heap::live_threads_since_snapshot() {
        Ok(0) => {}
        Ok(_) => return Err("a thread the job started is still running"),
        Err(why) => return Err(why),
    }
    if crate::heap::pooled_work_noted() {
        return Err("the job handed work to a Windows thread pool");
    }
    if crate::threadpool::busy() {
        return Err("emulated thread-pool work is queued or running");
    }
    Ok(())
}

/// What the patched `exit` jumps to, with `exit`'s own arguments and return address.
///
/// # Safety
///
/// Only reached from `exit`'s first instruction, through the landing page.
unsafe extern "C" fn exit_hook(code: i32) -> ! {
    let mut why = may_survive();
    if why.is_ok() && !crate::terminators::found() {
        why = Err("the CRT's atexit table was not found, so the job's own entries cannot be run");
    }
    if why.is_ok() {
        // What `exit` runs first that is the job's: the destructors it registered.
        // On this stack, as `exit` runs them, while the abandoned frames still exist.
        OWN_CALL.store(true, Ordering::SeqCst);
        crate::terminators::run();
        OWN_CALL.store(false, Ordering::SeqCst);
        // They may have started something.
        why = may_survive();
    }
    match why {
        Ok(()) => {
            ENDING.store(EXIT, Ordering::SeqCst);
            unsafe { bz_resume(JUMP.0.get(), code) }
        }
        Err(why) => {
            if IN_MAIN.load(Ordering::SeqCst) {
                log!(s "exit(", dec code, s ") ends the worker: ", s why);
            }
            let real: unsafe extern "C" fn(i32) -> ! = unsafe { core::mem::transmute(REAL_EXIT.load(Ordering::SeqCst)) };
            unsafe { real(code) }
        }
    }
}

/// From [`crate::containment`]'s `TerminateProcess` hook, for a request to end this
/// process: return to the serve loop if the exit can be survived. Returns only if
/// it cannot, and then the caller reports and terminates.
pub fn on_terminate(code: u32) {
    if code > 0xFF {
        if IN_MAIN.load(Ordering::SeqCst) {
            log!(s "TerminateProcess(", hex code, s ") ends the worker: not a small exit code");
        }
        return;
    }
    match may_survive() {
        Ok(()) => {
            ENDING.store(TERMINATE, Ordering::SeqCst);
            unsafe { bz_resume(JUMP.0.get(), code as i32) }
        }
        Err(why) => {
            if IN_MAIN.load(Ordering::SeqCst) {
                log!(s "TerminateProcess(", dec code, s ") ends the worker: ", s why);
            }
        }
    }
}

/// Whether the loader lock is held by this thread: `PEB->LoaderLock->OwningThread`.
fn loader_lock_is_mine() -> bool {
    let cs = loader_lock();
    if cs == 0 {
        return false;
    }
    // RTL_CRITICAL_SECTION: DebugInfo, LockCount, RecursionCount, OwningThread (+0x10).
    let owner = unsafe { core::ptr::read_volatile((cs + 0x10) as *const usize) };
    owner == unsafe { GetCurrentThreadId() } as usize
}

/// `NtCurrentPeb()->LoaderLock` (x64: the PEB at `gs:[0x60]`, the field at +0x110).
fn loader_lock() -> usize {
    let peb: usize;
    unsafe { core::arch::asm!("mov {}, gs:[0x60]", out(reg) peb, options(nostack, preserves_flags, readonly)) };
    if peb == 0 {
        return 0;
    }
    unsafe { core::ptr::read_volatile((peb + 0x110) as *const usize) }
}

/// Whether this thread runs with a CET shadow stack: `rdsspq` leaves its operand
/// alone (a NOP) when there is none.
fn shadow_stack_enabled() -> bool {
    let ssp: u64;
    unsafe {
        core::arch::asm!(
            "xor eax, eax",
            ".byte 0xF3, 0x48, 0x0F, 0x1E, 0xC8", // rdsspq rax
            out("rax") ssp,
            options(nostack),
        )
    };
    ssp != 0
}

#[cfg(test)]
mod tests {
    use super::*;

    extern "C" fn returns_argc(argc: i32, _argv: *mut *mut u8, _envp: *const u8) -> i32 {
        argc * 3
    }

    extern "C" fn resumes(argc: i32, _argv: *mut *mut u8, _envp: *const u8) -> i32 {
        // Deep and dirty, as an exit from inside a tool would be: callee-saved
        // registers in use, a frame or two below, then straight back.
        #[inline(never)]
        fn deeper(n: i32) -> i32 {
            if n == 0 {
                ENDING.store(EXIT, Ordering::SeqCst);
                unsafe { bz_resume(JUMP.0.get(), 77) }
            }
            let v = [n as f64 * 1.5; 8];
            core::hint::black_box(&v);
            deeper(n - 1) + v.iter().sum::<f64>() as i32
        }
        deeper(argc + 5)
    }

    /// [`JUMP`] and the flags are one per process, like the serve thread they serve.
    static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());
    fn serial() -> std::sync::MutexGuard<'static, ()> {
        SERIAL.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn call(f: extern "C" fn(i32, *mut *mut u8, *const u8) -> i32, argc: i32) -> (i32, Option<Ending>) {
        let main: Dispatch = unsafe { core::mem::transmute(f as *const () as usize) };
        unsafe { call_main(main, argc, core::ptr::null_mut(), core::ptr::null()) }
    }

    #[test]
    fn a_main_that_returns_comes_back_with_its_code() {
        let _s = serial();
        assert_eq!(call(returns_argc, 14), (42, None));
        assert_eq!(call(returns_argc, -1), (-3, None));
    }

    #[test]
    fn a_main_that_jumps_back_comes_back_resumed_with_callee_saved_state_intact() {
        // Values the compiler must keep across the call, in callee-saved registers
        // and in xmm6-xmm15 where it can.
        let _s = serial();
        let keep: [f64; 6] = core::hint::black_box([1.25, 2.5, 3.75, 5.0, 6.25, 7.5]);
        let ints: [u64; 4] = core::hint::black_box([0x1111, 0x2222, 0x3333, 0x4444]);
        let mxcsr_before = mxcsr();
        let got = call(resumes, 3);
        assert_eq!(got, (77, Some(Ending::Exit)));
        assert_eq!(core::hint::black_box(keep), [1.25, 2.5, 3.75, 5.0, 6.25, 7.5]);
        assert_eq!(core::hint::black_box(ints), [0x1111, 0x2222, 0x3333, 0x4444]);
        assert_eq!(mxcsr(), mxcsr_before);
        // And the thread is fine afterwards: calls, a panic caught across frames.
        assert_eq!(call(returns_argc, 1), (3, None));
        assert!(std::panic::catch_unwind(|| panic!("unwinds")).is_err());
    }

    fn mxcsr() -> u32 {
        let mut v = 0u32;
        unsafe { core::arch::asm!("stmxcsr [{}]", in(reg) &mut v, options(nostack)) };
        v
    }

    #[test]
    fn an_exception_in_main_unwinds_through_the_thunk() {
        // A Rust panic is an SEH exception on this target: it has to find its way
        // through `bz_call_main`'s frame using the unwind information the `.seh_*`
        // directives give it, exactly as a crash reaching the top-level filter does.
        extern "C-unwind" fn panics(_: i32, _: *mut *mut u8, _: *const u8) -> i32 {
            panic!("from inside main")
        }
        let _s = serial();
        let main: Dispatch = unsafe { core::mem::transmute(panics as *const () as usize) };
        let r =std::panic::catch_unwind(|| unsafe {
            bz_call_main(main as usize, 0, core::ptr::null_mut(), core::ptr::null(), JUMP.0.get())
        });
        assert!(r.is_err());
    }

    #[test]
    fn the_stub_pattern_and_the_jumps_encode_as_intended() {
        assert_eq!(parse_hex("4533C033D2E90A010000"), Some(vec![0x45, 0x33, 0xC0, 0x33, 0xD2, 0xE9, 0x0A, 0x01, 0, 0]));
        assert_eq!(parse_hex("4533C"), None);
        assert_eq!(parse_hex("zz"), None);
        let j = jmp_abs(0x7FF6_0000_1234);
        assert_eq!(&j[..6], &[0xFF, 0x25, 0, 0, 0, 0]);
        assert_eq!(u64::from_le_bytes(j[6..].try_into().unwrap()), 0x7FF6_0000_1234);
    }

    #[test]
    fn a_page_is_found_within_rel32_reach() {
        let near = a_page_is_found_within_rel32_reach as *const () as usize;
        let p = alloc_near(near).expect("a free page near this test's code");
        assert!((p as i64 - near as i64).unsigned_abs() < 0x7FF0_0000);
        unsafe { VirtualFree(p as *mut c_void, 0, MEM_RELEASE) };
    }

    #[test]
    fn the_loader_lock_is_found_and_not_ours_here() {
        let cs = loader_lock();
        assert_ne!(cs, 0);
        // It lives in ntdll's data.
        let mut module = core::ptr::null_mut();
        let ok = unsafe {
            windows_sys::Win32::System::LibraryLoader::GetModuleHandleExW(
                windows_sys::Win32::System::LibraryLoader::GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS
                    | windows_sys::Win32::System::LibraryLoader::GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                cs as *const u16,
                &mut module,
            )
        };
        assert_ne!(ok, 0);
        let ntdll: Vec<u16> = "ntdll.dll\0".encode_utf16().collect();
        let want = unsafe { windows_sys::Win32::System::LibraryLoader::GetModuleHandleW(ntdll.as_ptr()) };
        assert_eq!(module, want, "PEB+0x110 does not point into ntdll");
        assert!(!loader_lock_is_mine());
    }

    #[test]
    fn this_test_thread_has_no_shadow_stack_or_it_is_reported() {
        // Either answer is legal on some machine; the point is that the probe runs.
        let _ = shadow_stack_enabled();
    }

    #[test]
    fn nothing_is_survived_outside_a_job() {
        let _s = serial();
        assert!(may_survive().is_err());
        on_terminate(1); // returns: there is nothing to go back to
    }
}
