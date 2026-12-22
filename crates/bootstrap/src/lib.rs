//! llvm-buildozer — bootstrap cdylib.
//!
//! Injected into a suspended, **unmodified** worker image before it executes a
//! single instruction of its own code. It seizes the image's `main`, which the C
//! runtime calls after the static constructors have run — so targets, passes and the
//! whole `cl::opt` registry are already registered — and turns the process into a
//! worker that calls `main` again for every job ([`serve`]).
//!
//! Between jobs the worker resets itself: [`heap`] hands the job's pages back to the
//! OS, [`snapshot`] puts the image's memory back to the state it had before the first
//! job, and [`handles`] closes the file handles the job left open, once each is shown
//! to still name what was opened. [`heap`] explains why its interception has to be
//! installed from `DllMain` rather than from the serve loop.
//!
//! # What may depend on what, and when
//!
//! The constraint that shapes this crate is not "no dependencies" but *when*:
//! [`DllMain`] runs under the loader lock in a process whose own statically linked
//! CRT has not initialized yet, so everything on that path — [`log`], [`handshake`],
//! the entry patch — is allocation-free, formatting-free Win32 only. The serve
//! loop runs much later, on the target's own thread; by then this DLL is fully
//! loaded and `std` is ordinary. That is why [`serve`] and [`ipc`] use `std` and
//! `serde` freely while the code above them does not.
//!
//! # How `main` is seized: a one-shot entry patch, not a detour
//!
//! The interception only ever has to fire **once**, on the C runtime's call, which
//! makes a trampoline unnecessary:
//!
//! 1. Write `jmp qword [rip+0]` + an absolute target over `main`'s first
//!    [`PATCH_LEN`] bytes. Nothing is copied, so no instruction-length decoder and
//!    no prologue relocation — the entire risk surface of an inline detour.
//! 2. On the single fire, restore the original bytes. The image's `.text` is now
//!    byte-identical to what shipped, so the snapshot and every job see unmodified
//!    code, not ours.
//! 3. Call `main` at its own address, directly, for every job after it.
//!
//! Jumping into a hook with `main`'s exact signature is ABI-transparent: the return
//! address is still at `[rsp]`, the caller's 32-byte shadow space is exactly what a
//! three-argument callee expects, `rsp` is aligned as at any entry, and
//! `jmp qword [rip+0]` clobbers no register. The patch lives in `.text`, which is not
//! writable and so is not part of the snapshot; restoring it here rather than relying
//! on the reset keeps those two mechanisms independent.
//!
//! # A job is `main` called again
//!
//! Everything `main` learns about the invocation it asks the OS for, and the worker
//! answers per job:
//!
//! * the arguments — `InitLLVM` re-reads `GetCommandLineW`, answered by [`cmdline`];
//! * its own path — `GetModuleFileNameW`, answered by [`identity`];
//! * its standard handles and environment — replaced for the call by [`stdio`].
//!
//! So the llvm-driver's tool table, its `ToolContext` and `argv[0]` come out as they
//! would cold without any of them being constructed here, and a plain executable such
//! as `opt.exe` works the same way. `InitLLVM` and `llvm_shutdown()` run once per job,
//! which is why a worker survives a job only by being restored to a snapshot taken
//! before its first one.
//!
//! # Checked before it is trusted
//!
//! The host finds `main` by walking the C runtime's startup code from the entry
//! point, so the call that arrives is checked before the worker trusts it
//! ([`mainargs`]): `argv` must be a C program's argument vector, and the third
//! argument must be the CRT's narrow `envp` — recognized by holding the handshake
//! variable the host put in this process's environment. A worker that does not see
//! that, or that was given no pipes to serve on, logs why and exits 3.
#![allow(dead_code)]

#[macro_use]
mod log;

mod children;
mod cmdline;
mod containment;
mod exits;
mod handles;
mod handshake;
mod heap;
mod iat;
mod identity;
mod image;
mod ipc;
mod mainargs;
mod private_heap;
mod serve;
mod snapshot;
mod stdio;
mod terminators;
mod threadpool;

use core::ffi::c_void;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::System::Diagnostics::Debug::FlushInstructionCache;
use windows_sys::Win32::System::LibraryLoader::DisableThreadLibraryCalls;
use windows_sys::Win32::System::Memory::{
    VirtualProtect, PAGE_EXECUTE_READWRITE, PAGE_PROTECTION_FLAGS,
};
use windows_sys::Win32::System::Threading::GetCurrentProcess;

use log::Line;
use handshake::PATCH_LEN;

const DLL_PROCESS_ATTACH: u32 = 1;

/// `int main(int argc, char **argv, char **envp)`. `extern "system"` is the sole x64
/// Windows convention, so this matches the C signature exactly.
pub(crate) type Dispatch = unsafe extern "system" fn(i32, *mut *mut u8, *const u8) -> i32;

/// Absolute address of `main`, which this crate's names call the dispatch. Set once
/// at install, never cleared: after the patch is lifted this is simply where the real
/// function lives.
static DISPATCH: AtomicUsize = AtomicUsize::new(0);

/// Whether the one-shot patch has already been lifted.
static FIRED: AtomicBool = AtomicBool::new(false);

/// The bytes the patch displaced, for restoring them.
///
/// Written once before the target thread is resumed and read once from the hook,
/// so there is no concurrent access to synchronize — but a `static mut` would still
/// be a lint and a hazard, so the aliasing is confined here.
struct Slot<T>(core::cell::UnsafeCell<T>);
unsafe impl<T> Sync for Slot<T> {}
static ORIGINAL: Slot<[u8; PATCH_LEN]> = Slot(core::cell::UnsafeCell::new([0; PATCH_LEN]));

/// Standard DLL entry point.
///
/// This runs under the loader lock, on the host's injected thread, in a process
/// whose own statically linked CRT has not initialized yet. Installing the patch is
/// nonetheless safe to do right here: it is `VirtualProtect` + a 14-byte write +
/// `FlushInstructionCache`, none of which touch the loader or the target's CRT. The
/// alternative — spawning a thread to do it — would race the host's `ResumeThread`,
/// which is precisely the guarantee that must not be lost: the patch has to be in
/// place before the C runtime calls `main`.
/// # Safety
///
/// Called only by the Windows loader, which is what makes the rest sound: `module`
/// must be this DLL's live module handle, and the call must arrive on the loader's
/// thread while the loader lock is held. Nothing else may call this.
#[no_mangle]
pub unsafe extern "system" fn DllMain(
    module: *mut c_void,
    reason: u32,
    _reserved: *mut c_void,
) -> i32 {
    if reason == DLL_PROCESS_ATTACH {
        // Nothing here cares about thread lifetime, and a warm worker running real
        // compiles creates a lot of threads; declining the notifications keeps this
        // DLL off a hot path it has no business being on.
        unsafe { DisableThreadLibraryCalls(module) };
        // Read the worker's standard handles while they are certainly still the ones
        // the host gave it — before any of the target's own code could reassign
        // them. `GetStdHandle` only reads the PEB, so it is safe here.
        stdio::observe();
        // Memory tracking has to start *here*, not in the serve loop, and that is
        // a requirement rather than a preference: the rpmalloc pool that matters is
        // the one the static constructors build, and hooks installed later would
        // never see it. See [`heap`] for what goes wrong when its contents are
        // missing from the snapshot. Hooking an import is `VirtualProtect` plus a
        // pointer store, so it is as safe here as the entry patch below.
        //
        // The image's imports are already bound at this point: our injected thread
        // ran the loader's process initialization before its own start routine, and
        // the target's initial thread is still suspended.
        //
        // The private heap first, for the same reason and more so: the C runtime asks
        // for its heap as its very first act, so an image that allocates from the
        // process heap has its heap imports redirected before anything can call them.
        private_heap::install();
        heap::install();
        install();
    }
    1 // TRUE
}

/// Verify `main` and arm the one-shot patch.
///
/// Every failure path leaves the image untouched and logs why. That degrades the
/// worker to an ordinary cold process — the job still runs, just without
/// acceleration — which is the right failure mode for a build tool: slow beats
/// wrong.
fn install() {
    let Some(t) = handshake::resolve() else {
        return; // resolve() has already said why
    };

    let hook_addr = dispatch_hook as *const () as usize;
    let patch = jmp_absolute(hook_addr);

    unsafe {
        // Save before writing: the restore path has no other source for these.
        core::ptr::copy_nonoverlapping(t.addr, ORIGINAL.0.get() as *mut u8, PATCH_LEN);
    }

    if !unsafe { write_code(t.addr, &patch) } {
        log!(s "VirtualProtect/write failed at ", hex t.addr as u64, s " - dispatch not armed");
        return;
    }

    DISPATCH.store(t.addr as usize, Ordering::SeqCst);

    let mut l = Line::new();
    l.str("armed dispatch at ").hex(t.addr as u64);
    l.str(" (base ").hex(t.base as u64).str(" + rva ").hex(t.rva as u64).str(")");
    l.str(" -> hook ").hex(hook_addr as u64);
}

/// What `main` becomes, for exactly one call: the C runtime's.
///
/// It enters [`serve::run`], which takes this thread for the worker's whole life. The
/// launch command line is never run — it exists only to give the process something
/// valid for the C runtime to have parsed.
unsafe extern "system" fn dispatch_hook(argc: i32, argv: *mut *mut u8, envp: *const u8) -> i32 {
    let addr = DISPATCH.load(Ordering::SeqCst);

    // Lift the patch before doing anything else, so every later call of `main` runs
    // unmodified code.
    if !FIRED.swap(true, Ordering::SeqCst) {
        let original = unsafe { *ORIGINAL.0.get() };
        if !unsafe { write_code(addr as *mut u8, &original) } {
            // Unrecoverable: the patch is still live, so calling `main` would
            // re-enter this hook forever. Say so and fail rather than hang.
            log!(s "could not restore the prologue of main at ", hex addr as u64);
            return 1;
        }
    }

    if !serve_mode() {
        log!(s "no pipes were given to this worker - refusing to serve");
        std::process::exit(3);
    }

    // Before anything reads the arguments: are they `main`'s? `check_envp` reads
    // what `argv` is followed by, so `argv` is checked first.
    let shape = unsafe { mainargs::check_argv(argc, argv as *const *const u8) }
        .and_then(|()| unsafe { mainargs::check_envp(envp as *const *const u8) });
    if let Err(why) = &shape {
        let mut l = Line::new();
        l.str("the patched function at ").hex(addr as u64);
        l.str(" was not called as main(argc, argv, envp): ");
        l.bytes(why.as_bytes());
        l.str(" - refusing to serve");
        drop(l);
        std::process::exit(3);
    }

    let mut l = Line::new();
    l.str("main fired: argc=").dec(argc as i64).str(" argv=");
    for i in 0..argc.min(64) {
        l.str(" ");
        unsafe { l.cstr(*argv.add(i as usize), 260) };
    }
    if argc > 64 {
        l.str(" ...(").dec((argc - 64) as i64).str(" more)");
    }
    drop(l);

    // Never returns. From here the process is a worker, not an invocation.
    serve::run(addr as *mut u8, envp)
}

/// Whether the host asked for a serving worker, i.e. whether it named both pipes.
///
/// `std::env` is fine here, unlike in [`handshake`]: this runs from the dispatch hook,
/// on the target's own thread, long after the loader lock was released.
fn serve_mode() -> bool {
    use buildozer_common::env as e;
    std::env::var_os(e::CMD_PIPE).is_some() && std::env::var_os(e::RES_PIPE).is_some()
}

/// `jmp qword [rip+0]; .quad target` — 14 bytes, clobbering no register.
fn jmp_absolute(target: usize) -> [u8; PATCH_LEN] {
    let mut p = [0u8; PATCH_LEN];
    p[0] = 0xFF;
    p[1] = 0x25; // jmp qword ptr [rip + disp32]
    // disp32 = 0: the operand sits immediately after this 6-byte instruction.
    p[6..14].copy_from_slice(&(target as u64).to_le_bytes());
    p
}

/// Overwrite executable bytes, then make the change visible to the instruction
/// stream.
///
/// `FlushInstructionCache` is architecturally a no-op on x64 (the caches are
/// coherent) but is the documented contract, and the one place a future non-x64
/// port would otherwise break silently.
unsafe fn write_code(at: *mut u8, bytes: &[u8]) -> bool {
    let mut old: PAGE_PROTECTION_FLAGS = 0;
    if unsafe { VirtualProtect(at as *mut c_void, bytes.len(), PAGE_EXECUTE_READWRITE, &mut old) }
        == 0
    {
        return false;
    }
    unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), at, bytes.len()) };

    let mut ignored: PAGE_PROTECTION_FLAGS = 0;
    unsafe { VirtualProtect(at as *mut c_void, bytes.len(), old, &mut ignored) };
    unsafe {
        FlushInstructionCache(GetCurrentProcess() as HANDLE, at as *const c_void, bytes.len())
    };
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn absolute_jump_encoding() {
        let p = jmp_absolute(0x7FF6_1234_5678);
        // FF 25 with disp32 = 0 reads the target from the 8 bytes that follow.
        assert_eq!(&p[..6], &[0xFF, 0x25, 0x00, 0x00, 0x00, 0x00]);
        assert_eq!(u64::from_le_bytes(p[6..14].try_into().unwrap()), 0x7FF6_1234_5678);
        assert_eq!(p.len(), PATCH_LEN, "the host reserves exactly this many bytes");
    }
}
