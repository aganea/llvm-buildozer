//! Redirecting an imported function, by name, in the main image's import table.
//!
//! This is the interception primitive the worker's hooks share. Containment needs
//! `ExitProcess` / `TerminateProcess`, and the reset closes the handles a job left
//! open through `CreateFileW`, `DuplicateHandle` and `CloseHandle`
//! ([`crate::handles`]). All of them are real KERNEL32 imports of the shipped
//! images, so all of them are reachable this way.
//!
//! The walk and the patch itself live in `buildozer_common::iat`, shared with the
//! hook `buildozer ninja` loads into `ninja.exe`; that module says why the IAT rather
//! than the function, why every slot or none, and why a delay-loaded import is
//! refused. What stays here is the bootstrap's side: one log line per hook.
//!
//! # What is not covered
//!
//! An import is only in the IAT if the module actually imports it. `exit` and
//! `_exit` are **not** — the toolchain links the CRT statically, so those are
//! internal calls with no relocation to rewrite. That is not a gap: both end at
//! `ExitProcess` or `TerminateProcess`, which are imported, so the interception
//! simply happens one frame further down. (`llvm::sys::Process::ExitNoCleanup` is
//! literally `TerminateProcess(GetCurrentProcess(), rc)`.) `exit` is also patched at
//! its first instruction, without the IAT, by [`crate::exits`].

use core::ffi::c_void;

use buildozer_common::iat::{self as shared, HookError};

use crate::image;
use crate::log::Line;

/// Point every import of `name` in the main image at `replacement`, returning the
/// address the first of them used to hold.
///
/// The returned pointer is the real API — call it to pass a request through, which
/// every hook here does for anything it does not want to intercept. `None` means the
/// import was not found, is delay-loaded, or has a slot that could not be made
/// writable, and then **no** slot is left redirected. Every failure is logged, and
/// the caller's job is to keep working without the hook rather than to fail the
/// worker. A caller for whom "not imported" and "could not be hooked" differ asks
/// [`is_imported`].
///
/// # Safety
///
/// `replacement` must be callable with the exact ABI and signature of the API
/// being replaced. Nothing here can check that, and a mismatch corrupts the stack
/// of code that has no idea it was redirected.
pub unsafe fn hook(name: &[u8], replacement: *const c_void) -> Option<*const c_void> {
    unsafe { hook_keeping(name, replacement) }.map(|h| h.previous[0])
}

/// [`hook`], returning what [`unhook`] needs to put every slot back.
///
/// # Safety
///
/// As for [`hook`].
pub unsafe fn hook_keeping(name: &[u8], replacement: *const c_void) -> Option<shared::Hooked> {
    match unsafe { shared::hook_in(image::base(), name, replacement) } {
        Ok(h) => {
            let mut l = Line::new();
            l.str("hooked ").bytes(name).str(": ").hex(h.previous[0] as u64);
            l.str(" -> ").hex(replacement as u64);
            if h.slots > 1 {
                l.str(" (").dec(h.slots as i64).str(" slots)");
            }
            Some(h)
        }
        Err(HookError::NotFound) => {
            let mut l = Line::new();
            l.str("import not found: ").bytes(name).str(" - not hooking it");
            None
        }
        Err(HookError::Refused(why)) => {
            let mut l = Line::new();
            l.str("cannot hook ").bytes(name).str(": ").str(why);
            None
        }
        Err(HookError::NotWritable) => {
            let mut l = Line::new();
            l.str("VirtualProtect on the IAT slot for ").bytes(name);
            l.str(" failed - not hooking it");
            None
        }
    }
}

/// Put back every slot [`hook_keeping`] redirected for `name`; false if they were not
/// all the ones it found.
///
/// # Safety
///
/// `hooked` must be what [`hook_keeping`] returned for `name`.
pub unsafe fn unhook(name: &[u8], hooked: &shared::Hooked) -> bool {
    let ok = unsafe { shared::restore_in(image::base(), name, hooked) };
    let mut l = Line::new();
    l.str(if ok { "unhooked " } else { "could not unhook every slot of " }).bytes(name);
    ok
}

/// Whether the main image imports `name` by name, from any module, delay-loaded
/// ones included. `None` when that could not be established; see
/// `buildozer_common::iat::is_imported_in`. Logs nothing, so it can be asked about
/// many names.
pub fn is_imported(name: &[u8]) -> Option<bool> {
    unsafe { shared::is_imported_in(image::base(), name) }
}

/// How many slots of the main image import `name` by name, from any module: those of
/// the import directory, and one more if it is delay-loaded as well.
///
/// [`hook`] redirects all of them or none, so its `Some` already says every call is
/// seen; this is for a caller that has to tell "not imported at all" from the rest
/// (the thread-pool emulation does). `None` when the directory could not be read in
/// full, as for [`is_imported`].
pub fn import_count(name: &[u8]) -> Option<usize> {
    unsafe { shared::import_count_in(image::base(), name) }
}
