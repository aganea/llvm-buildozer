//! Worker side of the host<->worker pipe protocol.
//!
//! Two anonymous pipes, inherited at spawn, whose handle values arrive in the
//! environment ([`env::CMD_PIPE`] / [`env::RES_PIPE`]) because an inherited handle
//! keeps its numeric value in the child. Anonymous rather than named: there is no
//! rendezvous problem to solve — the host creates both ends before the child
//! exists — and no name means no namespace collision between concurrent builds and
//! nothing for another process to connect to.
//!
//! The framing and the message types are [`buildozer_common`]'s, so the two ends
//! cannot drift apart.
//!
//! # Why the writer is a global and the reader is not
//!
//! The serve loop owns the command reader: it is the only thing that ever reads.
//! But results have to be sendable from wherever a job died — an intercepted
//! `ExitProcess` on the tool's own thread, or an exception filter on a thread this
//! module has never heard of. So the writer lives here, behind a lock, with a
//! non-blocking variant for exactly those paths.

use std::fs::File;
use std::io;
use std::os::windows::io::FromRawHandle;
use std::sync::Mutex;

use buildozer_common::{env, wire, HostToWorker, WorkerToHost};

/// Where results go. `None` until [`open`] succeeds.
static WRITER: Mutex<Option<File>> = Mutex::new(None);

/// The command pipe, owned by the serve loop.
pub struct Commands(File);

impl Commands {
    /// Next command, or `None` when the host has closed the pipe.
    ///
    /// A clean end of stream is the host going away — during a build that means
    /// buildozer was killed — and the right response is to exit, not to error.
    pub fn recv(&mut self) -> io::Result<Option<HostToWorker>> {
        wire::recv(&mut self.0)
    }
}

/// Adopt the inherited pipes named in the environment.
///
/// `None` means this process was not launched as a serving worker.
pub fn open() -> Option<Commands> {
    let cmd = handle_from_env(env::CMD_PIPE)?;
    let res = handle_from_env(env::RES_PIPE)?;
    // Inherited, and so inheritable: a child a job starts with `bInheritHandles`
    // would otherwise hold the host's pipes open, and the host would not see this
    // worker's death as end-of-file while the child lived.
    for h in [cmd, res] {
        unsafe {
            windows_sys::Win32::Foundation::SetHandleInformation(
                h as _,
                windows_sys::Win32::Foundation::HANDLE_FLAG_INHERIT,
                0,
            )
        };
    }

    // SAFETY: both values name handles this process inherited at spawn, and each
    // is adopted exactly once — nothing else in the worker holds them.
    let commands = unsafe { File::from_raw_handle(cmd as *mut _) };
    let results = unsafe { File::from_raw_handle(res as *mut _) };

    *lock() = Some(results);
    Some(Commands(commands))
}

/// Send a message, blocking on the writer lock.
///
/// Returns false if there is no pipe or the write failed; there is nothing useful
/// to do about either from inside the worker, and the host observes both as the
/// worker going quiet.
pub fn send(msg: &WorkerToHost) -> bool {
    write_through(&mut lock(), msg)
}

/// [`send`], for a thread that is on its way to killing the process.
///
/// Will not block: a fatal path that stalls on a lock costs the host its result and
/// hangs the build, where giving up costs one message. In practice the lock is only
/// ever held for the microseconds of a single frame write.
pub fn send_without_blocking(msg: &WorkerToHost) -> bool {
    match WRITER.try_lock() {
        Ok(mut guard) => write_through(&mut guard, msg),
        Err(std::sync::TryLockError::Poisoned(e)) => write_through(&mut e.into_inner(), msg),
        Err(std::sync::TryLockError::WouldBlock) => {
            log!(s "the result pipe was busy on a fatal path - dropping the result");
            false
        }
    }
}

fn write_through(slot: &mut Option<File>, msg: &WorkerToHost) -> bool {
    match slot.as_mut() {
        Some(f) => match wire::send(f, msg) {
            Ok(()) => true,
            Err(_) => {
                log!(s "writing to the result pipe failed - the host may be gone");
                false
            }
        },
        None => false,
    }
}

fn lock() -> std::sync::MutexGuard<'static, Option<File>> {
    // A poisoned lock means a panic while holding it. The contents are a file
    // handle with no invariant to break, so recovering beats propagating a panic
    // into a C++ call stack.
    WRITER.lock().unwrap_or_else(|e| e.into_inner())
}

/// Read a handle value written by the host as decimal.
///
/// Decimal rather than hex only because that is what `format!("{}", handle as isize)`
/// produces on the other side; the value is opaque either way.
fn handle_from_env(name: &str) -> Option<isize> {
    let raw = std::env::var(name).ok()?;
    match raw.trim().parse::<i64>() {
        Ok(v) if v != 0 => Some(v as isize),
        _ => {
            log!(s "could not read a pipe handle from ", s name);
            None
        }
    }
}
