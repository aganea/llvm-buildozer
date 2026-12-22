//! The client side of `buildozer serve`'s protocol (see [`crate::serve`]).
//!
//! Three clients share it: the host (`buildozer run`, and the `status` and `stop`
//! requests of `serve` and `ninja`), the hook `buildozer ninja` loads into
//! `ninja.exe`, and the worker's own module for the processes a job starts. The hook
//! needs one thing `buildozer run` does not: to give up on a job that is running, when
//! ninja is interrupted. So a connection is opened for
//! overlapped I/O and every wait for a reply can also wait on a cancel event. A client
//! that cancels closes the connection, which is what the server takes as "kill the
//! worker".

use crate::serve::{Reply, Request, RunRequest, PROTOCOL_VERSION};
use crate::wire;
use serde::Serialize;
use std::cell::Cell;
use std::ffi::c_void;
use std::io::{self, Read, Write};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;

use windows_sys::Win32::Foundation::{
    GetLastError, LocalFree, ERROR_ACCESS_DENIED, ERROR_BROKEN_PIPE, ERROR_FILE_NOT_FOUND,
    ERROR_IO_PENDING, ERROR_PIPE_BUSY, GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE,
    WAIT_OBJECT_0,
};
use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_KERNEL_OBJECT};
use windows_sys::Win32::Security::{
    EqualSid, GetTokenInformation, TokenUser, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
    PSID, TOKEN_QUERY, TOKEN_USER,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, ReadFile, WriteFile, FILE_FLAG_OVERLAPPED, OPEN_EXISTING, SECURITY_IDENTIFICATION,
    SECURITY_SQOS_PRESENT,
};
use windows_sys::Win32::System::Environment::{FreeEnvironmentStringsW, GetEnvironmentStringsW};
use windows_sys::Win32::System::Pipes::WaitNamedPipeW;
use windows_sys::Win32::System::Threading::{
    CreateEventW, GetCurrentProcess, OpenProcessToken, WaitForMultipleObjects, INFINITE,
};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

/// One connection to the server: a pipe opened for overlapped I/O, used one request
/// at a time, and an event for its operations. Closed when dropped.
pub struct Connection {
    pipe: OwnedHandle,
    event: OwnedHandle,
}

/// Why [`Connection::recv`] returned without a message.
#[derive(Debug)]
pub enum RecvError {
    /// The cancel event was signalled first. The read was cancelled and has ended.
    Cancelled,
    Failed(io::Error),
}

/// Connect to the server, or `None` if nothing listens on `pipe`.
///
/// Refuses a pipe whose owner is not this user: anyone can create a pipe of a
/// given name first, and a request carries the whole environment.
///
/// The server refuses in its turn: its pipe admits its own user, at its own
/// integrity level or above (see `UserOnly` in the host's `serve`). A client it does
/// not admit gets access denied from the open itself, which is an error here and a
/// cold run for every client, like any other reason not to use the server.
pub fn connect(pipe: &str) -> Result<Option<Connection>, String> {
    let name = wide(pipe);
    for _ in 0..50 {
        // Reason: a plain open of a path we own; the handle is checked before use.
        let h = unsafe {
            CreateFileW(
                name.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                0,
                std::ptr::null(),
                OPEN_EXISTING,
                SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION | FILE_FLAG_OVERLAPPED,
                std::ptr::null_mut(),
            )
        };
        if h != INVALID_HANDLE_VALUE {
            // Reason: `h` is a handle this call just opened and nothing else owns.
            let pipe_handle = unsafe { OwnedHandle::from_raw_handle(h as _) };
            if !owned_by_me(h) {
                return Err(format!("{pipe} is not owned by this user; not sending it anything"));
            }
            let event = event().map_err(|e| format!("CreateEventW failed: {e}"))?;
            return Ok(Some(Connection { pipe: pipe_handle, event }));
        }
        match unsafe { GetLastError() } {
            ERROR_FILE_NOT_FOUND => return Ok(None),
            ERROR_PIPE_BUSY => {
                unsafe { WaitNamedPipeW(name.as_ptr(), 2000) };
            }
            ERROR_ACCESS_DENIED => {
                return Err(format!(
                    "{pipe} does not admit this process: its server runs as another user, or \
                     at a higher integrity level (elevated)"
                ))
            }
            e => return Err(format!("connecting to {pipe}: {}", io::Error::from_raw_os_error(e as i32))),
        }
    }
    Err(format!("{pipe} stayed busy"))
}

/// A manual-reset event, unsignalled, not inheritable.
fn event() -> io::Result<OwnedHandle> {
    // Reason: no name, no security attributes; the handle is checked.
    let h = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
    if h.is_null() {
        return Err(io::Error::last_os_error());
    }
    // Reason: a handle this call just created.
    Ok(unsafe { OwnedHandle::from_raw_handle(h as _) })
}

/// The current user's SID, in a buffer that owns it.
fn my_sid() -> Option<Vec<u8>> {
    let mut token: HANDLE = std::ptr::null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return None;
    }
    // Reason: the token handle OpenProcessToken just returned.
    let token = unsafe { OwnedHandle::from_raw_handle(token as _) };
    let mut buf = vec![0u8; 256];
    let mut len = 0u32;
    // Reason: the buffer's length is passed with it.
    let ok = unsafe {
        GetTokenInformation(token.as_raw_handle() as HANDLE, TokenUser, buf.as_mut_ptr() as *mut c_void, buf.len() as u32, &mut len)
    };
    (ok != 0).then_some(buf)
}

fn owned_by_me(h: HANDLE) -> bool {
    let Some(buf) = my_sid() else { return false };
    // Reason: `buf` holds a TOKEN_USER, as GetTokenInformation(TokenUser) wrote it.
    let me = unsafe { (*(buf.as_ptr() as *const TOKEN_USER)).User.Sid };
    let mut owner: PSID = std::ptr::null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // Reason: out-pointers to locals; `sd` is freed below.
    let rc = unsafe {
        GetSecurityInfo(
            h,
            SE_KERNEL_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut sd,
        )
    };
    if rc != 0 {
        return false;
    }
    let same = unsafe { EqualSid(owner, me) } != 0;
    unsafe { LocalFree(sd as _) };
    same
}

impl Connection {
    /// The pipe handle, for a caller that has to close the connection's I/O from
    /// another thread (it would `CancelIoEx` it).
    pub fn handle(&self) -> HANDLE {
        self.pipe.as_raw_handle() as HANDLE
    }

    /// One overlapped read or write, waited for; with `cancel`, also waits on that
    /// event and cancels the operation if it fires first (`cancelled` is then set).
    fn io(&self, read: bool, buf: *mut u8, len: usize, cancel: Option<HANDLE>, cancelled: &Cell<bool>) -> io::Result<usize> {
        let h = self.handle();
        // Reason: zeroed is the documented initial state of an OVERLAPPED.
        let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
        ov.hEvent = self.event.as_raw_handle() as HANDLE;
        // Reason: `buf` is valid for `len` bytes, and `ov` and `buf` outlive the
        // operation: every path below waits until it has ended.
        let ok = unsafe {
            match read {
                true => ReadFile(h, buf, len as u32, std::ptr::null_mut(), &mut ov),
                false => WriteFile(h, buf, len as u32, std::ptr::null_mut(), &mut ov),
            }
        };
        if ok == 0 {
            let e = unsafe { GetLastError() };
            if e != ERROR_IO_PENDING {
                return match e {
                    ERROR_BROKEN_PIPE if read => Ok(0),
                    _ => Err(io::Error::from_raw_os_error(e as i32)),
                };
            }
            if let Some(c) = cancel {
                let both = [ov.hEvent, c];
                // Reason: two valid handles, in an array that outlives the wait.
                let w = unsafe { WaitForMultipleObjects(2, both.as_ptr(), 0, INFINITE) };
                if w != WAIT_OBJECT_0 {
                    cancelled.set(true);
                    let mut n = 0u32;
                    // Reason: the operation must end before `ov` and `buf` go.
                    unsafe {
                        CancelIoEx(h, &ov);
                        GetOverlappedResult(h, &ov, &mut n, 1);
                    }
                    return Err(io::Error::other("cancelled"));
                }
            }
        }
        let mut n = 0u32;
        // Reason: `ov` is the operation's own; wait = TRUE returns once it has ended.
        if unsafe { GetOverlappedResult(h, &ov, &mut n, 1) } == 0 {
            let e = unsafe { GetLastError() };
            return match e {
                ERROR_BROKEN_PIPE if read => Ok(0),
                _ => Err(io::Error::from_raw_os_error(e as i32)),
            };
        }
        Ok(n as usize)
    }

    /// Send one message.
    pub fn send<T: Serialize>(&self, msg: &T) -> io::Result<()> {
        let mut w = Io { conn: self, cancel: None, cancelled: Cell::new(false) };
        wire::send(&mut w, msg)
    }

    /// Read one reply, `None` at a clean end of stream. With `cancel`, gives up as soon
    /// as that event is signalled.
    pub fn recv(&self, cancel: Option<HANDLE>) -> Result<Option<Reply>, RecvError> {
        let mut r = Io { conn: self, cancel, cancelled: Cell::new(false) };
        let got = wire::recv(&mut r);
        if r.cancelled.get() {
            return Err(RecvError::Cancelled);
        }
        got.map_err(RecvError::Failed)
    }
}

struct Io<'a> {
    conn: &'a Connection,
    cancel: Option<HANDLE>,
    cancelled: Cell<bool>,
}

impl Read for Io<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.conn.io(true, buf.as_mut_ptr(), buf.len(), self.cancel, &self.cancelled)
    }
}

impl Write for Io<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.conn.io(false, buf.as_ptr() as *mut u8, buf.len(), self.cancel, &self.cancelled)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// One request, one reply: `status` and `stop`.
pub fn ask(pipe: &str, req: &Request) -> Result<Reply, String> {
    let c = connect(pipe)?.ok_or_else(|| format!("no server is listening on {pipe}"))?;
    c.send(req).map_err(|e| format!("sending the request: {e}"))?;
    match c.recv(None) {
        Ok(Some(r)) => Ok(r),
        Ok(None) => Err("the server closed the connection".into()),
        Err(RecvError::Failed(e)) => Err(format!("reading the reply: {e}")),
        Err(RecvError::Cancelled) => Err("cancelled".into()),
    }
}

/// This process's environment block as `NAME=value` strings.
pub fn environment() -> Vec<String> {
    // Reason: the block is read up to its double NUL and freed once.
    let p = unsafe { GetEnvironmentStringsW() };
    let mut out = Vec::new();
    if p.is_null() {
        return out;
    }
    let mut at = 0usize;
    unsafe {
        loop {
            let mut n = 0usize;
            while *p.add(at + n) != 0 {
                n += 1;
            }
            if n == 0 {
                break;
            }
            out.push(String::from_utf16_lossy(std::slice::from_raw_parts(p.add(at), n)));
            at += n + 1;
        }
        FreeEnvironmentStringsW(p);
    }
    out
}

/// What became of a request to run warm.
#[derive(Debug)]
pub enum Warm {
    /// It ran warm and ended with this code.
    Exit { code: u32, outcome: String, ms: f64, worker: u32 },
    /// Nothing ran: run it yourself.
    Fallback(String),
    /// It was accepted and then the server went away: the job may have run in part,
    /// and it is too late to run it cold.
    Lost(String),
    /// The cancel event fired, and the connection was closed: the server kills the
    /// worker if it had started the job. `worker` is its pid if the job had been
    /// accepted.
    Cancelled { worker: Option<u32> },
}

/// Ask `pipe` to run `argv` with the given handles (values in this process).
pub fn run_warm(pipe: &str, program: &Path, argv: &[String], cwd: &Path, env: Vec<String>, stdio: [u64; 3]) -> Warm {
    let req = RunRequest {
        version: PROTOCOL_VERSION,
        program: program.to_string_lossy().into_owned(),
        argv: argv.to_vec(),
        cwd: cwd.to_string_lossy().into_owned(),
        env,
        stdin: stdio[0],
        stdout: stdio[1],
        stderr: stdio[2],
        command_line: None,
        job_only_env: Vec::new(),
        exit_event: false,
    };
    run_request(pipe, req, None, |_| {})
}

/// Send `req` to `pipe` and wait for the job, or for `cancel`. `accepted` is called
/// with the worker's pid when the server takes the job.
pub fn run_request(pipe: &str, req: RunRequest, cancel: Option<HANDLE>, accepted: impl FnOnce(u32)) -> Warm {
    let conn = match connect(pipe) {
        Ok(Some(c)) => c,
        Ok(None) => return Warm::Fallback(format!("no server on {pipe}")),
        Err(e) => return Warm::Fallback(e),
    };
    if let Err(e) = conn.send(&Request::Run(req)) {
        return Warm::Fallback(format!("sending the request: {e}"));
    }
    let worker = match conn.recv(cancel) {
        Ok(Some(Reply::Accepted { worker_pid, .. })) => worker_pid,
        Ok(Some(Reply::Fallback { reason })) => return Warm::Fallback(reason),
        Ok(Some(Reply::Error { message })) => return Warm::Fallback(format!("server error: {message}")),
        Ok(other) => return Warm::Fallback(format!("unexpected reply: {other:?}")),
        Err(RecvError::Cancelled) => return Warm::Cancelled { worker: None },
        Err(RecvError::Failed(e)) => return Warm::Fallback(format!("reading the reply: {e}")),
    };
    accepted(worker);
    match conn.recv(cancel) {
        Ok(Some(Reply::Exit { code, outcome, ms, .. })) => Warm::Exit { code, outcome, ms, worker },
        Ok(other) => Warm::Lost(format!("expected the job's exit, got {other:?}")),
        Err(RecvError::Cancelled) => Warm::Cancelled { worker: Some(worker) },
        Err(RecvError::Failed(e)) => Warm::Lost(format!("reading the job's exit: {e}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::System::Threading::SetEvent;

    #[test]
    fn the_environment_comes_back_as_name_value_strings() {
        std::env::set_var("BZ_CLIENT_TEST", "a=b");
        let env = environment();
        assert!(env.iter().any(|e| e == "BZ_CLIENT_TEST=a=b"), "{env:?}");
    }

    #[test]
    fn no_server_is_a_fallback_not_an_error() {
        let pipe = format!(r"\\.\pipe\bz-test-nobody-{}", std::process::id());
        assert!(connect(&pipe).unwrap().is_none());
        match run_warm(&pipe, Path::new(r"C:\x.exe"), &["x".into()], Path::new(r"C:\"), vec![], [0, 0, 0]) {
            Warm::Fallback(why) => assert!(why.contains("no server"), "{why}"),
            other => panic!("expected a fallback, got {other:?}"),
        }
    }

    /// A server that reads the request and never answers: the wait for the reply ends
    /// when the cancel event fires, and the server then sees the connection close.
    #[test]
    fn a_wait_for_a_reply_ends_when_the_cancel_event_fires() {
        use windows_sys::Win32::Storage::FileSystem::PIPE_ACCESS_DUPLEX;
        use windows_sys::Win32::System::Pipes::{ConnectNamedPipe, CreateNamedPipeW, PIPE_TYPE_BYTE, PIPE_WAIT};
        let name = format!(r"\\.\pipe\bz-test-cancel-{}", std::process::id());
        let wname = wide(&name);
        // Reason: a pipe this test creates and owns; the handle is checked.
        let server = unsafe {
            CreateNamedPipeW(wname.as_ptr(), PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_WAIT, 1, 4096, 4096, 0, std::ptr::null())
        };
        assert_ne!(server, INVALID_HANDLE_VALUE);
        let server = unsafe { OwnedHandle::from_raw_handle(server as _) };
        let sh = server.as_raw_handle() as usize;
        let reader = std::thread::spawn(move || {
            unsafe { ConnectNamedPipe(sh as HANDLE, std::ptr::null_mut()) };
            let mut f = unsafe { std::fs::File::from_raw_handle(sh as _) };
            let first: Option<Request> = wire::recv(&mut f).unwrap();
            // The client cancels: this read ends at end-of-stream, not with a message.
            let mut b = [0u8; 1];
            let n = f.read(&mut b).unwrap_or(0);
            std::mem::forget(f);
            (first.is_some(), n)
        });
        let cancel = event().unwrap();
        let ch = cancel.as_raw_handle() as usize;
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(200));
            unsafe { SetEvent(ch as HANDLE) };
        });
        let req = RunRequest {
            version: PROTOCOL_VERSION,
            program: r"C:\x.exe".into(),
            argv: vec!["x".into()],
            cwd: r"C:\".into(),
            env: vec![],
            stdin: 0,
            stdout: 0,
            stderr: 0,
            command_line: None,
            job_only_env: vec![],
            exit_event: false,
        };
        let t = std::time::Instant::now();
        match run_request(&name, req, Some(cancel.as_raw_handle() as HANDLE), |_| {}) {
            Warm::Cancelled { worker: None } => {}
            other => panic!("expected a cancellation before acceptance, got {other:?}"),
        }
        assert!(t.elapsed() < std::time::Duration::from_secs(5));
        let (got_request, n) = reader.join().unwrap();
        assert!(got_request, "the server read the request");
        assert_eq!(n, 0, "and then saw the connection close");
        drop(server);
    }
}
