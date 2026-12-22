//! One connection: a client's request, and its job.

use super::*;

/// A connected pipe instance, opened for overlapped I/O, used synchronously.
pub(super) struct Conn {
    pub(super) pipe: OwnedHandle,
    pub(super) event: OwnedHandle,
}

impl Conn {
    fn h(&self) -> HANDLE {
        self.pipe.as_raw_handle() as HANDLE
    }

    fn io(&self, read: bool, buf: *mut u8, len: usize) -> io::Result<usize> {
        let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
        ov.hEvent = self.event.as_raw_handle() as HANDLE;
        let mut n = 0u32;
        let ok = unsafe {
            match read {
                true => ReadFile(self.h(), buf, len as u32, &mut n, &mut ov),
                false => WriteFile(self.h(), buf, len as u32, &mut n, &mut ov),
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
            if unsafe { GetOverlappedResult(self.h(), &ov, &mut n, 1) } == 0 {
                let e = unsafe { GetLastError() };
                return match e {
                    ERROR_BROKEN_PIPE if read => Ok(0),
                    _ => Err(io::Error::from_raw_os_error(e as i32)),
                };
            }
        }
        Ok(n as usize)
    }

    fn reply(&self, r: &Reply) -> bool {
        let mut w = self;
        wire::send(&mut w, r).is_ok()
    }
}

impl Read for &Conn {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.io(true, buf.as_mut_ptr(), buf.len())
    }
}

impl Write for &Conn {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.io(false, buf.as_ptr() as *mut u8, buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Watches a connection while its job runs: a read of one byte that completes —
/// the client closed the pipe, died, or wrote — kills the worker.
///
/// The OVERLAPPED and the buffer are the kernel's while the read is pending, so on
/// every path they are dropped only after it has been seen to end.
struct Watch {
    ov: Box<OVERLAPPED>,
    buf: Box<[u8; 1]>,
    event: OwnedHandle,
    /// Null when no wait was registered.
    wait: HANDLE,
    ctx: *const WatchCtx,
    /// Whether `ReadFile` queued the read (pending, or already complete). Only
    /// such a read signals the event and updates the OVERLAPPED: one that failed at
    /// once leaves it marked pending for good, and waiting on it would never return.
    queued: bool,
}

struct WatchCtx {
    done: Mutex<bool>,
    fired: AtomicBool,
    process: OwnedHandle,
}

unsafe extern "system" fn watch_fired(ctx: *mut c_void, _timed_out: u8) {
    let ctx = unsafe { &*(ctx as *const WatchCtx) };
    let done = lock(&ctx.done);
    if !*done {
        ctx.fired.store(true, Ordering::SeqCst);
        unsafe { TerminateProcess(ctx.process.as_raw_handle() as HANDLE, 1) };
    }
}

impl Watch {
    /// Watch `conn` on behalf of the worker whose process is `process`.
    fn start(conn: &Conn, process: HANDLE) -> Result<Watch> {
        let event = event()?;
        let process = dup_local(process)?;
        let ctx = Arc::into_raw(Arc::new(WatchCtx {
            done: Mutex::new(false),
            fired: AtomicBool::new(false),
            process,
        }));
        let mut w = Watch {
            ov: Box::new(unsafe { std::mem::zeroed() }),
            buf: Box::new([0u8; 1]),
            event,
            wait: std::ptr::null_mut(),
            ctx,
            queued: true,
        };
        w.ov.hEvent = w.event.as_raw_handle() as HANDLE;
        // Queued, whether it completes now or later: the event is signalled when it
        // does. Failed at once: nothing will ever signal it, and the failure is the
        // answer — the client's end is already closed (ERROR_BROKEN_PIPE), so the
        // job is cancelled now, exactly as if the read had completed.
        let read = unsafe { ReadFile(conn.h(), w.buf.as_mut_ptr(), 1, std::ptr::null_mut(), &mut *w.ov) };
        if read == 0 && unsafe { GetLastError() } != ERROR_IO_PENDING {
            w.queued = false;
            unsafe { watch_fired(ctx as *mut c_void, 0) };
            return Ok(w);
        }
        let ok = unsafe {
            RegisterWaitForSingleObject(
                &mut w.wait,
                w.event.as_raw_handle() as HANDLE,
                Some(watch_fired),
                ctx as *const c_void,
                INFINITE,
                WT_EXECUTEONLYONCE,
            )
        };
        if ok == 0 {
            let err = io::Error::last_os_error();
            // Nothing watches the read, but it may still be pending: end it before
            // its OVERLAPPED and buffer go, and take back the context no callback
            // will now use.
            w.wait = std::ptr::null_mut();
            w.end_read(conn);
            drop(unsafe { Arc::from_raw(w.ctx) });
            bail!("RegisterWaitForSingleObject failed: {err}");
        }
        Ok(w)
    }

    /// Cancel the read if it was queued, and wait until it has ended. Cannot block
    /// for long: a queued read ends at once when cancelled, and one never queued
    /// is not waited for.
    fn end_read(&self, conn: &Conn) {
        if !self.queued {
            return;
        }
        unsafe { CancelIoEx(conn.h(), &*self.ov) };
        let mut n = 0u32;
        unsafe { GetOverlappedResult(conn.h(), &*self.ov, &mut n, 1) };
    }

    /// Stop watching; true if the watch had already killed the worker.
    fn stop(self, conn: &Conn) -> bool {
        let ctx = unsafe { &*self.ctx };
        *lock(&ctx.done) = true;
        if !self.wait.is_null() {
            // Blocks until a callback in progress has returned.
            unsafe { UnregisterWaitEx(self.wait, INVALID_HANDLE_VALUE) };
        }
        self.end_read(conn);
        let fired = ctx.fired.load(Ordering::SeqCst);
        drop(unsafe { Arc::from_raw(self.ctx) });
        fired
    }
}

/// The standard right to wait on an object.
const SYNCHRONIZE: u32 = 0x0010_0000;

/// The event a client asked for with [`RunRequest::exit_event`]: a
/// warm worker's stand-in for the process handle of a child it sent here, which the
/// tool waits on. It is signalled when this value is dropped, so on every path out
/// of [`run`], a panic included, and earlier by [`ExitSignal::signal`], right after
/// the `exit` reply is written: the tool that wakes finds the reply there.
///
/// Before the job is accepted the client does not know the handle, so dropping it
/// then also closes the client's copy.
struct ExitSignal {
    event: OwnedHandle,
    /// The handle value in the client process.
    remote: u64,
    /// The client process, opened for `PROCESS_DUP_HANDLE`.
    client: OwnedHandle,
    accepted: bool,
}

impl ExitSignal {
    /// Create the event and give the client a copy of it.
    fn new(client: &OwnedHandle) -> Result<ExitSignal> {
        let event = event()?;
        let client = dup_local(client.as_raw_handle() as HANDLE)?;
        let mut out: HANDLE = std::ptr::null_mut();
        // Reason: two valid handles; the client gets only the right to wait on it.
        let ok = unsafe {
            DuplicateHandle(
                GetCurrentProcess(),
                event.as_raw_handle() as HANDLE,
                client.as_raw_handle() as HANDLE,
                &mut out,
                SYNCHRONIZE,
                0,
                0,
            )
        };
        if ok == 0 {
            bail!("DuplicateHandle into the client failed: {}", io::Error::last_os_error());
        }
        Ok(ExitSignal { event, remote: out as u64, client, accepted: false })
    }

    fn signal(&self) {
        unsafe { SetEvent(self.event.as_raw_handle() as HANDLE) };
    }
}

impl Drop for ExitSignal {
    fn drop(&mut self) {
        if !self.accepted {
            // Reason: a handle this server put into the client, which never learned
            // its value; closing it there takes nothing from the client.
            unsafe {
                DuplicateHandle(
                    self.client.as_raw_handle() as HANDLE,
                    self.remote as HANDLE,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    0,
                    0,
                    DUPLICATE_CLOSE_SOURCE,
                )
            };
        }
        self.signal();
    }
}

pub(super) fn event() -> Result<OwnedHandle> {
    let h = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
    if h.is_null() {
        bail!("CreateEventW failed: {}", io::Error::last_os_error());
    }
    Ok(unsafe { OwnedHandle::from_raw_handle(h as _) })
}

fn dup_local(h: HANDLE) -> Result<OwnedHandle> {
    let me = unsafe { GetCurrentProcess() };
    let mut out: HANDLE = std::ptr::null_mut();
    if unsafe { DuplicateHandle(me, h, me, &mut out, 0, 0, DUPLICATE_SAME_ACCESS) } == 0 {
        bail!("DuplicateHandle failed: {}", io::Error::last_os_error());
    }
    Ok(unsafe { OwnedHandle::from_raw_handle(out as _) })
}

pub(super) fn handle_connection(server: &Server, conn: Conn) {
    let t_conn = qpc();
    server.connections.fetch_add(1, Ordering::SeqCst);
    let req: Request = match wire::recv(&mut &conn) {
        Ok(Some(r)) => r,
        Ok(None) => return,
        Err(e) => {
            conn.reply(&Reply::Error { message: format!("unreadable request: {e}") });
            return;
        }
    };
    match req {
        Request::Status => {
            conn.reply(&Reply::Status(server.status()));
        }
        Request::Stop => {
            conn.reply(&Reply::Stopping);
            server.log("stop requested");
            server.stop();
        }
        Request::Run(r) => run(server, &conn, r, t_conn),
    }
}

fn fallback(server: &Server, pool: Option<&Arc<Pool>>, conn: &Conn, reason: String) {
    server.fallbacks.fetch_add(1, Ordering::SeqCst);
    server.log(format!("fallback: {reason}"));
    match pool {
        Some(p) => count_reason(&p.fallbacks, &reason),
        None => count_reason(&server.fallback_reasons, &reason),
    }
    conn.reply(&Reply::Fallback { reason });
}

/// The environment a worker for this request is launched with: the request's,
/// less the variables the client says change per job (see
/// [`RunRequest::job_only_env`]).
fn launch_environment(env: &[String], job_only: &[String]) -> Vec<String> {
    env.iter()
        .filter(|e| {
            let name = match e.char_indices().skip(1).find(|&(_, c)| c == '=') {
                Some((at, _)) => &e[..at],
                None => e.as_str(),
            };
            !job_only.iter().any(|j| j.eq_ignore_ascii_case(name))
        })
        .cloned()
        .collect()
}

fn run(server: &Server, conn: &Conn, r: RunRequest, t_conn: i64) {
    let t_req = qpc();
    if r.version != PROTOCOL_VERSION {
        conn.reply(&Reply::Error {
            message: format!("protocol version {} is not {PROTOCOL_VERSION}", r.version),
        });
        return;
    }
    if server.stopping.load(Ordering::SeqCst) {
        return fallback(server, None, conn, "the server is stopping".into());
    }
    let program = PathBuf::from(&r.program);
    if !program.is_absolute() || !program.is_file() {
        return fallback(server, None, conn, format!("not an absolute path to a file: {}", r.program));
    }
    let launch_env = launch_environment(&r.env, &r.job_only_env);
    let pool = match server.pool_for(&program, &launch_env) {
        Ok(p) => p,
        Err(why) => return fallback(server, None, conn, why),
    };
    let dispatch = match server.decide(&pool) {
        Ok(d) => d,
        Err(Undecided::Refused(why)) | Err(Undecided::Unlisted(why)) => {
            return fallback(server, Some(&pool), conn, format!("not poolable: {why}"))
        }
        Err(Undecided::Busy(_)) => return fallback(server, Some(&pool), conn, BUSY.into()),
    };
    let t_pool = qpc();
    let (mut lease, mut w) = match server.acquire(&pool, &dispatch) {
        Ok(l) => l,
        Err(why) => {
            let why = match why.starts_with("busy") {
                true => BUSY.to_string(),
                false => why,
            };
            return fallback(server, Some(&pool), conn, why);
        }
    };
    let t_acq = qpc();

    // The client's handles, into the worker.
    let mut pid = 0u32;
    if unsafe { GetNamedPipeClientProcessId(conn.h(), &mut pid) } == 0 {
        server.release(lease, w, None);
        return fallback(server, Some(&pool), conn, "the client's process id is not available".into());
    }
    let client = unsafe { OpenProcess(PROCESS_DUP_HANDLE, 0, pid) };
    if client.is_null() {
        let err = io::Error::last_os_error();
        server.release(lease, w, None);
        return fallback(server, Some(&pool), conn, format!("the client process {pid} cannot be opened: {err}"));
    }
    let client = unsafe { OwnedHandle::from_raw_handle(client as _) };
    // Before anything is put into the worker: without the event there is no job.
    let mut exit_signal = match r.exit_event {
        false => None,
        true => match ExitSignal::new(&client) {
            Ok(s) => Some(s),
            Err(e) => {
                server.release(lease, w, None);
                return fallback(server, Some(&pool), conn, format!("no exit event for the client: {e:#}"));
            }
        },
    };
    let mut dups = [0u64; 3];
    for (i, v) in [r.stdin, r.stdout, r.stderr].into_iter().enumerate() {
        let mut out: HANDLE = std::ptr::null_mut();
        let ok = unsafe {
            DuplicateHandle(
                client.as_raw_handle() as HANDLE,
                v as HANDLE,
                w.process_handle(),
                &mut out,
                0,
                1, // inheritable, as a cold child's standard handles are
                DUPLICATE_SAME_ACCESS,
            )
        };
        if ok == 0 {
            let err = io::Error::last_os_error();
            for &d in &dups[..i] {
                unsafe {
                    DuplicateHandle(w.process_handle(), d as HANDLE, std::ptr::null_mut(), std::ptr::null_mut(), 0, 0, DUPLICATE_CLOSE_SOURCE)
                };
            }
            server.release(lease, w, None);
            return fallback(server, Some(&pool), conn, format!("handle {v:#x} of the client could not be duplicated: {err}"));
        }
        dups[i] = out as u64;
    }
    drop(client);
    let t_dup = qpc();

    let id = w.next_job_id();
    let job = JobRequest {
        id,
        argv: r.argv.clone(),
        cwd: PathBuf::from(&r.cwd),
        impersonate: Some(r.program.clone()),
        stdio: dups,
        env_block: r.env,
        command_line: r.command_line.clone(),
        job_only_env: r.job_only_env.clone(),
    };
    let started = Instant::now();
    if w.send(&HostToWorker::Run(job)).is_err() {
        server.discard(lease, w);
        return fallback(server, Some(&pool), conn, "the worker was gone before the job could be sent".into());
    }
    match w.recv() {
        Ok(Some(WorkerToHost::Started { id: got })) if got == id => {}
        Ok(Some(WorkerToHost::Refused { reason, .. })) => {
            server.release(lease, w, None);
            return fallback(server, Some(&pool), conn, format!("refused by the worker: {reason}"));
        }
        other => {
            server.discard(lease, w);
            return fallback(server, Some(&pool), conn, format!("the worker did not start the job: {other:?}"));
        }
    }
    let t_started = qpc();
    let worker_pid = w.pid;
    let watch = match Watch::start(conn, w.process_handle()) {
        Ok(watch) => Some(watch),
        Err(e) => {
            server.log(format!("cancellation is not watched for this job: {e:#}"));
            None
        }
    };
    let exit_event = exit_signal.as_mut().map(|s| {
        s.accepted = true;
        s.remote
    });
    let accepted = conn.reply(&Reply::Accepted { worker_pid, exit_event });
    let msg = w.recv();
    let t_done = qpc();
    let fired = watch.map(|watch| watch.stop(conn)).unwrap_or(false);
    if fired || !accepted {
        server.cancelled.fetch_add(1, Ordering::SeqCst);
        pool.cancelled.fetch_add(1, Ordering::SeqCst);
        server.log(format!("job {id} on worker {worker_pid} cancelled: the client went away"));
        server.discard(lease, w);
        return;
    }
    server.warm_jobs.fetch_add(1, Ordering::SeqCst);
    pool.jobs.fetch_add(1, Ordering::SeqCst);
    lease.jobs += 1;
    match msg {
        Ok(Some(WorkerToHost::Done(result))) => {
            let (code, outcome) = exit_code_of(&result);
            let ms = started.elapsed().as_secs_f64() * 1e3;
            let timing = server.opts.timing.then(|| JobTiming {
                freq: qpc_freq(),
                conn: t_conn,
                req: t_req,
                pool: t_pool,
                acq: t_acq,
                how: lease.how.into(),
                idle_since: lease.idle_since,
                prev_reset_ms: lease.prev_reset_ms,
                jobs_before: lease.jobs - 1,
                dup: t_dup,
                started: t_started,
                done: t_done,
                worker: result.qpc,
            });
            conn.reply(&Reply::Exit { code, outcome: outcome.into(), ms, timing });
            // After the reply: the client wakes on the event and reads it. The pipe's
            // buffer (64 KB, `create_instance`) takes the reply without a reader.
            if let Some(s) = &exit_signal {
                s.signal();
            }
            server.note_children(&r.program, &result.children);
            match outcome {
                "returned" => &pool.returned,
                "exited" => &pool.exited,
                _ => &pool.crashed,
            }
            .fetch_add(1, Ordering::SeqCst);
            if matches!(result.outcome, buildozer_common::JobOutcome::Exited { survived: true, .. }) {
                pool.survived.fetch_add(1, Ordering::SeqCst);
            }
            {
                let mut v = lock(&pool.ms);
                if v.len() < 4_000_000 {
                    v.push(ms as f32);
                }
            }
            if result.outcome.retires() {
                server.release(lease, w, Some(format!("the job {outcome}")));
                return;
            }
            match w.recv() {
                Ok(Some(WorkerToHost::Reset(rr))) => {
                    lease.reset_ms = rr.reset.as_ref().map_or(0.0, |r| r.reset_ms);
                    {
                        let mut r = lock(&server.resets);
                        r.0 += 1;
                        r.1 += lease.reset_ms;
                    }
                    if let Some(stats) = &rr.reset {
                        lock(&pool.resets).add(stats);
                        lock(&server.reset_phases).add(stats);
                    }
                    server.release(lease, w, rr.retire)
                }
                other => {
                    server.log(format!("no reset report from worker {worker_pid}: {other:?}"));
                    server.discard(lease, w);
                }
            }
        }
        other => {
            // Not observed: containment reports every exit and crash. The worker's
            // own exit code is the best available answer.
            let code = w.retire() as u32;
            lease.pool.retirements.fetch_add(1, Ordering::SeqCst);
            server.unreserve(&lease.pool);
            server.log(format!("job {id} lost: {other:?}"));
            pool.lost.fetch_add(1, Ordering::SeqCst);
            conn.reply(&Reply::Exit { code, outcome: "lost".into(), ms: started.elapsed().as_secs_f64() * 1e3, timing: None });
            drop(exit_signal);
            server.replace(&pool);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn launch_environment_leaves_out_job_only_variables() {
        let env: Vec<String> = ["=C:=C:\\x", "PATH=a", "lit_current_testcase=s :: t", "X=1=2"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let got = launch_environment(&env, &["LIT_CURRENT_TESTCASE".to_string()]);
        assert_eq!(got, ["=C:=C:\\x", "PATH=a", "X=1=2"]);
        assert_eq!(launch_environment(&env, &[]), env);
    }

    /// The server's end of a connected pipe as a [`Conn`], and the client's end.
    fn connected_pipe() -> (Conn, std::fs::File) {
        static N: AtomicUsize = AtomicUsize::new(0);
        let name = format!(
            r"\\.\pipe\buildozer-test-watch-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        );
        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: std::ptr::null_mut(),
            bInheritHandle: 0,
        };
        let pipe = create_instance(&wide(&name), true, &sa).unwrap();
        let client = std::fs::OpenOptions::new().read(true).write(true).open(&name).unwrap();
        (Conn { pipe, event: event().unwrap() }, client)
    }

    /// This process, by a handle that can wait on it but not terminate it: a watch
    /// that fires tries to kill it and is refused, which is all a test can let it do.
    fn unkillable_self() -> OwnedHandle {
        let h = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, GetCurrentProcessId()) };
        assert!(!h.is_null());
        unsafe { OwnedHandle::from_raw_handle(h as _) }
    }

    /// Start a watch, let `during` act on it and on the client's end (`None` once
    /// closed), stop it; what `stop` said, or `None` if the whole did not finish in
    /// 10 s. The client's end stays open until `stop` has returned unless `during`
    /// takes it: closing it is a cancellation, and one racing `stop` would make the
    /// outcome a matter of timing.
    fn watch_and_stop(
        client_gone_before: bool,
        during: impl FnOnce(&Watch, &mut Option<std::fs::File>) + Send + 'static,
    ) -> Option<bool> {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let (conn, client) = connected_pipe();
            let process = unkillable_self();
            let mut client = Some(client);
            if client_gone_before {
                client = None;
            }
            let watch = Watch::start(&conn, process.as_raw_handle() as HANDLE).unwrap();
            during(&watch, &mut client);
            let fired = watch.stop(&conn);
            drop(client);
            let _ = tx.send(fired);
        });
        rx.recv_timeout(Duration::from_secs(10)).ok()
    }

    #[test]
    fn a_client_already_gone_cancels_the_job_and_stopping_does_not_hang() {
        // The read fails at once with ERROR_BROKEN_PIPE: nothing will signal its
        // event, and waiting for it was a hang that lost a pool slot for good.
        assert_eq!(watch_and_stop(true, |_, _| {}), Some(true));
    }

    #[test]
    fn a_client_that_stays_cancels_nothing() {
        assert_eq!(watch_and_stop(false, |_, _| {}), Some(false));
    }

    #[test]
    fn a_client_that_goes_during_the_job_cancels_it() {
        let fired = watch_and_stop(false, |watch, client| {
            assert!(client.take().is_some());
            let ctx = unsafe { &*watch.ctx };
            let t = Instant::now();
            while !ctx.fired.load(Ordering::SeqCst) && t.elapsed() < Duration::from_secs(5) {
                std::thread::sleep(Duration::from_millis(5));
            }
        });
        assert_eq!(fired, Some(true));
    }
}
