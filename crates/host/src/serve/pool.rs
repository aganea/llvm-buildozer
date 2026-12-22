//! The pools, and whether an image can be served.

use super::*;

pub(super) enum Verdict {
    Unknown,
    /// The image passed its file checks (allocator, `main`) but its first worker
    /// could not be launched yet: no room. Still undecided, but a retry only has
    /// that worker left to launch, and reads no file.
    Launchable(Dispatch),
    Refused(String),
    /// Refused because of where the image is, which can change: see
    /// [`private_heap_vouched`]. Each request looks at its folder again, and the first
    /// that finds it vouched for runs the file checks.
    Unlisted(String),
    Poolable(Dispatch),
}

/// A verdict as [`PoolStatus::refused`] carries it: `None` undecided, the reason
/// when refused, empty when poolable.
pub(super) fn verdict_text(v: &Verdict) -> Option<String> {
    match v {
        Verdict::Unknown | Verdict::Launchable(_) => None,
        Verdict::Refused(w) | Verdict::Unlisted(w) => Some(w.clone()),
        Verdict::Poolable(_) => Some(String::new()),
    }
}

/// Why a request's image is not (yet) known to be poolable.
pub(super) enum Undecided {
    /// A property of the image (allocator, no `main`, no streamed
    /// jobs, a first worker that did not arm): remembered for good.
    Refused(String),
    /// Not vouched for a private heap ([`private_heap_vouched`]): this request, and
    /// every later one until its folder or the server's list says otherwise.
    Unlisted(String),
    /// Every pool at its cap with nothing idle to evict, so the worker that would
    /// decide could not be launched: this request only. Carries the dispatch the
    /// file checks found, which is all they have to say and is kept.
    Busy(Box<Dispatch>),
}

/// The fallback reason for a request that found no room for a worker, whether its
/// pool was being decided or already serving.
pub(super) const BUSY: &str = "busy: the pool is at its cap with nothing idle";

/// Record what a check found: a refusal or a dispatch for good, and for a first
/// worker that could not be launched, only what the file checks established.
fn settle(verdict: &mut Verdict, decided: &Result<Dispatch, Undecided>) {
    *verdict = match decided {
        Ok(d) => Verdict::Poolable(d.clone()),
        Err(Undecided::Refused(why)) => Verdict::Refused(why.clone()),
        Err(Undecided::Unlisted(why)) => Verdict::Unlisted(why.clone()),
        Err(Undecided::Busy(d)) => Verdict::Launchable((**d).clone()),
    };
}

pub(super) struct Idle {
    pub(super) worker: Serving,
    since: Instant,
    pub(super) jobs: u64,
    /// `since` on the clock [`JobTiming`] uses.
    since_qpc: i64,
    /// The reset after this worker's last job, ms; 0 for a new worker.
    reset_ms: f64,
}

impl Idle {
    fn new(worker: Serving, jobs: u64, reset_ms: f64) -> Idle {
        Idle { worker, since: Instant::now(), jobs, since_qpc: qpc(), reset_ms }
    }
}

pub(super) struct Pool {
    pub(super) image: PathBuf,
    /// The environment its workers are launched with: that of the request which
    /// created the pool. Requests with another environment get another pool.
    env: Vec<String>,
    pub(super) verdict: Mutex<Verdict>,
    pub(super) idle: Mutex<Vec<Idle>>,
    /// Signalled, with `idle` held, when a background launch ends either way.
    ready: Condvar,
    /// Background launches still running (replacements for retired workers).
    pending: AtomicUsize,
    /// Of those, the ones no waiting request has claimed. Changed with `idle` held.
    unclaimed: AtomicUsize,
    pub(super) live: AtomicUsize,
    pub(super) jobs: AtomicU64,
    pub(super) launches: AtomicU64,
    pub(super) launch_us: AtomicU64,
    pub(super) retirements: AtomicU64,
    pub(super) busy: AtomicU64,
    pub(super) replacements: AtomicU64,
    pub(super) waited: AtomicU64,
    pub(super) returned: AtomicU64,
    pub(super) exited: AtomicU64,
    /// Of `exited`, the jobs whose worker came back to its serve loop and was kept.
    pub(super) survived: AtomicU64,
    pub(super) crashed: AtomicU64,
    pub(super) lost: AtomicU64,
    pub(super) cancelled: AtomicU64,
    pub(super) fallbacks: Mutex<HashMap<String, u64>>,
    /// Client-observed time of each warm job (request sent to exit reply), ms.
    pub(super) ms: Mutex<Vec<f32>>,
    /// Its workers' resets, by phase.
    pub(super) resets: Mutex<ResetTotals>,
}

impl Pool {
    pub(super) fn new(image: PathBuf, env: Vec<String>) -> Pool {
        Pool {
            image,
            env,
            verdict: Mutex::new(Verdict::Unknown),
            idle: Mutex::new(Vec::new()),
            ready: Condvar::new(),
            pending: AtomicUsize::new(0),
            unclaimed: AtomicUsize::new(0),
            live: AtomicUsize::new(0),
            jobs: AtomicU64::new(0),
            launches: AtomicU64::new(0),
            launch_us: AtomicU64::new(0),
            retirements: AtomicU64::new(0),
            busy: AtomicU64::new(0),
            replacements: AtomicU64::new(0),
            waited: AtomicU64::new(0),
            returned: AtomicU64::new(0),
            exited: AtomicU64::new(0),
            survived: AtomicU64::new(0),
            crashed: AtomicU64::new(0),
            lost: AtomicU64::new(0),
            cancelled: AtomicU64::new(0),
            fallbacks: Mutex::new(HashMap::new()),
            ms: Mutex::new(Vec::new()),
            resets: Mutex::new(ResetTotals::default()),
        }
    }
}

/// How long a request's program path is trusted to name the same file. Resolving
/// it (`canonicalize`, then the size and time) opens the file twice. Under a lit
/// run at -j32, finding the pool that way took 2.0 ms per job in check-llvm (mean;
/// 0.3 ms on a quiet machine). A tool rebuilt during this window is still served
/// by its old pool. That is no change in practice: a
/// live worker holds its image open, so the rebuild fails while the pool lives.
pub(super) const RECENT_POOL_TTL: Duration = Duration::from_secs(1);

/// Pools by the request's own program path and environment, for
/// [`RECENT_POOL_TTL`].
pub(super) struct RecentPools {
    ttl: Duration,
    map: Mutex<HashMap<String, (Instant, Arc<Pool>)>>,
}

impl RecentPools {
    pub(super) fn new(ttl: Duration) -> RecentPools {
        RecentPools { ttl, map: Mutex::new(HashMap::new()) }
    }

    fn get(&self, key: &str) -> Option<Arc<Pool>> {
        let map = lock(&self.map);
        match map.get(key) {
            Some((at, pool)) if at.elapsed() < self.ttl => Some(pool.clone()),
            _ => None,
        }
    }

    fn put(&self, key: String, pool: Arc<Pool>) {
        let mut map = lock(&self.map);
        // Entries are few (one per program spelling and environment); drop the
        // stale ones now and then rather than letting a long server keep them.
        if map.len() >= 4096 {
            let ttl = self.ttl;
            map.retain(|_, (at, _)| at.elapsed() < ttl);
        }
        map.insert(key, (Instant::now(), pool));
    }
}

/// A worker checked out of its pool for one job: where it goes back to.
pub(super) struct Lease {
    pub(super) pool: Arc<Pool>,
    pub(super) jobs: u64,
    /// How the worker was had, when it went idle, and its last reset (for
    /// [`JobTiming`]).
    pub(super) how: &'static str,
    pub(super) idle_since: i64,
    pub(super) prev_reset_ms: f64,
    /// The reset after this job, once the worker has reported it.
    pub(super) reset_ms: f64,
}

impl Lease {
    fn new(pool: &Arc<Pool>, how: &'static str, idle: Option<&Idle>) -> Lease {
        Lease {
            pool: pool.clone(),
            jobs: idle.map_or(0, |i| i.jobs),
            how,
            idle_since: idle.map_or(0, |i| i.since_qpc),
            prev_reset_ms: idle.map_or(0.0, |i| i.reset_ms),
            reset_ms: 0.0,
        }
    }
}

impl Server {
    /// The pool for the executable `program` resolves to, launched with `env`.
    ///
    /// The environment is part of the key because the reset cannot undo what a
    /// static constructor read from it before the snapshot (GoogleTest's flags,
    /// `LLVM_OVERRIDE_PRODUCER`): a worker is only right for jobs whose
    /// environment is the one it was launched with. A lit run sends the same
    /// environment for almost every command, so this costs a pool per
    /// `env NAME=value` variant, not a pool per test.
    pub(super) fn pool_for(&self, program: &Path, env: &[String]) -> Result<Arc<Pool>, String> {
        let asked = format!("{}|{}", program.display(), env.join("\0"));
        if let Some(pool) = self.recent.get(&asked) {
            return Ok(pool);
        }
        let pool = self.pool_by_file(program, env)?;
        self.recent.put(asked, pool.clone());
        Ok(pool)
    }

    /// [`Server::pool_for`] without the cache: resolves the file and reads its size
    /// and time.
    fn pool_by_file(&self, program: &Path, env: &[String]) -> Result<Arc<Pool>, String> {
        let canon = std::fs::canonicalize(program)
            .map_err(|e| format!("{} cannot be resolved: {e}", program.display()))?;
        let meta = std::fs::metadata(&canon).map_err(|e| format!("{}: {e}", canon.display()))?;
        let key = format!(
            "{}|{}|{:?}|{}",
            canon.display().to_string().to_ascii_lowercase(),
            meta.len(),
            meta.modified().ok(),
            env.join("\0")
        );
        let mut pools = lock(&self.pools);
        let pool = pools
            .entry(key)
            .or_insert_with(|| Arc::new(Pool::new(plain(&canon), env.to_vec())))
            .clone();
        Ok(pool)
    }

    /// Decide once whether `pool`'s image can be served, launching its first worker.
    ///
    /// Only a property of the image is remembered. With no room to launch the
    /// worker that would decide, the verdict stays undecided and the next request
    /// tries again — from the launch: the file checks are not repeated, since they
    /// read and hash the whole image under this lock, while the server is full.
    pub(super) fn decide(&self, pool: &Arc<Pool>) -> Result<Dispatch, Undecided> {
        let mut verdict = lock(&pool.verdict);
        let decided = match &*verdict {
            Verdict::Refused(why) => return Err(Undecided::Refused(why.clone())),
            Verdict::Poolable(d) => return Ok(d.clone()),
            Verdict::Launchable(d) => self.first_worker(pool, d.clone()),
            Verdict::Unlisted(why) => match private_heap_vouched(&pool.image, listed_images().as_deref()) {
                Err(_) => return Err(Undecided::Unlisted(why.clone())),
                Ok(()) => self.inspect(pool),
            },
            Verdict::Unknown => self.inspect(pool),
        };
        settle(&mut verdict, &decided);
        match &decided {
            Ok(_) => self.log(format!("pool {} is poolable", pool.image.display())),
            Err(Undecided::Refused(why)) | Err(Undecided::Unlisted(why)) => {
                self.log(format!("pool {} refused: {why}", pool.image.display()))
            }
            Err(Undecided::Busy(_)) => self.log(format!(
                "pool {} not decided yet: no room to launch its first worker",
                pool.image.display()
            )),
        }
        decided
    }

    /// The file checks, then the first worker.
    fn inspect(&self, pool: &Arc<Pool>) -> Result<Dispatch, Undecided> {
        let image = &pool.image;
        let img = crate::image::pe::Image::open(image).map_err(|e| Undecided::Refused(format!("{e:#}")))?;
        let imports = img
            .imports()
            .map_err(|e| Undecided::Refused(format!("reading the import table: {e:#}")))?;
        if let Some(why) = crate::image::pe::allocator_not_covered(&imports, img.is_signed()) {
            return Err(Undecided::Refused(why));
        } else if imports.iter().any(|i| buildozer_common::heapapi::allocates_from_the_process_heap(&i.name)) {
            private_heap_vouched(image, listed_images().as_deref()).map_err(Undecided::Unlisted)?;
        }
        drop(img);
        let dispatch = detect::resolve(image)
            .map_err(|e| Undecided::Refused(format!("main was not found: {e:#}")))?;
        match (&dispatch.exit, &dispatch.exit_why) {
            (Some(e), _) => self.log(format!("{}: exit() at RVA 0x{:08X}", image.display(), e.exit)),
            (None, why) => self.log(format!(
                "{}: exit() not located ({}): a job calling it retires its worker",
                image.display(),
                why.as_deref().unwrap_or("?")
            )),
        }
        self.first_worker(pool, dispatch)
    }

    /// The last check: the first worker has to come up on `main`, able to
    /// run streamed jobs, with a snapshot armed. No room to launch it says nothing
    /// about the image: busy, counted as `acquire` counts it.
    fn first_worker(&self, pool: &Arc<Pool>, dispatch: Dispatch) -> Result<Dispatch, Undecided> {
        let reserve = self.reserve(pool);
        if !reserve {
            pool.busy.fetch_add(1, Ordering::SeqCst);
            return Err(Undecided::Busy(Box::new(dispatch)));
        }
        match self.launch(pool, &dispatch) {
            Ok(w) => {
                lock(&pool.idle).push(Idle::new(w, 0, 0.0));
                Ok(dispatch)
            }
            Err(e) => {
                self.unreserve(pool);
                Err(Undecided::Refused(e))
            }
        }
    }

    /// Count a worker against both caps, evicting an idle one elsewhere if that is
    /// what makes room. False when there is no room.
    fn reserve(&self, pool: &Arc<Pool>) -> bool {
        let _g = lock(&self.capacity);
        if pool.live.load(Ordering::SeqCst) >= self.opts.per_pool_cap {
            return false;
        }
        if self.total_live.load(Ordering::SeqCst) >= self.opts.total_cap && !self.evict_one() {
            return false;
        }
        pool.live.fetch_add(1, Ordering::SeqCst);
        let total = self.total_live.fetch_add(1, Ordering::SeqCst) + 1;
        self.peak_live.fetch_max(total, Ordering::SeqCst);
        true
    }

    pub(super) fn unreserve(&self, pool: &Arc<Pool>) {
        pool.live.fetch_sub(1, Ordering::SeqCst);
        self.total_live.fetch_sub(1, Ordering::SeqCst);
    }

    /// Shut down the longest-idle worker of any pool. Called with `capacity` held.
    fn evict_one(&self) -> bool {
        let pools: Vec<Arc<Pool>> = lock(&self.pools).values().cloned().collect();
        let mut oldest: Option<(Instant, Arc<Pool>)> = None;
        for p in pools {
            if let Some(i) = lock(&p.idle).first() {
                if oldest.as_ref().is_none_or(|(t, _)| i.since < *t) {
                    oldest = Some((i.since, p.clone()));
                }
            }
        }
        let Some((_, p)) = oldest else { return false };
        let victim = {
            let mut idle = lock(&p.idle);
            if idle.is_empty() {
                return false;
            }
            idle.remove(0)
        };
        p.live.fetch_sub(1, Ordering::SeqCst);
        self.total_live.fetch_sub(1, Ordering::SeqCst);
        self.evictions.fetch_add(1, Ordering::SeqCst);
        std::thread::spawn(move || {
            let _ = victim.worker.shutdown();
        });
        true
    }

    fn launch(&self, pool: &Arc<Pool>, dispatch: &Dispatch) -> Result<Serving, String> {
        let t = Instant::now();
        let args = [SERVE_MARKER.to_string()];
        // The server's own switch reaches its workers whatever environment the pool
        // was created with: the first client's, which under lit does not carry it.
        let mut switches: Vec<(String, String)> = [buildozer_common::env::PRIVATE_HEAP]
            .iter()
            .filter_map(|k| std::env::var(k).ok().map(|v| (k.to_string(), v)))
            .collect();
        // Where the worker sends the processes its jobs start (the bootstrap's
        // `children`), unless this server runs them cold.
        if !children_cold() {
            switches.push((buildozer_common::env::CHILD_PIPE.to_string(), self.opts.pipe.clone()));
        }
        let spawn = Spawn {
            image: &pool.image,
            dll: &self.opts.dll,
            args: &args,
            // Where a worker waits between jobs: the image's own directory, which it
            // holds open anyway, rather than the server's, which may be a test tree.
            cwd: pool.image.parent(),
            env: &switches,
            base_env: Some(&pool.env),
            dispatch,
            forward_output: self.opts.verbose,
        };
        // Into the server's job while still suspended, so that a server killed in
        // the middle of this launch takes the worker with it.
        let job = self.job_object.as_raw_handle() as HANDLE;
        let mut w = worker::start_serving_streamed(&spawn, job).map_err(|e| format!("{e:#}"))?;
        if !w.stdio.ok {
            let why = format!("the worker cannot run streamed jobs: {}", w.stdio.why);
            let _ = w.shutdown();
            return Err(why);
        }
        match w.snapshot() {
            Ok(info) if info.armed => {}
            Ok(info) => {
                let _ = w.shutdown();
                return Err(format!("the worker's snapshot was not armed: {}", info.note));
            }
            Err(e) => return Err(format!("{e:#}")),
        }
        pool.launches.fetch_add(1, Ordering::SeqCst);
        pool.launch_us.fetch_add(t.elapsed().as_micros() as u64, Ordering::SeqCst);
        self.log(format!(
            "launched worker {} for {} in {:.1} ms",
            w.pid,
            pool.image.display(),
            t.elapsed().as_secs_f64() * 1e3
        ));
        Ok(w)
    }

    /// An idle worker, or a new one if the caps allow, or why not.
    ///
    /// With nothing idle but a replacement already launching, the request claims
    /// that launch and waits for it, which is never slower than starting another:
    /// the replacement began earlier. A claim lost to another request (which took
    /// the worker from `idle` first) ends in a launch of its own.
    pub(super) fn acquire(&self, pool: &Arc<Pool>, dispatch: &Dispatch) -> Result<(Lease, Serving), String> {
        {
            let mut idle = lock(&pool.idle);
            let mut claimed = false;
            let deadline = Instant::now() + Duration::from_secs(30);
            loop {
                match idle.pop() {
                    Some(i) if i.worker.has_exited() => {
                        self.unreserve(pool);
                        pool.retirements.fetch_add(1, Ordering::SeqCst);
                        continue;
                    }
                    Some(i) => {
                        if claimed {
                            pool.waited.fetch_add(1, Ordering::SeqCst);
                        }
                        // The last idle worker of a pool whose jobs exit: start a spare
                        // now, so that the next request finds one even if this job
                        // retires its worker. Pools whose jobs all return never pay.
                        let retiring_exits =
                            pool.exited.load(Ordering::SeqCst) - pool.survived.load(Ordering::SeqCst).min(pool.exited.load(Ordering::SeqCst));
                        let spare = idle.is_empty()
                            && pool.pending.load(Ordering::SeqCst) == 0
                            && retiring_exits + pool.crashed.load(Ordering::SeqCst) > 0;
                        drop(idle);
                        if spare {
                            self.replace(pool);
                        }
                        let how = if claimed { "waited" } else { "idle" };
                        return Ok((Lease::new(pool, how, Some(&i)), i.worker));
                    }
                    None => {}
                }
                if !claimed && pool.unclaimed.load(Ordering::SeqCst) > 0 {
                    pool.unclaimed.fetch_sub(1, Ordering::SeqCst);
                    claimed = true;
                }
                let now = Instant::now();
                if !claimed || pool.pending.load(Ordering::SeqCst) == 0 || now >= deadline {
                    break;
                }
                idle = pool.ready.wait_timeout(idle, deadline - now).unwrap_or_else(|e| e.into_inner()).0;
            }
        }
        if !self.reserve(pool) {
            pool.busy.fetch_add(1, Ordering::SeqCst);
            return Err(format!(
                "busy: {} workers for this image and {} in all, none idle",
                pool.live.load(Ordering::SeqCst),
                self.total_live.load(Ordering::SeqCst)
            ));
        }
        match self.launch(pool, dispatch) {
            Ok(w) => Ok((Lease::new(pool, "launched", None), w)),
            Err(e) => {
                self.unreserve(pool);
                Err(format!("a worker could not be launched: {e}"))
            }
        }
    }

    /// Back to the pool, or retired.
    pub(super) fn release(&self, lease: Lease, w: Serving, retire: Option<String>) {
        let pool = lease.pool.clone();
        match retire {
            None if !self.stopping.load(Ordering::SeqCst) => {
                lock(&pool.idle).push(Idle::new(w, lease.jobs, lease.reset_ms));
            }
            why => {
                if let Some(why) = &why {
                    self.log(format!("retiring worker {}: {why}", w.pid));
                }
                pool.retirements.fetch_add(1, Ordering::SeqCst);
                self.unreserve(&pool);
                std::thread::spawn(move || {
                    let _ = w.retire();
                });
                self.replace(&pool);
            }
        }
    }

    /// Start a worker for `pool` in the background, so that the request after a
    /// retirement does not pay for the launch. Only for a pool already known to
    /// be poolable, only within the caps, never while stopping.
    pub(super) fn replace(&self, pool: &Arc<Pool>) {
        // Counted as launching first, then `stopping` checked: see `launching`.
        self.launching.fetch_add(1, Ordering::SeqCst);
        let not_now = || {
            self.launching.fetch_sub(1, Ordering::SeqCst);
        };
        if self.stopping.load(Ordering::SeqCst) {
            return not_now();
        }
        let dispatch = match &*lock(&pool.verdict) {
            Verdict::Poolable(d) => d.clone(),
            _ => return not_now(),
        };
        let Some(me) = self.me.get().and_then(std::sync::Weak::upgrade) else { return not_now() };
        if !self.reserve(pool) {
            return not_now();
        }
        {
            let _idle = lock(&pool.idle);
            pool.pending.fetch_add(1, Ordering::SeqCst);
            pool.unclaimed.fetch_add(1, Ordering::SeqCst);
        }
        pool.replacements.fetch_add(1, Ordering::SeqCst);
        let pool = pool.clone();
        std::thread::spawn(move || {
            let launched = me.launch(&pool, &dispatch);
            let mut idle = lock(&pool.idle);
            match launched {
                Ok(w) if !me.stopping.load(Ordering::SeqCst) => {
                    idle.push(Idle::new(w, 0, 0.0))
                }
                Ok(w) => {
                    me.unreserve(&pool);
                    std::thread::spawn(move || {
                        let _ = w.shutdown();
                    });
                }
                Err(e) => {
                    me.unreserve(&pool);
                    me.log(format!("a replacement for {} failed: {e}", pool.image.display()));
                }
            }
            let pending = pool.pending.fetch_sub(1, Ordering::SeqCst) - 1;
            let unclaimed = pool.unclaimed.load(Ordering::SeqCst);
            if unclaimed > pending {
                pool.unclaimed.store(pending, Ordering::SeqCst);
            }
            drop(idle);
            pool.ready.notify_all();
            me.launching.fetch_sub(1, Ordering::SeqCst);
        });
    }

    /// Kill a leased worker whose job was cancelled or lost.
    pub(super) fn discard(&self, lease: Lease, w: Serving) {
        lease.pool.retirements.fetch_add(1, Ordering::SeqCst);
        self.unreserve(&lease.pool);
        std::thread::spawn(move || {
            w.kill();
        });
        self.replace(&lease.pool);
    }

    pub(super) fn reap(&self) {
        let pools: Vec<Arc<Pool>> = lock(&self.pools).values().cloned().collect();
        for p in pools {
            let expired: Vec<Idle> = {
                let mut idle = lock(&p.idle);
                let (old, keep): (Vec<Idle>, Vec<Idle>) = idle
                    .drain(..)
                    .partition(|i| i.since.elapsed() >= self.opts.idle_timeout || i.worker.has_exited());
                *idle = keep;
                old
            };
            for i in expired {
                self.unreserve(&p);
                self.log(format!("idle worker {} shut down after {} jobs", i.worker.pid, i.jobs));
                let _ = i.worker.shutdown();
            }
        }
    }
}

/// `BUILDOZER_CHILDREN=cold` in the server's environment: its workers are not told
/// where to send the processes their jobs start, so those start cold.
fn children_cold() -> bool {
    std::env::var(buildozer_common::env::CHILDREN).is_ok_and(|v| v.eq_ignore_ascii_case("cold"))
}

/// Executables whose presence in a folder says that it holds LLVM tools, so that an
/// image there that allocates from the process heap gets a private heap.
///
/// The private heap takes any static C runtime on the process heap; it was written,
/// and is tested, for LLVM tools built without rpmalloc. Any other program, above all
/// one a test or a build has just compiled, keeps its client running it cold: a warm
/// worker keeps its image mapped, and the file could not be rebuilt or deleted
/// while it lives. Nothing inside an LLVM tool marks it as one ("PLEASE submit
/// a bug report" is missing from `not` and `count`, among 56 of 162), so its neighbours
/// do. The table-generators and their helpers are listed because they are built first,
/// in `bin`, or in `NATIVE\bin` with `LLVM_OPTIMIZED_TABLEGEN`, before most of the
/// others exist; each one vouches for itself.
const LLVM_TOOLS: [&str; 17] = [
    "FileCheck.exe",
    "llvm-tblgen.exe",
    "llvm-min-tblgen.exe",
    "clang-tblgen.exe",
    "mlir-tblgen.exe",
    "mlir-linalg-ods-yaml-gen.exe",
    "mlir-src-sharder.exe",
    "lldb-tblgen.exe",
    "clang-pseudo-gen.exe",
    "clang.exe",
    "clang-cl.exe",
    "lld.exe",
    "lld-link.exe",
    "llvm-ar.exe",
    "llvm-config.exe",
    "opt.exe",
    "llc.exe",
];

/// [`env::PRIVATE_HEAP_IMAGES`](buildozer_common::env::PRIVATE_HEAP_IMAGES), from the
/// server's own environment, read on each use.
fn listed_images() -> Option<std::ffi::OsString> {
    std::env::var_os(buildozer_common::env::PRIVATE_HEAP_IMAGES)
}

/// Whether `image` (canonical), which allocates from the process heap, may have the
/// worker's private heap: it sits beside one of [`LLVM_TOOLS`], or `listed` names it
/// or its folder. Otherwise, why not. Its folder can fill up during a build, so a
/// "no" is asked again on the next request.
fn private_heap_vouched(image: &Path, listed: Option<&std::ffi::OsStr>) -> Result<(), String> {
    let folder = image.parent();
    if let Some(dir) = folder {
        if LLVM_TOOLS.iter().any(|t| dir.join(t).is_file()) {
            return Ok(());
        }
    }
    let key = |p: &Path| p.to_string_lossy().trim_end_matches('\\').to_lowercase();
    if let Some(list) = listed {
        for entry in std::env::split_paths(list).filter(|e| !e.as_os_str().is_empty()) {
            let entry = key(&std::fs::canonicalize(&entry).map(|p| plain(&p)).unwrap_or(entry));
            if entry == key(image) || folder.is_some_and(|d| entry == key(d)) {
                return Ok(());
            }
        }
    }
    Err(format!(
        "it allocates from the process heap, and the private heap the worker would give it \
         is for LLVM tools: its folder holds no {} or other well-known LLVM tool, and {} \
         does not name it",
        LLVM_TOOLS[0],
        buildozer_common::env::PRIVATE_HEAP_IMAGES
    ))
}

/// `\\?\C:\x` from `canonicalize`, as `C:\x`.
fn plain(p: &Path) -> PathBuf {
    let s = p.to_string_lossy();
    match s.strip_prefix(r"\\?\") {
        Some(rest) if !rest.starts_with("UNC\\") => PathBuf::from(rest),
        _ => p.to_path_buf(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::serve::tests::test_server;

    #[test]
    fn a_recent_pool_is_found_without_the_file_until_it_is_stale() {
        let recent = RecentPools::new(Duration::from_secs(60));
        let pool = Arc::new(Pool::new(PathBuf::from(r"C:\nowhere\tool.exe"), vec!["A=1".into()]));
        assert!(recent.get("k").is_none());
        recent.put("k".into(), pool.clone());
        // The file does not exist: a hit cannot have looked at it.
        assert!(Arc::ptr_eq(&recent.get("k").unwrap(), &pool));
        assert!(recent.get("other").is_none());
        let stale = RecentPools::new(Duration::ZERO);
        stale.put("k".into(), pool);
        assert!(stale.get("k").is_none(), "an entry past its time is resolved again");
    }

    #[test]
    fn a_full_server_decides_nothing_but_a_refusal_is_for_good() {
        let mut v = Verdict::Unknown;
        settle(&mut v, &Err(Undecided::Busy(Box::new(dispatch(0x1000)))));
        assert!(
            matches!(&v, Verdict::Launchable(d) if d.rva == 0x1000),
            "no room to launch says nothing about the image, but keeps what its file checks found"
        );
        assert_eq!(verdict_text(&v), None, "and status reports it undecided");
        settle(&mut v, &Err(Undecided::Busy(Box::new(dispatch(0x1000)))));
        assert!(matches!(&v, Verdict::Launchable(_)), "a busy retry changes nothing");
        let mut refused = Verdict::Launchable(dispatch(0x1000));
        settle(&mut refused, &Err(Undecided::Refused("the snapshot was not armed".into())));
        assert!(matches!(&refused, Verdict::Refused(w) if w == "the snapshot was not armed"));
        settle(&mut v, &Ok(dispatch(0x1000)));
        assert!(matches!(&v, Verdict::Poolable(d) if d.rva == 0x1000));
    }

    #[test]
    fn a_busy_retry_reads_no_file() {
        // The image does not exist: a retry that redid the file checks would be
        // refused, not busy. No room for any worker: every launch is busy.
        let mut server = test_server();
        server.opts.per_pool_cap = 0;
        let pool = Arc::new(Pool::new(PathBuf::from(r"C:\nowhere\tool.exe"), Vec::new()));
        *lock(&pool.verdict) = Verdict::Launchable(dispatch(0x1000));
        for _ in 0..2 {
            assert!(matches!(server.decide(&pool), Err(Undecided::Busy(d)) if d.rva == 0x1000));
            assert!(matches!(&*lock(&pool.verdict), Verdict::Launchable(_)));
        }
        assert_eq!(pool.busy.load(Ordering::SeqCst), 2, "counted as busy, as `acquire` counts it");
        // And a first request does run them, which is how this one is refused.
        let fresh = Arc::new(Pool::new(PathBuf::from(r"C:\nowhere\tool.exe"), Vec::new()));
        assert!(matches!(server.decide(&fresh), Err(Undecided::Refused(_))));
        assert!(matches!(&*lock(&fresh.verdict), Verdict::Refused(_)));
    }

    #[test]
    fn a_private_heap_is_for_a_folder_of_llvm_tools_or_what_the_server_names() {
        let root = std::env::temp_dir().join(format!("bz-vouch-{}", std::process::id()));
        let (bin, other) = (root.join("bin"), root.join("other"));
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::create_dir_all(&other).unwrap();
        let canon = |p: PathBuf| plain(&std::fs::canonicalize(p).unwrap());
        std::fs::write(bin.join("count.exe"), b"").unwrap();
        std::fs::write(other.join("t.exe"), b"").unwrap();
        let (count, t) = (canon(bin.join("count.exe")), canon(other.join("t.exe")));

        // A folder without a well-known tool: refused, naming the way out.
        let why = private_heap_vouched(&count, None).unwrap_err();
        assert!(why.contains("FileCheck.exe") && why.contains("BUILDOZER_PRIVATE_HEAP_IMAGES"), "{why}");
        // The folder fills up during a build: the same image is vouched for now.
        std::fs::write(bin.join("llvm-tblgen.exe"), b"").unwrap();
        assert_eq!(private_heap_vouched(&count, None), Ok(()));
        // A table-generator is enough on its own, for the first tools a build makes.
        std::fs::write(other.join("clang-tblgen.exe"), b"").unwrap();
        assert_eq!(private_heap_vouched(&canon(other.join("clang-tblgen.exe")), None), Ok(()));
        std::fs::remove_file(other.join("clang-tblgen.exe")).unwrap();

        // Named by the server's list: the file, or its folder, however it is spelled.
        assert!(private_heap_vouched(&t, Some(count.as_os_str())).is_err(), "another file");
        let list = std::env::join_paths([PathBuf::from(r"C:\nowhere"), root.join(r"other\..\other\t.exe")]).unwrap();
        assert_eq!(private_heap_vouched(&t, Some(&list)), Ok(()));
        let folder = format!("{};", other.display().to_string().to_uppercase());
        assert_eq!(private_heap_vouched(&t, Some(std::ffi::OsStr::new(&folder))), Ok(()));
        assert!(private_heap_vouched(&t, Some(std::ffi::OsStr::new(""))).is_err());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn an_unlisted_image_is_asked_about_again_and_decided_once_its_folder_vouches() {
        let mut v = Verdict::Unknown;
        settle(&mut v, &Err(Undecided::Unlisted("not vouched".into())));
        assert!(matches!(&v, Verdict::Unlisted(w) if w == "not vouched"));
        assert_eq!(verdict_text(&v).as_deref(), Some("not vouched"), "status reports it refused");

        let dir = std::env::temp_dir().join(format!("bz-unlisted-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let image = plain(&std::fs::canonicalize(&dir).unwrap()).join("tool.exe");
        let server = test_server();
        let pool = Arc::new(Pool::new(image, Vec::new()));
        *lock(&pool.verdict) = Verdict::Unlisted("not vouched".into());
        for _ in 0..2 {
            assert!(matches!(server.decide(&pool), Err(Undecided::Unlisted(w)) if w == "not vouched"));
            assert!(matches!(&*lock(&pool.verdict), Verdict::Unlisted(_)), "not for good");
        }
        // A neighbour appears: the file checks run, and (the image does not exist)
        // refuse it for good.
        std::fs::write(dir.join("FileCheck.exe"), b"").unwrap();
        assert!(matches!(server.decide(&pool), Err(Undecided::Refused(_))));
        assert!(matches!(&*lock(&pool.verdict), Verdict::Refused(_)));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A dispatch as the file checks would leave it, at `rva`.
    fn dispatch(rva: u32) -> Dispatch {
        let json = format!(r#"{{"image_hash":"h","preferred_base":0,"rva":{rva},"end_rva":{}}}"#, rva + 16);
        serde_json::from_str(&json).unwrap()
    }
}
