//! What `--status` reports, and the counters behind it.

use super::*;

impl Server {
    pub(super) fn status(&self) -> StatusReport {
        let mut pools = Vec::new();
        // A copy of the list, as in `reap` and `evict_one`: no other lock is taken
        // while `pools` is held. `decide` holds a pool's `verdict` through a launch
        // that may evict, and eviction takes `pools`; holding `pools` here while
        // waiting for that `verdict` would deadlock the two.
        let all: Vec<Arc<Pool>> = lock(&self.pools).values().cloned().collect();
        for p in &all {
            // A verdict being decided is held for the whole first launch: report the
            // pool as undecided rather than make a status request wait for it.
            let refused = match p.verdict.try_lock() {
                Err(std::sync::TryLockError::WouldBlock) => None,
                Ok(v) => verdict_text(&v),
                Err(std::sync::TryLockError::Poisoned(e)) => verdict_text(&e.into_inner()),
            };
            let idle = lock(&p.idle);
            let launches = p.launches.load(Ordering::SeqCst);
            pools.push(PoolStatus {
                image: p.image.display().to_string(),
                refused,
                live: p.live.load(Ordering::SeqCst),
                idle: idle.len(),
                jobs: p.jobs.load(Ordering::SeqCst),
                launches,
                retirements: p.retirements.load(Ordering::SeqCst),
                launch_ms: match launches {
                    0 => 0.0,
                    n => p.launch_us.load(Ordering::SeqCst) as f64 / 1e3 / n as f64,
                },
                busy_fallbacks: p.busy.load(Ordering::SeqCst),
                replacements: p.replacements.load(Ordering::SeqCst),
                waited_for_launch: p.waited.load(Ordering::SeqCst),
                returned: p.returned.load(Ordering::SeqCst),
                exited: p.exited.load(Ordering::SeqCst),
                survived_exits: p.survived.load(Ordering::SeqCst),
                crashed: p.crashed.load(Ordering::SeqCst),
                lost: p.lost.load(Ordering::SeqCst),
                cancelled: p.cancelled.load(Ordering::SeqCst),
                fallbacks: lock(&p.fallbacks).clone(),
                ms: percentiles(&lock(&p.ms)),
                resets: lock(&p.resets).clone(),
                idle_workers: idle
                    .iter()
                    .map(|i| {
                        let m = worker::memory_of(i.worker.process_handle());
                        WorkerStatus {
                            pid: i.worker.pid,
                            jobs: i.jobs,
                            handles: i.worker.handle_count(),
                            working_set: m.working_set,
                            private_bytes: m.private_working_set.unwrap_or(m.working_set),
                        }
                    })
                    .collect(),
            });
        }
        let me = worker::memory_of(unsafe { GetCurrentProcess() });
        let mut handles = 0u32;
        unsafe { GetProcessHandleCount(GetCurrentProcess(), &mut handles) };
        StatusReport {
            pid: unsafe { GetCurrentProcessId() },
            pipe: self.opts.pipe.clone(),
            uptime_s: self.started.elapsed().as_secs_f64(),
            per_pool_cap: self.opts.per_pool_cap,
            total_cap: self.opts.total_cap,
            idle_timeout_s: self.opts.idle_timeout.as_secs_f64(),
            live_workers: self.total_live.load(Ordering::SeqCst),
            connections: self.connections.load(Ordering::SeqCst),
            warm_jobs: self.warm_jobs.load(Ordering::SeqCst),
            fallbacks: self.fallbacks.load(Ordering::SeqCst),
            cancelled: self.cancelled.load(Ordering::SeqCst),
            handles,
            private_bytes: me.private_working_set.unwrap_or(me.working_set),
            pools,
            evictions: self.evictions.load(Ordering::SeqCst),
            peak_live_workers: self.peak_live.load(Ordering::SeqCst),
            fallback_reasons: lock(&self.fallback_reasons).clone(),
            workers_commit: job_memory(&self.job_object),
            workers_cpu_s: job_cpu(&self.job_object),
            server_cpu_s: process_cpu(unsafe { GetCurrentProcess() }),
            resets: {
                let r = lock(&self.resets);
                [r.0 as f64, r.1]
            },
            reset_phases: lock(&self.reset_phases).clone(),
            children: self.children_counts(),
        }
    }

    /// Add up the processes a warm job of `parent` started, and log each one.
    pub(super) fn note_children(&self, parent: &str, children: &[buildozer_common::ChildNote]) {
        if children.is_empty() {
            return;
        }
        let parent = file_name_lower(parent);
        let mut m = lock(&self.children);
        for c in children {
            if self.opts.verbose {
                let ms = c.ms.map_or("not exited".to_string(), |ms| format!("{ms:.1} ms"));
                let how = match c.cold_because.as_str() {
                    _ if c.warm => "warm".to_string(),
                    "" => "cold, a worker could take it".to_string(),
                    why => format!("cold: {why}"),
                };
                self.log(format!("child of {parent}: {} {how}, {ms}", c.program));
            }
            // Bounded like the fallback reasons: a reason carries a number at most.
            let mut key = (parent.clone(), c.program.clone(), c.warm, c.cold_because.chars().take(160).collect::<String>());
            if !m.contains_key(&key) && m.len() >= 512 {
                key = (parent.clone(), "(other)".into(), c.warm, String::new());
            }
            let e = m.entry(key).or_insert((0, 0, 0.0));
            e.0 += 1;
            if let Some(ms) = c.ms {
                e.1 += 1;
                e.2 += ms;
            }
        }
    }

    fn children_counts(&self) -> Vec<buildozer_common::serve::ChildCount> {
        let mut v: Vec<_> = lock(&self.children)
            .iter()
            .map(|((parent, program, warm, why), &(count, timed, ms))| buildozer_common::serve::ChildCount {
                parent: parent.clone(),
                program: program.clone(),
                cold_because: why.clone(),
                count,
                timed,
                ms,
                warm: *warm,
            })
            .collect();
        v.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| (&a.parent, &a.program).cmp(&(&b.parent, &b.program))));
        v
    }
}

/// A path's file name, lower case.
fn file_name_lower(p: &str) -> String {
    p.rsplit(['\\', '/']).next().unwrap_or(p).to_lowercase()
}

/// Count `reason` in `map`, keeping the map small: a reason is cut at 160
/// characters, and past 64 distinct ones the rest are counted together.
pub(super) fn count_reason(map: &Mutex<HashMap<String, u64>>, reason: &str) {
    let mut key: String = reason.chars().take(160).collect();
    let mut m = lock(map);
    if !m.contains_key(&key) && m.len() >= 64 {
        key = "(other reasons)".into();
    }
    *m.entry(key).or_insert(0) += 1;
}

/// Median, p90 and maximum of `v`, in ms; zeros when empty.
fn percentiles(v: &[f32]) -> [f64; 3] {
    if v.is_empty() {
        return [0.0; 3];
    }
    let mut v = v.to_vec();
    v.sort_by(|a, b| a.total_cmp(b));
    let at = |q: f64| v[((v.len() as f64 * q) as usize).min(v.len() - 1)] as f64;
    [at(0.5), at(0.9), v[v.len() - 1] as f64]
}

/// The workers' committed memory, current and peak, summed over the job object
/// they all belong to: `[current, peak]` in bytes.
fn job_memory(job: &OwnedHandle) -> [u64; 2] {
    let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
    let ok = unsafe {
        QueryInformationJobObject(
            job.as_raw_handle() as HANDLE,
            JobObjectExtendedLimitInformation,
            &mut info as *mut _ as *mut c_void,
            std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        return [0, 0];
    }
    // JOBOBJECT_MEMORY_USAGE_INFORMATION, class 28 (Windows 10+), which this
    // windows-sys does not declare.
    #[repr(C)]
    struct MemoryUsage {
        job_memory: u64,
        peak_job_memory_used: u64,
    }
    let mut usage = MemoryUsage { job_memory: 0, peak_job_memory_used: 0 };
    let ok = unsafe {
        QueryInformationJobObject(
            job.as_raw_handle() as HANDLE,
            28,
            &mut usage as *mut _ as *mut c_void,
            std::mem::size_of::<MemoryUsage>() as u32,
            std::ptr::null_mut(),
        )
    };
    let current = if ok != 0 { usage.job_memory } else { 0 };
    [current, info.PeakJobMemoryUsed as u64]
}

/// Processor time of every process that has been in `job`: `[user, kernel]`, s.
fn job_cpu(job: &OwnedHandle) -> [f64; 2] {
    use windows_sys::Win32::System::JobObjects::{
        JobObjectBasicAccountingInformation, JOBOBJECT_BASIC_ACCOUNTING_INFORMATION,
    };
    let mut info: JOBOBJECT_BASIC_ACCOUNTING_INFORMATION = unsafe { std::mem::zeroed() };
    let ok = unsafe {
        QueryInformationJobObject(
            job.as_raw_handle() as HANDLE,
            JobObjectBasicAccountingInformation,
            &mut info as *mut _ as *mut c_void,
            std::mem::size_of::<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION>() as u32,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        return [0.0; 2];
    }
    [info.TotalUserTime as f64 / 1e7, info.TotalKernelTime as f64 / 1e7]
}

/// A process's own processor time: `[user, kernel]`, s.
fn process_cpu(process: HANDLE) -> [f64; 2] {
    use windows_sys::Win32::Foundation::FILETIME;
    use windows_sys::Win32::System::Threading::GetProcessTimes;
    let z = || FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
    let (mut c, mut e, mut k, mut u) = (z(), z(), z(), z());
    if unsafe { GetProcessTimes(process, &mut c, &mut e, &mut k, &mut u) } == 0 {
        return [0.0; 2];
    }
    let s = |t: FILETIME| ((t.dwHighDateTime as u64) << 32 | t.dwLowDateTime as u64) as f64 / 1e7;
    [s(u), s(k)]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::serve::tests::test_server;

    #[test]
    fn processor_time_is_read_for_a_process_and_a_job() {
        // Processor time is counted in clock ticks (15.6 ms): spin until one is
        // charged to this process, for at most 5 s.
        let t = Instant::now();
        let mut x = 0u64;
        let read = loop {
            let [user, kernel] = process_cpu(unsafe { GetCurrentProcess() });
            if user + kernel > 0.0 || t.elapsed() > Duration::from_secs(5) {
                break user + kernel;
            }
            for i in 0..100_000u64 {
                x = std::hint::black_box(x.wrapping_mul(31).wrapping_add(i));
            }
        };
        assert!(read > 0.0, "no processor time read in 5 s of spinning");
        let job = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
        assert!(!job.is_null());
        let job = unsafe { OwnedHandle::from_raw_handle(job as _) };
        assert_eq!(job_cpu(&job), [0.0, 0.0], "an empty job has used nothing");
    }

    #[test]
    fn percentiles_are_median_p90_and_max() {
        assert_eq!(percentiles(&[]), [0.0; 3]);
        let v: Vec<f32> = (1..=10).map(|x| x as f32).collect();
        assert_eq!(percentiles(&v), [6.0, 10.0, 10.0]);
    }

    #[test]
    fn status_answers_while_a_first_launch_holds_its_verdict() {
        // `decide` holds a pool's verdict through its first launch, which may evict
        // and so take `pools`. Status must neither wait for that verdict nor hold
        // `pools` while it tries.
        let server = Arc::new(test_server());
        let pool = Arc::new(Pool::new(PathBuf::from(r"C:\nowhere\tool.exe"), Vec::new()));
        lock(&server.pools).insert("k".into(), pool.clone());
        let deciding = lock(&pool.verdict);
        let (tx, rx) = std::sync::mpsc::channel();
        let s = server.clone();
        std::thread::spawn(move || {
            let _ = tx.send(s.status());
        });
        let report = rx.recv_timeout(Duration::from_secs(10)).expect("status blocked on a verdict");
        assert_eq!(report.pools.len(), 1);
        assert_eq!(report.pools[0].refused, None, "a verdict being decided is reported as undecided");
        assert!(server.pools.try_lock().is_ok(), "status left `pools` held");
        drop(deciding);
        assert_eq!(server.status().pools[0].refused, None);
    }

    #[test]
    fn fallback_reasons_stay_few_and_short() {
        let m = Mutex::new(HashMap::new());
        for i in 0..100 {
            count_reason(&m, &format!("reason {i}"));
        }
        count_reason(&m, &"x".repeat(500));
        let m = m.into_inner().unwrap();
        assert_eq!(m.len(), 65);
        assert_eq!(m["(other reasons)"], 37);
        assert!(m.keys().all(|k| k.chars().count() <= 160));
    }
}
