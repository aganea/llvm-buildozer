//! Shared types for llvm-buildozer 2.0.
//!
//! The host and a warm worker talk in [`HostToWorker`] and [`WorkerToHost`]; one
//! invocation is a [`JobRequest`] and comes back as a [`JobResult`]. A client and
//! `buildozer serve` talk in the [`serve`] protocol, and `buildozer ninja` configures
//! the hook it loads into ninja with [`ninja::HookConfig`].

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::io::{self, Read, Write};
use std::path::PathBuf;

pub mod client;
pub mod cmdline;
pub mod heapapi;
pub mod iat;
pub mod image;

/// Environment variables the host uses to configure a worker before it runs a
/// single instruction of its own code.
///
/// The handshake travels in the environment rather than over the pipe because
/// [`DISPATCH_RVA`](env::DISPATCH_RVA) and
/// [`DISPATCH_PROLOGUE`](env::DISPATCH_PROLOGUE) are needed inside `DllMain`,
/// under the loader lock, before any pipe could be read. The pipe handles come
/// the same way for symmetry and because they must be known before the dispatch
/// hook (the patch on `main`, which these names call the dispatch) fires.
pub mod env {
    /// RVA of the image's `main`, hex, no `0x` (e.g. `48EB40`).
    pub const DISPATCH_RVA: &str = "BUILDOZER_DISPATCH_RVA";
    /// The first bytes of `main` as they appear in the *file*, hex.
    pub const DISPATCH_PROLOGUE: &str = "BUILDOZER_DISPATCH_PROLOGUE";
    /// Inherited handle the worker reads [`HostToWorker`](super::HostToWorker)
    /// from, as decimal. Without it the worker serves nothing and exits.
    pub const CMD_PIPE: &str = "BUILDOZER_CMD_PIPE";
    /// Inherited handle the worker writes [`WorkerToHost`](super::WorkerToHost) to.
    pub const RES_PIPE: &str = "BUILDOZER_RES_PIPE";
    /// RVA of the static C runtime's `exit`, hex, found by the host from the startup
    /// code (see the host's `entry::find_exit`). Absent when it was not found, which
    /// leaves `exit` ending the worker.
    pub const EXIT_RVA: &str = "BUILDOZER_EXIT_RVA";
    /// The bytes of that `exit` as they appear in the file, hex: the worker patches
    /// them only if the mapped image says the same.
    pub const EXIT_STUB: &str = "BUILDOZER_EXIT_STUB";
    /// `off` in a worker's launch environment leaves a static C runtime on the process
    /// heap, so that its snapshot is refused and its client runs it cold: the private
    /// heap's off switch. `buildozer serve` passes its own value on to every worker it
    /// launches.
    pub const PRIVATE_HEAP: &str = "BUILDOZER_PRIVATE_HEAP";
    /// Executables, or folders of them, that `buildozer serve` gives a private heap
    /// although their folder holds no well-known LLVM tool, separated by `;`. Read
    /// from the server's own environment.
    pub const PRIVATE_HEAP_IMAGES: &str = "BUILDOZER_PRIVATE_HEAP_IMAGES";
    /// The pipe of the `buildozer serve` that launched a worker, given to it at
    /// launch: where the processes its jobs start are sent to run warm
    /// (see the bootstrap's `children`). Absent, they start cold.
    pub const CHILD_PIPE: &str = "BUILDOZER_CHILD_PIPE";
    /// `cold` makes the processes warm jobs start run cold: the off switch of warm
    /// children. In `buildozer serve`'s environment it keeps [`CHILD_PIPE`] from its
    /// workers; in a job's own environment it does the same for that job.
    pub const CHILDREN: &str = "BUILDOZER_CHILDREN";
}

/// One invocation, as a warm worker is told about it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobRequest {
    /// Host-assigned sequence number, echoed back so a stale or reordered result
    /// is detectable rather than silently attributed to the wrong job.
    pub id: u64,
    /// Full argv. `argv[0]` is the path the tool would have been launched as cold:
    /// `InitLLVM` rebuilds it from the directory it names and the module name the
    /// worker answers with ([`JobRequest::impersonate`]), and the llvm-driver
    /// dispatches on its stem.
    pub argv: Vec<String>,
    /// Real per-process working directory for this job.
    ///
    /// A `\\?\` verbatim path is normalized inside the worker, because
    /// `CreateProcessW` normalizes it for a cold child while `SetCurrentDirectoryW`
    /// does not — and a `.pch` serializes the directory it was built in.
    pub cwd: PathBuf,
    /// What `GetModuleFileNameW(NULL)` should report while this job runs — i.e. the
    /// binary the job would have been run as cold.
    ///
    /// `argv[0]` is not a job's only identity. LLVM reads its own executable path
    /// with `llvm::sys::fs::getMainExecutable`, and CodeView build-info records embed
    /// the result, so a warm worker left to tell the truth writes `llvm.exe` into
    /// debug info where the shipped `clang-cl.exe` alias would have written itself.
    /// Left to tell the truth, a warm `clang-cl` gives objects exactly 4 bytes
    /// shorter, in `.debug$T` and nowhere else. `None` leaves the worker truthful.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub impersonate: Option<String>,
    /// The job's stdin, stdout and stderr, as handle values **in the worker** — the
    /// host duplicated them there from its client. The job reads and writes them
    /// directly, and the worker closes every copy it holds before it reports, so a
    /// reader of the client's pipe sees end-of-file exactly when it would cold.
    pub stdio: [u64; 3],
    /// The job's **whole** environment, as `NAME=value` strings, replacing the
    /// worker's for the call: the Win32 block (`SetEnvironmentStringsW`) and the
    /// CRT's narrow `environ`, which is what `getenv` reads. See the bootstrap's
    /// `stdio` module.
    pub env_block: Vec<String>,
    /// The exact command line the job's `GetCommandLineW` answers with, when the
    /// client has one (a lit shim does: Python's `Popen` passes a string). `None`
    /// rebuilds it from `argv`, quoted as `std::process::Command` quotes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command_line: Option<String>,
    /// The client's [`serve::RunRequest::job_only_env`], passed on by the worker to
    /// the requests for the processes the job starts, which carry the same
    /// environment.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub job_only_env: Vec<String>,
}

/// How a job's call of `main` ended.
///
/// Only [`Returned`](JobOutcome::Returned) leaves the worker reusable; see
/// [`JobOutcome::retires`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum JobOutcome {
    /// `main` returned an exit code, the ordinary case — including for a
    /// job that failed to compile, which is a nonzero *return*, not an exit.
    Returned,
    /// The tool tried to end the process and containment intercepted it. `api`
    /// names where: `exit` is the static CRT's `exit` caught at its entry, before it
    /// tears anything down; `ExitProcess` is that import, reached by `exit` when the
    /// worker could not survive it, or by `_exit`, `quick_exit` and `abort`;
    /// `TerminateProcess` is `llvm::sys::Process::ExitNoCleanup` (lld's fatal path).
    ///
    /// `survived`: the worker abandoned the job's stack, went back to
    /// its serve loop and reset itself, as after a return, instead of dying. Only
    /// then is the worker kept; see the bootstrap's `exits` module.
    Exited {
        api: String,
        code: u32,
        #[serde(default)]
        survived: bool,
    },
    /// An exception reached our unhandled-exception filter — an access violation,
    /// or the trap that `abort()` and `report_fatal_error` turn into on Windows.
    Crashed { code: u32 },
}

impl JobOutcome {
    /// Whether the worker must be retired after this outcome.
    ///
    /// Anything but a clean return or a survived exit does. The reasons a worker
    /// that is not reset cannot outlive an exit — `lld::exitLld` runs
    /// `llvm_shutdown()`, an abandoned stack may hold locks, `Signals.inc`'s
    /// `CleanupExecuted` latches — are all state in the image's memory, which the
    /// reset after a survived exit puts back like after a return; the bootstrap's
    /// `exits` module says what else it checks before surviving. A crash retires
    /// always: memory may be corrupt, including the worker's own.
    pub fn retires(&self) -> bool {
        !matches!(self, JobOutcome::Returned | JobOutcome::Exited { survived: true, .. })
    }
}

/// Outcome of running a [`JobRequest`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobResult {
    /// Echo of [`JobRequest::id`].
    pub id: u64,
    /// The tool's exit code: its return value, or the code it tried to exit or
    /// crash with.
    pub exit_code: i32,
    /// Time spent inside the call of `main`, measured in the worker so it excludes
    /// IPC and host-side bookkeeping.
    pub duration_ms: f64,
    pub outcome: JobOutcome,
    /// Clock readings in the worker (`QueryPerformanceCounter`, the same clock in
    /// every process): the job received, its `main` called, `main` returned, the
    /// job's standard handles closed. Streamed jobs that returned only; `None`
    /// otherwise. They split a warm job's time (`buildozer serve --timing`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qpc: Option<[i64; 4]>,
    /// The processes the tool started during the job, in order: each one run in
    /// another warm worker, or started cold as the tool asked.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub children: Vec<ChildNote>,
}

/// One process a tool started during a job, noted to count which of them ran in
/// another warm worker, and why the others did not.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ChildNote {
    /// The program's file name, lower case, as the call named it.
    pub program: String,
    /// Why it started cold: the first thing in the call a worker cannot reproduce,
    /// or the server's reason for not taking it. Empty for a warm child, and for a
    /// call a worker could take that was not offered to one.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub cold_because: String,
    /// From the process's creation to its exit, ms: read when the tool closed the
    /// process handle, or at the end of the job. `None` if it had not exited then, or
    /// the times could not be read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ms: Option<f64>,
    /// It ran in another warm worker. `cold_because` is then empty and
    /// `ms` is the server's time for the job.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub warm: bool,
}

/// What the worker captured when the host asked it to snapshot.
///
/// Reported rather than merely logged because the snapshot's *size* is the number
/// that decides whether the reset is cheap: every byte here is read back after
/// every job.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SnapshotInfo {
    /// Whether the between-job reset is now active. False means the worker refuses
    /// every job, and its image runs cold.
    pub armed: bool,
    /// Why not, when `armed` is false; any warning worth surfacing when it is.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub note: String,
    /// Writable sections captured, as `(name, bytes)`.
    #[serde(default)]
    pub sections: Vec<(String, u64)>,
    /// The serve thread's static-TLS block, where rpmalloc's thread heap pointer
    /// lives. Zero means it could not be located, which weakens the reset.
    pub tls_bytes: u64,
    /// Reservations pinned for the worker's life and captured by content.
    pub pinned_regions: u32,
    pub pinned_bytes: u64,
    /// What one reset will have to copy back.
    pub total_bytes: u64,
    pub took_ms: f64,
    /// Whether the worker can tell that a job left a thread running. When it cannot,
    /// every reset is refused rather than guessed at, so a `false` here means the
    /// worker will retire after each job — correct, and slow. See
    /// [`ResetReport::retire`]. Also `true` for an image that imports no
    /// `CreateThread`: it cannot start a thread through the import the
    /// guard watches, so the guard answers "none alive" for it rather than "cannot
    /// tell".
    pub threads_tracked: bool,
    /// Of `total_bytes`, the pages that are all zero in the snapshot: a reset only
    /// reads the live page there.
    #[serde(default)]
    pub zero_bytes: u64,
    /// Of `total_bytes`, the private heap that a static C runtime allocates from in
    /// place of the process heap; zero for an image that does not.
    #[serde(default)]
    pub private_heap_bytes: u64,
}

/// What one between-job reset did.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ResetStats {
    pub reset_ms: f64,
    /// Of `reset_ms`, the part spent handing memory back to the OS — one
    /// `VirtualFree` or `UnmapViewOfFile` per region.
    ///
    /// Split from the restore because the two scale with completely different things:
    /// this one with how many *regions* a job took (syscalls), the other with how big
    /// the snapshot is (bandwidth). Without the split, "the reset costs 8 ms" invites
    /// the wrong optimization.
    #[serde(default)]
    pub reclaim_ms: f64,
    /// Of `reset_ms`, the part spent copying the snapshot back.
    #[serde(default)]
    pub restore_ms: f64,
    /// Of `reset_ms`, the part spent checking and closing the handles the job left
    /// open. Kept out of `restore_ms` so that its bandwidth stays one.
    #[serde(default)]
    pub close_ms: f64,
    /// Bytes copied back from the snapshot — sections, TLS block and pinned pool.
    pub restored_bytes: u64,
    /// Reservations this reset handed back to the OS: every one the job made.
    pub released_regions: u32,
    pub released_bytes: u64,
    /// What the job committed in the private heap and this reset decommitted, beyond
    /// what is kept for the next job.
    #[serde(default)]
    pub heap_decommitted_bytes: u64,
    /// Mapped file views unmapped.
    pub unmapped_views: u32,
    /// Releases the OS refused. Always expected to be zero; anything else means
    /// something freed a region the worker believed it owned.
    pub release_failures: u32,
    /// Frees declined because their region is pinned, cumulative for the worker.
    /// Growth here is rpmalloc doing what it always does, not a problem.
    pub denied_frees: u32,
    /// Handles the job opened and left open that this reset closed, after checking
    /// that each still names the file it was opened on. A compile that
    /// maps inputs or skips headers leaves some; see the bootstrap's `handles` module.
    #[serde(default)]
    pub closed_handles: u32,
    /// Handles the job left open that this reset did **not** close because the check
    /// failed: the value no longer names what was opened (it was closed where the
    /// hooks do not see, and perhaps given to somebody else), or it is a standard
    /// handle or the current directory now. Expected to be zero; each one is logged.
    #[serde(default)]
    pub unverified_handles: u32,
    /// Disk-file handles the job opened that could not be tracked — the table was
    /// full, or the file's identity could not be read — and so stay open. Expected
    /// to be zero.
    #[serde(default)]
    pub untracked_handles: u32,
    /// Each phase of the whole reset, the checks before `reset_ms` starts included.
    /// Absent from an older bootstrap.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phases: Option<ResetPhases>,
}

/// The phases of one reset, in the order they run: the indices of
/// [`ResetPhases::wall_ms`] and [`ResetPhases::cpu_ms`].
pub const RESET_PHASES: [&str; 8] = [
    // The thread guard and the pooled-work check, both times.
    "checks",
    // Joining the emulated thread-pool work's threads.
    "quiesce",
    // Freeing the emulation's objects.
    "pool_release",
    // Releasing the job's reservations and unmapping its views.
    "reclaim",
    // Copying back the image's writable sections, the serve thread's static TLS, and
    // the pinned rpmalloc pool.
    "restore_sections",
    "restore_tls",
    "restore_pool",
    // Checking and closing the disk-file handles the job left open.
    "close",
];

/// Where one reset's time went. Wall time from
/// `QueryPerformanceCounter`; processor time is the serve thread's own, from
/// `QueryThreadCycleTime`, converted at the processor's reference clock rate, so
/// `wall - cpu` is time the thread waited: for a processor, or blocked in the kernel.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ResetPhases {
    pub wall_ms: [f64; RESET_PHASES.len()],
    pub cpu_ms: [f64; RESET_PHASES.len()],
    /// The whole call, from its first check to its last close.
    pub total_wall_ms: f64,
    pub total_cpu_ms: f64,
    /// Page faults of the process (soft ones included) during the reset, and of those
    /// during the restore's copy.
    pub page_faults: u32,
    pub restore_page_faults: u32,
    /// Bytes the restore covered per phase: sections, TLS, pool.
    pub restored_bytes: [u64; 3],
    /// Of those, the bytes it wrote because the job had changed them.
    #[serde(default)]
    pub written_bytes: [u64; 3],
    /// Pages in which it wrote anything: the pages the job changed.
    #[serde(default)]
    pub changed_pages: u32,
}

/// Upper bounds of the reset-time histogram's buckets, ms; a last bucket holds the
/// rest. Doubling from a quarter of a millisecond, which is about what a quiet
/// reset of a small tool costs.
pub const RESET_HISTOGRAM_MS: [f64; 11] =
    [0.25, 0.5, 1.0, 2.0, 4.0, 8.0, 16.0, 32.0, 64.0, 128.0, 256.0];

/// Resets summed, per pool or for a whole server: the phases' wall and
/// processor time, and the distribution of the whole reset's.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ResetTotals {
    /// Resets that reported phases.
    pub count: u64,
    pub wall_ms: [f64; RESET_PHASES.len()],
    pub cpu_ms: [f64; RESET_PHASES.len()],
    pub total_wall_ms: f64,
    pub total_cpu_ms: f64,
    pub page_faults: u64,
    pub restore_page_faults: u64,
    pub restored_bytes: [u64; 3],
    #[serde(default)]
    pub written_bytes: [u64; 3],
    #[serde(default)]
    pub changed_pages: u64,
    pub released_regions: u64,
    pub released_bytes: u64,
    pub closed_handles: u64,
    /// Counts of resets by whole wall time and by whole processor time, in the
    /// buckets of [`RESET_HISTOGRAM_MS`] plus one for the rest.
    pub wall_hist: [u64; RESET_HISTOGRAM_MS.len() + 1],
    pub cpu_hist: [u64; RESET_HISTOGRAM_MS.len() + 1],
    /// The slowest reset's wall time, ms.
    pub max_wall_ms: f64,
}

impl ResetTotals {
    fn bucket(ms: f64) -> usize {
        RESET_HISTOGRAM_MS.iter().position(|&b| ms < b).unwrap_or(RESET_HISTOGRAM_MS.len())
    }

    /// Count one reset.
    pub fn add(&mut self, r: &ResetStats) {
        let Some(p) = &r.phases else { return };
        self.count += 1;
        for i in 0..RESET_PHASES.len() {
            self.wall_ms[i] += p.wall_ms[i];
            self.cpu_ms[i] += p.cpu_ms[i];
        }
        self.total_wall_ms += p.total_wall_ms;
        self.total_cpu_ms += p.total_cpu_ms;
        self.page_faults += p.page_faults as u64;
        self.restore_page_faults += p.restore_page_faults as u64;
        self.changed_pages += p.changed_pages as u64;
        for i in 0..3 {
            self.restored_bytes[i] += p.restored_bytes[i];
            self.written_bytes[i] += p.written_bytes[i];
        }
        self.released_regions += r.released_regions as u64;
        self.released_bytes += r.released_bytes;
        self.closed_handles += r.closed_handles as u64;
        self.wall_hist[Self::bucket(p.total_wall_ms)] += 1;
        self.cpu_hist[Self::bucket(p.total_cpu_ms)] += 1;
        self.max_wall_ms = self.max_wall_ms.max(p.total_wall_ms);
    }
}

/// Host -> worker.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum HostToWorker {
    Run(JobRequest),
    /// Take the post-init snapshot and arm the between-job reset.
    ///
    /// A message rather than a launch-time constant because *when* to snapshot is a
    /// policy question with a cost on either side — before the first job the pinned
    /// pool is small and a reset is nearly free but every job re-maps its own
    /// working set; after a real translation unit jobs allocate warm but every reset
    /// copies the pool back. The host owns that trade, so the host says when.
    Snapshot,
    /// Finish and let the worker exit normally.
    Shutdown,
}

/// Worker -> host.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum WorkerToHost {
    /// Sent once, from the dispatch hook, after the serve loop is live and
    /// containment is installed. The pid is for logs and for matching up the
    /// worker's own stderr.
    Ready {
        pid: u32,
        /// Whether this worker can run streamed jobs, and if not why.
        stdio: StdioSupport,
    },
    /// A streamed job passed every check and `main` is about to be called. From
    /// here the job is the worker's: it will not be refused, so the host can tell
    /// its client to stop holding its own copies of the standard handles.
    Started { id: u64 },
    /// A streamed job was refused before anything ran. The worker has closed the
    /// handles it was given and stays usable; the client is told to run the
    /// program itself.
    Refused { id: u64, reason: String },
    /// After the [`WorkerToHost::Done`] of a streamed job that returned: the reset
    /// that followed. Sent separately so the client has its exit code without
    /// waiting for the reset.
    Reset(ResetReport),
    /// Result of the most recent `Run`.
    Done(JobResult),
    /// Reply to [`HostToWorker::Snapshot`]. Always sent, including when the
    /// snapshot could not be taken — `armed: false` plus a reason.
    Snapshotted(SnapshotInfo),
}

/// What a worker found when it prepared to run streamed jobs.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StdioSupport {
    /// Everything below was found; streamed jobs will be accepted.
    pub ok: bool,
    /// Why not, when not.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub why: String,
    /// Writable-section slots that held the CRT's initial `envp`, which the worker
    /// repoints at each job's environment. Two on the static UCRT
    /// (`__dcrt_initial_narrow_environment` and `_environ_table`).
    pub env_slots: u32,
    /// The CRT's lowio table, whose entries 0 to 2 the worker repoints at each
    /// job's handles, was found.
    pub lowio: bool,
    /// The CRT's `_iob` was found, so C-stdio `stdout` left buffered when `main`
    /// returns can be written out as `exit` would.
    pub iob: bool,
    /// The CRT's `atexit` table was found, so destructors a job registers (such as
    /// the one that flushes `fouts()`) run when `main` returns, as `exit` runs them.
    #[serde(default)]
    pub atexit: bool,
}

/// What the reset after a streamed job did.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResetReport {
    pub id: u64,
    pub reset: Option<ResetStats>,
    /// Set when the worker must be retired even though the job itself returned
    /// cleanly, carrying why.
    ///
    /// Distinct from [`JobOutcome::retires`], which is about *how the job ended*.
    /// This is about the worker afterwards: the reset was refused because it could
    /// not be shown to be sound — a job left a thread running, whose rpmalloc heap
    /// is outside the snapshot. One relaunch beats corrupting the next job.
    pub retire: Option<String>,
    /// Job-stdio handles still open at the end of the job that the worker closed:
    /// the three it was given, less those the job closed, plus any duplicates the
    /// job made of them and left open.
    pub stdio_closed: u32,
}

/// `buildozer serve`'s client protocol, over a named pipe.
///
/// Framed exactly like the worker pipes ([`wire`]): a 4-byte little-endian length,
/// then that many bytes of JSON. One connection carries one request. See
/// docs/design.md, section 4.6, for the conversation, which is short enough to
/// implement from Python with `open(r'\\.\pipe\...', 'r+b', buffering=0)`.
pub mod serve {
    use super::*;

    /// Bumped when a request or reply changes shape incompatibly.
    pub const PROTOCOL_VERSION: u32 = 1;

    /// Overrides the default pipe name for `serve`, `run` and `ninja`.
    pub const PIPE_VAR: &str = "BUILDOZER_PIPE";

    /// `\\.\pipe\llvm-buildozer-<user>`, or [`PIPE_VAR`] when set.
    pub fn default_pipe_name() -> String {
        if let Some(p) = std::env::var_os(PIPE_VAR) {
            let p = p.to_string_lossy().into_owned();
            if !p.is_empty() {
                return full_pipe_name(&p);
            }
        }
        let user = std::env::var("USERNAME").unwrap_or_else(|_| "user".to_string());
        let user: String = user
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
            .collect();
        format!(r"\\.\pipe\llvm-buildozer-{user}")
    }

    /// Accept a bare name as well as a full `\\.\pipe\` path.
    pub fn full_pipe_name(name: &str) -> String {
        if name.starts_with(r"\\") {
            name.to_string()
        } else {
            format!(r"\\.\pipe\{name}")
        }
    }

    /// Client -> server. Internally tagged: `{"kind": "run", ...}`.
    #[derive(Debug, Clone, Serialize, Deserialize)]
    #[serde(tag = "kind", rename_all = "snake_case")]
    pub enum Request {
        Run(RunRequest),
        /// Pools, workers, counters; answered with [`Reply::Status`].
        Status,
        /// Stop accepting, finish what is running, end every worker, exit.
        Stop,
    }

    /// Run one program, warm if it can be, with the client's own standard handles.
    #[derive(Debug, Clone, Serialize, Deserialize)]
    pub struct RunRequest {
        /// Must equal [`PROTOCOL_VERSION`].
        pub version: u32,
        /// Absolute path of the executable, resolved by the client as `CreateProcess`
        /// would (a symlink is fine: it is what the job answers to).
        pub program: String,
        /// The full argv, `argv[0]` as the client would pass it.
        pub argv: Vec<String>,
        /// Absolute working directory.
        pub cwd: String,
        /// The complete environment, `NAME=value`, as the child would receive it.
        pub env: Vec<String>,
        /// Handle values **in the client process** for the job's stdin, stdout and
        /// stderr. The server duplicates them from the client (whose pid it reads
        /// from the pipe), so they need not be inheritable. A console is refused.
        pub stdin: u64,
        pub stdout: u64,
        pub stderr: u64,
        /// The command line exactly as a cold `CreateProcess` would have been given
        /// it, for the job's `GetCommandLineW` (which is what LLVM's `InitLLVM`
        /// tokenizes). Optional: without it the worker quotes `argv` itself. `argv`
        /// must still be sent; it is what `main` is called with.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub command_line: Option<String>,
        /// Names of variables in `env` that change from job to job and that the
        /// client knows no static constructor reads (lit's `LIT_CURRENT_TESTCASE`).
        /// A worker is launched with the request's environment, and a pool serves
        /// only requests with that environment; these are left out of both, so they
        /// do not make a pool per job. The job itself still gets them.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        pub job_only_env: Vec<String>,
        /// Ask for an event that the server signals when the job has ended: a warm
        /// worker's stand-in for the process handle of a child it sent here. The
        /// server signals it after it has written the `exit` reply, and on every
        /// other way the job ends. Not accepted without one.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        pub exit_event: bool,
    }

    /// Server -> client. Internally tagged like [`Request`].
    #[derive(Debug, Clone, Serialize, Deserialize)]
    #[serde(tag = "kind", rename_all = "snake_case")]
    pub enum Reply {
        /// The job is running in a warm worker, which holds its own copies of the
        /// three handles: the client may close its copies now, and must not run the
        /// program itself. An [`Reply::Exit`] follows on the same connection.
        Accepted {
            worker_pid: u32,
            /// With [`RunRequest::exit_event`]: the event, as a handle value in the
            /// client process, which owns it from now on.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            exit_event: Option<u64>,
        },
        /// Not run, and nothing was started: run the program yourself, as a normal
        /// child. `reason` is for logs.
        Fallback { reason: String },
        /// The job ended. `code` is the exit code a cold process would have had,
        /// all 32 bits of it (a crash is its exception code). `outcome` is
        /// `returned`, `exited`, `crashed` or `lost` (the worker died without
        /// reporting, which has not been observed and is not a cold outcome).
        Exit {
            code: u32,
            outcome: String,
            ms: f64,
            /// Where the job's time went, with `buildozer serve --timing` only.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            timing: Option<JobTiming>,
        },
        /// The request was malformed. Before an `accepted`, run the program yourself.
        Error { message: String },
        Status(StatusReport),
        Stopping,
    }

    /// The server's clock readings for one warm job (`QueryPerformanceCounter`
    /// ticks, the same clock in every process; `freq` ticks per second), for
    /// splitting a job's time between the client, the server and the worker.
    #[derive(Debug, Clone, Default, Serialize, Deserialize)]
    pub struct JobTiming {
        pub freq: i64,
        /// The connection's thread started.
        pub conn: i64,
        /// The request was read.
        pub req: i64,
        /// The pool was found and its verdict known.
        pub pool: i64,
        /// A worker was in hand.
        pub acq: i64,
        /// How: `idle` (taken from the pool), `waited` (a launch already running),
        /// `launched` (started for this job).
        pub how: String,
        /// When the worker went back to its pool after its previous job, which is
        /// after that job's reset; 0 for a worker launched for this job.
        pub idle_since: i64,
        /// The reset after the worker's previous job, as the worker measured it, ms.
        pub prev_reset_ms: f64,
        /// Jobs the worker had run before this one.
        pub jobs_before: u64,
        /// The client's handles were duplicated into the worker.
        pub dup: i64,
        /// The worker said `Started`.
        pub started: i64,
        /// The worker said `Done`.
        pub done: i64,
        /// The worker's own readings: received, `main` called, `main` returned,
        /// handles closed (see [`crate::JobResult::qpc`]).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub worker: Option<[i64; 4]>,
    }

    #[derive(Debug, Clone, Default, Serialize, Deserialize)]
    pub struct StatusReport {
        pub pid: u32,
        pub pipe: String,
        pub uptime_s: f64,
        pub per_pool_cap: usize,
        pub total_cap: usize,
        pub idle_timeout_s: f64,
        pub live_workers: usize,
        pub connections: u64,
        pub warm_jobs: u64,
        pub fallbacks: u64,
        pub cancelled: u64,
        /// The server's own handle count and private bytes.
        pub handles: u32,
        pub private_bytes: u64,
        pub pools: Vec<PoolStatus>,
        /// Idle workers ended to make room for another image's.
        #[serde(default)]
        pub evictions: u64,
        #[serde(default)]
        pub peak_live_workers: usize,
        /// Fallbacks decided before a pool was known, by reason.
        #[serde(default)]
        pub fallback_reasons: std::collections::HashMap<String, u64>,
        /// Committed memory of all workers together, `[current, peak]`, bytes.
        #[serde(default)]
        pub workers_commit: [u64; 2],
        /// Processor time of every worker this server launched, ended ones
        /// included: `[user, kernel]`, seconds.
        #[serde(default)]
        pub workers_cpu_s: [f64; 2],
        /// The server's own processor time: `[user, kernel]`, seconds.
        #[serde(default)]
        pub server_cpu_s: [f64; 2],
        /// Resets the workers reported, and their time in all as each worker
        /// measured it: `[count, ms]`.
        #[serde(default)]
        pub resets: [f64; 2],
        /// The same resets by phase, with their distribution.
        #[serde(default)]
        pub reset_phases: ResetTotals,
        /// The processes warm jobs started, warm or cold, added up by parent,
        /// program and reason; the most frequent first.
        #[serde(default)]
        pub children: Vec<ChildCount>,
    }

    /// Children of warm jobs with the same parent, program and reason.
    #[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
    pub struct ChildCount {
        /// The warm job's program, file name, lower case.
        pub parent: String,
        /// The child's program, file name, lower case.
        pub program: String,
        /// Empty for warm children, or if a warm worker could have taken the call; see
        /// [`crate::ChildNote::cold_because`].
        #[serde(default)]
        pub cold_because: String,
        pub count: u64,
        /// How many had a time, and their times added up, ms.
        #[serde(default)]
        pub timed: u64,
        #[serde(default)]
        pub ms: f64,
        /// They ran in warm workers.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        pub warm: bool,
    }

    #[derive(Debug, Clone, Default, Serialize, Deserialize)]
    pub struct PoolStatus {
        pub image: String,
        /// `None` while undecided; `Some("")` poolable; otherwise why not.
        pub refused: Option<String>,
        pub live: usize,
        pub idle: usize,
        pub jobs: u64,
        pub launches: u64,
        pub retirements: u64,
        /// Mean launch-to-armed time of this pool's workers, ms.
        pub launch_ms: f64,
        pub busy_fallbacks: u64,
        /// Workers started in the background to replace retired ones.
        #[serde(default)]
        pub replacements: u64,
        /// Requests that found nothing idle and waited for such a replacement.
        #[serde(default)]
        pub waited_for_launch: u64,
        /// How the warm jobs ended.
        #[serde(default)]
        pub returned: u64,
        #[serde(default)]
        pub exited: u64,
        /// Of `exited`, the jobs whose worker survived the exit and was kept.
        #[serde(default)]
        pub survived_exits: u64,
        #[serde(default)]
        pub crashed: u64,
        #[serde(default)]
        pub lost: u64,
        #[serde(default)]
        pub cancelled: u64,
        /// This image's fallbacks, by reason.
        #[serde(default)]
        pub fallbacks: std::collections::HashMap<String, u64>,
        /// Median, p90 and maximum of a warm job's time at the server, ms.
        #[serde(default)]
        pub ms: [f64; 3],
        pub idle_workers: Vec<WorkerStatus>,
        /// This pool's resets by phase, with their distribution.
        #[serde(default)]
        pub resets: ResetTotals,
    }

    #[derive(Debug, Clone, Default, Serialize, Deserialize)]
    pub struct WorkerStatus {
        pub pid: u32,
        pub jobs: u64,
        pub handles: u32,
        pub working_set: u64,
        pub private_bytes: u64,
    }

    /// The exit code a client should exit with for a worker's result.
    pub fn exit_code_of(result: &JobResult) -> (u32, &'static str) {
        match &result.outcome {
            JobOutcome::Returned => (result.exit_code as u32, "returned"),
            JobOutcome::Exited { code, .. } => (*code, "exited"),
            JobOutcome::Crashed { code } => (*code, "crashed"),
        }
    }
}

/// What `buildozer ninja` tells the hook it loads into `ninja.exe`.
///
/// It travels in one environment variable, [`HOOK_VAR`](ninja::HOOK_VAR), which the
/// hook reads and deletes from ninja's environment before ninja starts its first
/// process, so that every command sees the environment it would see under plain ninja.
pub mod ninja {
    use super::*;

    /// The variable holding the [`HookConfig`], as JSON.
    pub const HOOK_VAR: &str = "BUILDOZER_NINJA_HOOK";

    /// The imports of `ninja.exe` the hook redirects, all from `KERNEL32.dll`: every
    /// one or none. `buildozer ninja` checks the file for them before it starts
    /// anything, so that a ninja without them runs plain with a reason.
    pub const HOOKED: [&str; 5] =
        ["CreateProcessA", "CloseHandle", "GetExitCodeProcess", "GetProcessId", "GenerateConsoleCtrlEvent"];

    #[derive(Debug, Clone, Default, Serialize, Deserialize)]
    pub struct HookConfig {
        /// The server's pipe, full name.
        pub pipe: String,
        /// A file the hook appends one JSON line to per `CreateProcessA` call, for
        /// `buildozer ninja`'s summary.
        #[serde(default)]
        pub stats: Option<String>,
        /// The user's log (`BUILDOZER_NINJA_LOG`): the same lines.
        #[serde(default)]
        pub log: Option<String>,
        /// Programs never to send to the server, by file name, lower case, without
        /// `.exe` (`BUILDOZER_NINJA_EXCLUDE`).
        #[serde(default)]
        pub exclude: Vec<String>,
        /// Run `cmake -E copy`, `copy_if_different` and `cmake_transform_depfile`
        /// with cmake.exe even in a `cmd.exe /C` line the hook interprets
        /// (`BUILDOZER_NINJA_REAL_CMAKE`).
        #[serde(default)]
        pub real_cmake: bool,
        /// Why every `cmd.exe /C` line goes to the real cmd.exe, when one does: the
        /// user's cmd.exe has an AutoRun command, or its extensions are off.
        #[serde(default)]
        pub cmd_refused: Option<String>,
    }
}

/// Length-prefixed JSON over a byte stream.
///
/// JSON because both ends already have serde and the message rate is one round
/// trip per *compile* — a scale where a wire format's cost is unmeasurable and its
/// debuggability is worth real money. The 4-byte length prefix is what makes it
/// framable on a pipe, where a read can return any prefix of a message.
pub mod wire {
    use super::*;

    /// Refuse to allocate for an absurd length. A framing desync shows up as a
    /// garbage length first, and this is what turns that into an error instead of
    /// an out-of-memory abort.
    ///
    /// Far above any honest message: the largest is a [`JobRequest`], which carries a
    /// command line and an environment.
    const MAX_FRAME: u32 = 128 * 1024 * 1024;

    pub fn send<W: Write, T: Serialize>(w: &mut W, msg: &T) -> io::Result<()> {
        let body = serde_json::to_vec(msg).map_err(io::Error::other)?;
        let len = u32::try_from(body.len())
            .map_err(|_| io::Error::other("message larger than 4 GiB"))?;
        // One write for header + body: on a pipe, two writes can interleave with
        // another writer's, and a torn frame is unrecoverable.
        let mut frame = Vec::with_capacity(4 + body.len());
        frame.extend_from_slice(&len.to_le_bytes());
        frame.extend_from_slice(&body);
        w.write_all(&frame)?;
        w.flush()
    }

    /// Read one message, or `None` at a clean end of stream.
    ///
    /// A clean EOF means the peer closed the pipe, which for the host is how a
    /// worker's death is observed and is not by itself an error.
    pub fn recv<R: Read, T: DeserializeOwned>(r: &mut R) -> io::Result<Option<T>> {
        let mut header = [0u8; 4];
        if !read_exact_or_eof(r, &mut header)? {
            return Ok(None);
        }
        let len = u32::from_le_bytes(header);
        if len > MAX_FRAME {
            return Err(io::Error::other(format!(
                "frame length {len} exceeds the {MAX_FRAME}-byte limit — desynchronized pipe?"
            )));
        }
        let mut body = vec![0u8; len as usize];
        if !read_exact_or_eof(r, &mut body)? {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "pipe closed mid-message",
            ));
        }
        serde_json::from_slice(&body).map(Some).map_err(io::Error::other)
    }

    /// `read_exact`, but distinguishing "nothing at all" from "a partial message".
    fn read_exact_or_eof<R: Read>(r: &mut R, buf: &mut [u8]) -> io::Result<bool> {
        let mut filled = 0;
        while filled < buf.len() {
            match r.read(&mut buf[filled..]) {
                Ok(0) if filled == 0 => return Ok(false),
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "pipe closed mid-frame",
                    ))
                }
                Ok(n) => filled += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reset_totals_sum_phases_and_bucket_whole_resets() {
        let reset = |wall: f64, cpu: f64| ResetStats {
            closed_handles: 2,
            phases: Some(ResetPhases {
                wall_ms: [wall / 8.0; RESET_PHASES.len()],
                cpu_ms: [cpu / 8.0; RESET_PHASES.len()],
                total_wall_ms: wall,
                total_cpu_ms: cpu,
                restored_bytes: [1, 2, 3],
                written_bytes: [0, 1, 1],
                changed_pages: 4,
                ..Default::default()
            }),
            ..Default::default()
        };
        let mut a = ResetTotals::default();
        a.add(&reset(0.1, 0.1)); // first bucket
        a.add(&reset(5.0, 3.0)); // <8 and <4
        a.add(&ResetStats::default()); // no phases: not counted
        a.add(&reset(1000.0, 1.0)); // the last bucket, and <2
        assert_eq!(a.count, 3);
        assert_eq!(a.wall_hist.iter().sum::<u64>(), 3);
        assert_eq!((a.wall_hist[0], a.wall_hist[5], a.wall_hist[RESET_HISTOGRAM_MS.len()]), (1, 1, 1));
        assert_eq!((a.cpu_hist[0], a.cpu_hist[3], a.cpu_hist[4]), (1, 1, 1));
        assert_eq!(a.max_wall_ms, 1000.0);
        assert!((a.total_wall_ms - 1005.1).abs() < 1e-9);
        assert!((a.wall_ms.iter().sum::<f64>() - a.total_wall_ms).abs() < 1e-9);
        assert_eq!((a.restored_bytes, a.written_bytes, a.changed_pages, a.closed_handles), ([3, 6, 9], [0, 3, 3], 12, 6));
    }

    #[test]
    fn only_a_clean_return_keeps_the_worker() {
        assert!(!JobOutcome::Returned.retires());
        assert!(JobOutcome::Exited { api: "ExitProcess".into(), code: 1, survived: false }.retires());
        assert!(JobOutcome::Crashed { code: 0xC0000005 }.retires());
    }

    #[test]
    fn a_survived_exit_keeps_the_worker_and_old_results_still_parse() {
        let kept = JobOutcome::Exited { api: "exit".into(), code: 1, survived: true };
        assert!(!kept.retires());
        // Written by a bootstrap that predates survival: an exit that ended the worker.
        let old: JobOutcome = serde_json::from_str(r#"{"Exited":{"api":"ExitProcess","code":3}}"#).unwrap();
        assert_eq!(old, JobOutcome::Exited { api: "ExitProcess".into(), code: 3, survived: false });
        assert!(old.retires());
        let r = result(JobOutcome::Exited { api: "exit".into(), code: 2, survived: true });
        assert_eq!(serve::exit_code_of(&r), (2, "exited"));
    }

    fn result(outcome: JobOutcome) -> JobResult {
        JobResult {
            id: 1,
            exit_code: 0,
            duration_ms: 0.0,
            outcome,
            qpc: None,
            children: Vec::new(),
        }
    }

    #[test]
    fn frames_round_trip_and_a_closed_stream_ends_cleanly() {
        let mut buf: Vec<u8> = Vec::new();
        wire::send(&mut buf, &HostToWorker::Shutdown).unwrap();
        let job = JobRequest {
            id: 1,
            argv: vec![r"C:\t\bin\clang-cl.exe".into()],
            cwd: PathBuf::from(r"C:\build"),
            impersonate: None,
            stdio: [4, 8, 12],
            env_block: vec!["A=1".into()],
            command_line: None,
            job_only_env: vec![],
        };
        wire::send(&mut buf, &HostToWorker::Run(job)).unwrap();

        let mut r = buf.as_slice();
        assert!(matches!(
            wire::recv::<_, HostToWorker>(&mut r).unwrap(),
            Some(HostToWorker::Shutdown)
        ));
        assert!(matches!(
            wire::recv::<_, HostToWorker>(&mut r).unwrap(),
            Some(HostToWorker::Run(_))
        ));
        // Clean end of stream, not an error: this is how a worker's exit is seen.
        assert!(wire::recv::<_, HostToWorker>(&mut r).unwrap().is_none());
    }

    #[test]
    fn a_truncated_frame_is_an_error_not_an_end_of_stream() {
        // Otherwise a worker dying mid-write would look like an orderly shutdown
        // and the job would be silently lost.
        let mut buf: Vec<u8> = Vec::new();
        wire::send(&mut buf, &HostToWorker::Shutdown).unwrap();
        buf.truncate(buf.len() - 1);
        let mut r = buf.as_slice();
        assert!(wire::recv::<_, HostToWorker>(&mut r).is_err());
    }

    #[test]
    fn an_absurd_length_is_rejected_before_it_allocates() {
        let mut frame = u32::MAX.to_le_bytes().to_vec();
        frame.extend_from_slice(b"{}");
        let mut r = frame.as_slice();
        assert!(wire::recv::<_, HostToWorker>(&mut r).is_err());
    }

    #[test]
    fn the_serve_protocol_has_the_json_shape_the_design_document_gives_in_section_4_6() {
        // A Python client writes these by hand, so the field names and the "kind"
        // tag are the interface, not an implementation detail.
        let text = r#"{"kind":"run","version":1,"program":"C:\\t\\opt.exe","argv":["opt","-S"],
            "cwd":"C:\\w","env":["A=1","=C:=C:\\w"],"stdin":4,"stdout":8,"stderr":12}"#;
        match serde_json::from_str::<serve::Request>(text).unwrap() {
            serve::Request::Run(r) => {
                assert_eq!((r.version, r.stdin, r.stdout, r.stderr), (1, 4, 8, 12));
                assert_eq!((r.program.as_str(), r.cwd.as_str()), ("C:\\t\\opt.exe", "C:\\w"));
                assert_eq!(r.argv, ["opt", "-S"]);
                assert_eq!(r.env, ["A=1", "=C:=C:\\w"]);
                assert!(r.command_line.is_none() && r.job_only_env.is_empty() && !r.exit_event);
            }
            other => panic!("{other:?}"),
        }
        // The optional fields.
        let text = r#"{"kind":"run","version":1,"program":"p","argv":["p"],"cwd":"c","env":[],
            "stdin":4,"stdout":8,"stderr":12,"command_line":"p -S","job_only_env":["B"],"exit_event":true}"#;
        match serde_json::from_str::<serve::Request>(text).unwrap() {
            serve::Request::Run(r) => {
                assert_eq!(r.command_line.as_deref(), Some("p -S"));
                assert_eq!(r.job_only_env, ["B"]);
                assert!(r.exit_event);
            }
            other => panic!("{other:?}"),
        }
        assert!(matches!(serde_json::from_str(r#"{"kind":"status"}"#).unwrap(), serve::Request::Status));
        assert!(matches!(serde_json::from_str(r#"{"kind":"stop"}"#).unwrap(), serve::Request::Stop));
        let j = |r: &serve::Reply| serde_json::to_string(r).unwrap();
        assert_eq!(j(&serve::Reply::Accepted { worker_pid: 7, exit_event: None }), r#"{"kind":"accepted","worker_pid":7}"#);
        assert_eq!(j(&serve::Reply::Fallback { reason: "x".into() }), r#"{"kind":"fallback","reason":"x"}"#);
        assert_eq!(
            j(&serve::Reply::Exit { code: 0xC000_001D, outcome: "crashed".into(), ms: 1.5, timing: None }),
            r#"{"kind":"exit","code":3221225501,"outcome":"crashed","ms":1.5}"#
        );
        assert_eq!(j(&serve::Reply::Error { message: "x".into() }), r#"{"kind":"error","message":"x"}"#);
        assert!(j(&serve::Reply::Status(Default::default())).starts_with(r#"{"kind":"status","pid":0,"#));
        assert_eq!(j(&serve::Reply::Stopping), r#"{"kind":"stopping"}"#);
    }

    #[test]
    fn a_crash_code_reaches_the_client_whole() {
        let mut r = JobResult {
            id: 1,
            exit_code: -1073741795,
            duration_ms: 0.0,
            outcome: JobOutcome::Crashed { code: 0xC000_001D },
            qpc: None,
            children: Vec::new(),
        };
        assert_eq!(serve::exit_code_of(&r), (0xC000_001D, "crashed"));
        r.outcome = JobOutcome::Returned;
        r.exit_code = -1;
        assert_eq!(serve::exit_code_of(&r), (u32::MAX, "returned"));
    }

    #[test]
    fn pipe_names_take_a_bare_name_or_a_full_path() {
        assert_eq!(serve::full_pipe_name("x"), r"\\.\pipe\x");
        assert_eq!(serve::full_pipe_name(r"\\.\pipe\y"), r"\\.\pipe\y");
    }
}
