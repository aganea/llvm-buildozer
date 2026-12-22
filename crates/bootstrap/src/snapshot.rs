//! Post-init snapshot and between-job restore of everything mutable that the tool
//! can reach.
//!
//! Taken when the host says so — after the static constructors have run and every
//! IAT hook is installed; `buildozer serve` asks before the first job. Restored after
//! every job. Together with [`crate::heap`] this is the between-job reset: that
//! module hands the pages back to the OS, this one puts the bookkeeping into a state
//! that agrees they were never there.
//!
//! # What is captured, and why the third item is necessary
//!
//! 1. **Every writable section of the main image.** For an LLVM tool that is `.data`
//!    (sized by `VirtualSize`, because the linker folds BSS into it and
//!    `SizeOfRawData` would omit every zero-initialized global), `.fptable` and the
//!    `.tls` template: a few megabytes for a large tool such as `clang-cl`.
//!    Restoring whole sections resets `cl::opt` values and every other mutable
//!    global without naming any of them, which is what makes
//!    `cl::ResetAllOptionOccurrences` unnecessary rather than merely optional.
//! 2. **The serve thread's static-TLS block.** rpmalloc's thread heap pointer is
//!    `_Thread_local heap_t *` with `tls_model("initial-exec")`, so it lives here
//!    and not in `.data`. The `.tls` *section* is only the template every new
//!    thread is copied from; restoring it alone would change nothing about the
//!    thread actually running jobs.
//! 3. **The contents of every pinned reservation** — the rpmalloc pool as it stood
//!    at snapshot time.
//! 4. **The private heap**, for an image whose static C runtime
//!    allocates from the process heap: its blocks and its bookkeeping, which live in
//!    one range, up to its bump pointer. Restored with the pool, and what the job
//!    committed above it is given back afterwards ([`crate::private_heap`]).
//!
//! The third one is the reason this is not a two-hundred-line module. rpmalloc's
//! bookkeeping looks like file-scope `static`s — `_memory_span_cache[]`,
//! `_memory_global_reserve*`, `_memory_heaps[]`, `_memory_orphan_heaps` — which
//! suggests that restoring `.data` restores the allocator. It does not.
//! `_memory_heaps[]` holds `heap_t *`, and
//! `_rpmalloc_heap_allocate_new` carves those `heap_t`s **out of a mapped span**
//! ([rpmalloc.c:2131](../../llvm-project/llvm/lib/Support/rpmalloc/rpmalloc.c#L2131));
//! every `span_t` header likewise sits at the start of the span it describes. So a
//! `.data`-only restore puts back a *pointer* to a `heap_t` whose free lists,
//! partial spans and span cache still describe the job that just ended — including
//! spans [`crate::heap::reclaim`] is about to unmap. The next allocation would walk
//! into released memory. Restoring the pool's contents is what closes that, and it
//! is why the pool has to be small.
//!
//! # Why that makes the snapshot point a measurement rather than a rule
//!
//! A snapshot taken *after* a warm-up job would let later jobs allocate inside an
//! already-hot pool. With the pool's contents in the snapshot, that trade has a
//! price on both sides: a bigger pinned pool keeps more warmth but every reset
//! restores it. Snapshot before
//! the first job and the pool is a few megabytes, so a reset is well under a
//! millisecond — but each job re-maps and re-faults its own working set. Snapshot
//! after one real translation unit and the pool is tens of megabytes, so jobs
//! allocate warm but every reset pays for it.
//!
//! Neither is obviously right, so the host chooses when to ask. `buildozer serve`
//! asks before the first job: measured, the two costs roughly cancel, and the larger
//! pool's memory does not (docs/design.md, section 9).
//!
//! # What is deliberately *not* captured
//!
//! * **`.text` and `.rdata`.** Not writable, so not captured — which is what keeps
//!   the one-shot entry patch (already lifted, leaving `.text` byte-identical to
//!   what shipped) and the IAT hooks out of the restore's reach. On this image the
//!   IAT is in read-only `.rdata`, so a restore could not undo a hook even if the
//!   ordering were wrong; installing hooks before the snapshot keeps that true for
//!   an image that puts its IAT somewhere writable.
//! * **Mapped file views.** Their contents belong to a file. They are pinned so a
//!   pre-snapshot view cannot vanish under restored metadata, but writing bytes
//!   back into a file mapping would be wrong even where it is possible.
//! * **The environment block.** It lives in the PEB, outside every section, and
//!   [`crate::serve`] restores its own per-job delta explicitly.
//! * **Other threads' stacks and TLS.** Not reachable, and not needed — a reset is
//!   *refused* rather than attempted when a thread outlives a job. See
//!   [`crate::heap`]'s thread guard.
//! * **This DLL's own state.** Rust's allocator uses the process heap and our
//!   statics are in our own module's sections, so the saved real-API pointers and
//!   the region table survive a restore by construction.
//! * **Handles.** They are not memory. The ones a job opened and left open are
//!   closed by [`crate::handles`] as the last step of the reset, which
//!   is sound only because of what the restore has just done: no image code can
//!   still hold a value it obtained after the snapshot.

use core::ffi::c_void;
use std::sync::Mutex;

use buildozer_common::{ResetPhases, ResetStats, SnapshotInfo};
use windows_sys::Win32::System::Memory::{
    VirtualQuery, MEMORY_BASIC_INFORMATION, MEM_COMMIT, PAGE_EXECUTE_READWRITE,
    PAGE_EXECUTE_WRITECOPY, PAGE_GUARD, PAGE_NOCACHE, PAGE_READWRITE, PAGE_WRITECOMBINE,
    PAGE_WRITECOPY,
};

use crate::image;

/// Refuse to arm above this. A snapshot is read back on every job, so an enormous
/// one is not a memory problem so much as a promise to be slower than the cold
/// process it replaces. Hitting this means that start-up, or a job run before the
/// snapshot, allocated something far larger than a translation unit needs.
const MAX_SNAPSHOT_BYTES: usize = 512 * 1024 * 1024;

/// One captured byte range: where it lives, and where its bytes are in the blob.
struct Range {
    addr: usize,
    offset: usize,
    len: usize,
    /// Where this range's pages start in [`Snapshot::zero`].
    zero_from: usize,
}

/// The unit a restore compares in: a page. A page the job did not change is read
/// but not written; one it did is compared again a [`LINE`] at a time, and only the
/// lines that differ are written.
const CHUNK: usize = 4096;
const LINE: usize = 64;

/// The captured state, held as one contiguous blob plus descriptors.
///
/// One allocation rather than a `Vec<u8>` per range, because the restore is then a
/// walk over a linear source — thousands of small owned buffers would turn a
/// bandwidth-bound memcpy into a pointer chase.
struct Snapshot {
    blob: Vec<u8>,
    ranges: Vec<Range>,
    /// Where the TLS block's ranges and the pool's start in `ranges`: the sections
    /// come first, so the restore can time the three apart.
    tls_from: usize,
    pool_from: usize,
    /// One flag per [`CHUNK`] of each range: whether the snapshot's bytes there are
    /// all zero, so that the restore need only read the live page to know it agrees.
    zero: Vec<bool>,
}

static SNAPSHOT: Mutex<Option<Snapshot>> = Mutex::new(None);

fn lock() -> std::sync::MutexGuard<'static, Option<Snapshot>> {
    // A poisoned lock means a panic while holding it. The contents are bytes with
    // no invariant to violate, and refusing to reset from here would be worse.
    SNAPSHOT.lock().unwrap_or_else(|e| e.into_inner())
}

/// Whether a snapshot exists, i.e. whether jobs are being reset.
pub fn is_armed() -> bool {
    lock().is_some()
}

/// Capture the state and arm the between-job reset.
///
/// Never fails the worker: on any problem it reports `armed: false` with a reason,
/// the worker then refuses every job ([`crate::serve`]), and the image runs cold.
/// That is the right failure mode here for the same reason it is for the entry
/// patch: for a build tool, slow beats wrong.
pub fn arm() -> SnapshotInfo {
    let started = crate::serve::now_qpc();
    let mut info = SnapshotInfo::default();

    // An image allocating from the process heap is covered only by the private heap,
    // and only if it took over every heap import and nothing has slipped past it.
    if let Some(why) = crate::private_heap::refusal() {
        info.note = format!("not arming the reset: the image allocates from the process heap and {why}");
        log!(s "not arming the reset: ", s why);
        return info;
    }

    // Order matters: pinning must happen before anything is read, so that a
    // reservation appearing mid-capture is classified as this job's growth rather
    // than silently half-captured.
    let pinned = match crate::heap::pin_all() {
        Ok(p) => p,
        Err(why) => {
            info.note = format!("not arming the reset: {why}");
            log!(s "not arming the reset: ", s why);
            return info;
        }
    };

    let mut blob: Vec<u8> = Vec::new();
    let mut ranges: Vec<Range> = Vec::new();
    let stack = current_stack();

    // 1. Writable sections of the main image.
    let base = image::base();
    let Some(nt) = (unsafe { image::nt_headers(base) }) else {
        info.note = "not arming the reset: the image headers could not be read".into();
        return info;
    };
    unsafe {
        image::for_each_section(base, nt, |s| {
            if !s.is_writable() {
                return;
            }
            let before = blob.len();
            capture(s.addr as usize, s.addr as usize + s.size, stack, &mut ranges, &mut blob);
            let captured = (blob.len() - before) as u64;
            // A section the file says is writable but whose pages are not is worth a
            // line rather than a shrug: it means part of the mutable state the reset
            // is supposed to cover is not being covered, and the file's own
            // characteristics would have told you otherwise.
            if captured == 0 && s.size > 0 {
                let mut l = crate::log::Line::new();
                l.str("writable section ").bytes(s.name_bytes()).str(" captured nothing: ");
                l.dec(s.size as i64).str(" byte(s) at ").hex(s.addr as u64);
                l.str(", runtime state/protect ");
                let (state, protect) = query(s.addr as usize);
                l.hex(state as u64).str("/").hex(protect as u64);
                drop(l);
            }
            info.sections.push((
                String::from_utf8_lossy(s.name_bytes()).into_owned(),
                captured,
            ));
        })
    };

    // 2. The serve thread's static-TLS block.
    let tls_from = ranges.len();
    match tls_block() {
        Some((addr, len)) => {
            let before = blob.len();
            unsafe { capture(addr, addr + len, stack, &mut ranges, &mut blob) };
            info.tls_bytes = (blob.len() - before) as u64;
        }
        // Not fatal, and worth saying: without it rpmalloc's thread heap pointer
        // survives the reset while the heap it names is restored underneath it.
        None => {
            log!(s "could not locate the static-TLS block - the reset will not restore it");
            info.note = "the static-TLS block could not be located".into();
        }
    }

    // 3. The pinned pool's contents.
    let pool_before = blob.len();
    let pool_from = ranges.len();
    for p in &pinned {
        let end = unsafe { reservation_end(p.base) };
        unsafe { capture(p.base, end, stack, &mut ranges, &mut blob) };
    }
    info.pinned_regions = pinned.len() as u32;
    info.pinned_bytes = (blob.len() - pool_before) as u64;

    // 4. The private heap, when it is the image's allocator: restored with the pool,
    // which is what it is. See [`crate::private_heap`].
    if crate::private_heap::active() {
        match crate::private_heap::arm() {
            Ok((start, end)) => {
                let before = blob.len();
                unsafe { capture(start, end, stack, &mut ranges, &mut blob) };
                info.private_heap_bytes = (blob.len() - before) as u64;
                if info.private_heap_bytes != (end - start) as u64 {
                    info.note = "not arming the reset: the private heap could not be captured in full".into();
                    log!(s "not arming the reset: the private heap could not be captured in full");
                    return info;
                }
            }
            Err(why) => {
                info.note = format!("not arming the reset: {why}");
                log!(s "not arming the reset: ", s why);
                return info;
            }
        }
    }
    info.total_bytes = blob.len() as u64;

    if blob.len() > MAX_SNAPSHOT_BYTES {
        info.note = format!(
            "not arming the reset: the snapshot would be {} MB, over the {} MB limit",
            blob.len() / (1024 * 1024),
            MAX_SNAPSHOT_BYTES / (1024 * 1024)
        );
        log!(s "not arming the reset: the snapshot is too large");
        return info;
    }

    let zero = zero_chunks(&blob, &mut ranges);
    info.zero_bytes = zero.1;
    *lock() = Some(Snapshot { blob, ranges, tls_from, pool_from, zero: zero.0 });
    calibrate_cycles();

    // Only here, on the success path, and that placement is load-bearing: a handle is
    // only closed by a reset on the strength of the restore having erased every
    // reference to it, so nothing is tracked unless there is a snapshot to restore.
    crate::handles::arm();
    // And thread-pool work objects are only emulated where a reset will join the
    // threads that run them.
    crate::threadpool::arm();

    info.armed = true;
    info.threads_tracked = crate::heap::threads_are_tracked();
    info.took_ms = crate::serve::elapsed_ms_since(started);

    let mut l = crate::log::Line::new();
    l.str("snapshot armed: ").dec((info.total_bytes / 1024) as i64).str(" KB in ");
    l.dec(info.sections.len() as i64).str(" section(s) + TLS + ");
    l.dec(info.pinned_regions as i64).str(" pinned region(s), ");
    l.dec((info.zero_bytes / 1024) as i64).str(" KB of it zero pages; ");
    if crate::private_heap::active() {
        l.str("private heap ").dec((info.private_heap_bytes / 1024) as i64).str(" KB, ");
        l.dec((crate::private_heap::kept_bytes() >> 20) as i64).str(" MB of a job's growth kept; ");
    }
    crate::heap::describe(&mut l);
    drop(l);

    info
}

/// Put everything back, and give this job's memory to the OS.
///
/// `Err` means the worker must be retired: the reset could not be performed
/// soundly, so the alternative to a relaunch is corruption. The caller reports the
/// reason with the job so it is diagnosable rather than a mysterious extra launch.
pub fn reset() -> Result<Option<ResetStats>, String> {
    let guard = lock();
    let Some(snapshot) = guard.as_ref() else {
        // No snapshot: no reset, and not an error. `None` rather than a zeroed
        // `ResetStats`, so a report can tell "the reset did nothing" apart from
        // "there is no reset".
        return Ok(None);
    };

    // Phase boundaries, for [`ResetPhases`]: a clock reading and this thread's cycles
    // at each. Two syscalls a boundary, a few microseconds a reset.
    let faults_before = page_faults();
    let m0 = Mark::now();
    if let Some(why) = refusal() {
        return Err(why);
    }
    let m1 = Mark::now();
    // Thread-pool work objects the job used ran on threads of [`crate::threadpool`]'s.
    // Stop them and join them before anything is touched: a thread that ended during
    // the job left nothing behind, one still running would be the case above.
    if let Err(why) = crate::threadpool::quiesce() {
        crate::threadpool::resume();
        return Err(format!("{why}, so the worker is retired rather than reset"));
    }
    let m2 = Mark::now();
    // Asked again, because the job's callbacks ran until the line above: one may have
    // started a thread, or reached a pool the emulation does not cover.
    if let Some(why) = refusal() {
        crate::threadpool::resume();
        return Err(why);
    }
    let m3 = Mark::now();
    // The restore below makes the image forget every handle the emulation gave it.
    crate::threadpool::release();

    let m4 = Mark::now();
    let started = m4.qpc;

    // Reclaim first, then restore: hand back the pages, then put the bookkeeping
    // into the state that never knew about them. Nothing between the two allocates,
    // so the window in which they disagree contains no code that could notice.
    let reclaimed = crate::heap::reclaim();
    let m5 = Mark::now();
    let after_reclaim = m5.qpc;
    let faults_before_restore = page_faults();

    let (sections, sections_w, sections_p) = restore(snapshot, 0, snapshot.tls_from);
    let m6 = Mark::now();
    let (tls, tls_w, tls_p) = restore(snapshot, snapshot.tls_from, snapshot.pool_from);
    let m7 = Mark::now();
    let (pool, pool_w, pool_p) = restore(snapshot, snapshot.pool_from, snapshot.ranges.len());
    // The private heap's range was part of the pool's: its bump pointer is the
    // snapshot's again, so what the job committed above it can go.
    let heap_trimmed = match crate::private_heap::active() {
        true => crate::private_heap::trim(),
        false => 0,
    };
    let m8 = Mark::now();
    let after_restore = m8.qpc;
    let restored = sections + tls + pool;
    let restore_faults = page_faults().wrapping_sub(faults_before_restore);

    // Last, once memory is back at the snapshot: that is what makes it sound to close
    // what the job left open, since no image code can now hold one of those values.
    // See [`crate::handles`] for what is checked before each close.
    let handles = crate::handles::close_job_handles();
    let m9 = Mark::now();

    let cpm = cycles_per_ms();
    let span = |a: &Mark, b: &Mark| -> (f64, f64) {
        (
            crate::serve::elapsed_between(a.qpc, b.qpc),
            if cpm > 0.0 { b.cycles.wrapping_sub(a.cycles) as f64 / cpm } else { 0.0 },
        )
    };
    let spans = [
        (span(&m0, &m1).0 + span(&m2, &m3).0, span(&m0, &m1).1 + span(&m2, &m3).1),
        span(&m1, &m2),
        span(&m3, &m4),
        span(&m4, &m5),
        span(&m5, &m6),
        span(&m6, &m7),
        span(&m7, &m8),
        span(&m8, &m9),
    ];
    let whole = span(&m0, &m9);
    let phases = ResetPhases {
        wall_ms: spans.map(|s| s.0),
        cpu_ms: spans.map(|s| s.1),
        total_wall_ms: whole.0,
        total_cpu_ms: whole.1,
        page_faults: page_faults().wrapping_sub(faults_before),
        restore_page_faults: restore_faults,
        restored_bytes: [sections, tls, pool],
        written_bytes: [sections_w, tls_w, pool_w],
        changed_pages: sections_p + tls_p + pool_p,
    };

    Ok(Some(ResetStats {
        reset_ms: crate::serve::elapsed_between(started, m9.qpc),
        reclaim_ms: crate::serve::elapsed_between(started, after_reclaim),
        restore_ms: crate::serve::elapsed_between(after_reclaim, after_restore),
        close_ms: crate::serve::elapsed_between(after_restore, m9.qpc),
        phases: Some(phases),
        restored_bytes: restored,
        released_regions: reclaimed.regions,
        released_bytes: reclaimed.bytes,
        heap_decommitted_bytes: heap_trimmed,
        unmapped_views: reclaimed.views,
        release_failures: reclaimed.failures,
        denied_frees: crate::heap::denied_frees(),
        closed_handles: handles.closed,
        unverified_handles: handles.unverified,
        untracked_handles: handles.untracked,
    }))
}

/// Put `ranges[from..to]` back to the snapshot's bytes: `(bytes covered, bytes
/// written)`.
///
/// # Why compare rather than copy
///
/// The bytes in memory afterwards are the snapshot's either way. What differs is
/// the memory traffic, and under load that is the whole cost. A copy reads the
/// snapshot and writes every line of the destination. The comparison reads the live
/// page, reads the snapshot's only where it is not all zero (94% of an LLVM tool's
/// 6.5 MB snapshot is zero pages: BSS and the rpmalloc pool's untouched spans), and
/// writes only the lines the job changed (about 5%). With 32 clients of small LLVM
/// tools on a 16-core machine with two channels of DDR4-2133, a copying reset takes
/// 0.54 ms alone and 6.3 ms under the load, nearly all of it processor time stalled
/// on memory, not waiting; a comparing one 0.37 and 2.1 ms (docs/design.md,
/// section 9).
fn restore(s: &Snapshot, from: usize, to: usize) -> (u64, u64, u32) {
    let mut covered = 0u64;
    let mut written = 0u64;
    let mut changed = 0u32;
    for r in &s.ranges[from..to] {
        let src = &s.blob[r.offset..r.offset + r.len];
        let dst = r.addr as *mut u8;
        covered += r.len as u64;
        for (k, off) in (0..r.len).step_by(CHUNK).enumerate() {
            let n = CHUNK.min(r.len - off);
            let at = unsafe { dst.add(off) };
            let w = if s.zero[r.zero_from + k] {
                unsafe { zero_differing_lines(at, n) }
            } else {
                unsafe { copy_differing_lines(&src[off..off + n], at) }
            };
            written += w;
            changed += (w > 0) as u32;
        }
    }
    (covered, written, changed)
}

/// Write the lines of `src` that differ at `dst` over them; the bytes written.
///
/// # Safety
/// `dst` must be valid for reads and writes of `src.len()` bytes, and not overlap it.
unsafe fn copy_differing_lines(src: &[u8], dst: *mut u8) -> u64 {
    // The common case first: a page the job did not change, one `memcmp`.
    if unsafe { core::slice::from_raw_parts(dst, src.len()) } == src {
        return 0;
    }
    let mut written = 0u64;
    for off in (0..src.len()).step_by(LINE) {
        let n = LINE.min(src.len() - off);
        let line = &src[off..off + n];
        let at = unsafe { dst.add(off) };
        if unsafe { core::slice::from_raw_parts(at, n) } != line {
            unsafe { core::ptr::copy_nonoverlapping(line.as_ptr(), at, n) };
            written += n as u64;
        }
    }
    written
}

/// Zero the lines of `[dst, dst + len)` that are not all zero; the bytes written.
///
/// # Safety
/// `dst` must be valid for reads and writes of `len` bytes.
unsafe fn zero_differing_lines(dst: *mut u8, len: usize) -> u64 {
    if is_zero(unsafe { core::slice::from_raw_parts(dst, len) }) {
        return 0;
    }
    let mut written = 0u64;
    for off in (0..len).step_by(LINE) {
        let n = LINE.min(len - off);
        let at = unsafe { dst.add(off) };
        if !is_zero(unsafe { core::slice::from_raw_parts(at, n) }) {
            unsafe { core::ptr::write_bytes(at, 0, n) };
            written += n as u64;
        }
    }
    written
}

/// Whether every byte of `b` is zero. Eight bytes at a time, or'ed together a line
/// at a time, which the compiler turns into vector loads.
fn is_zero(b: &[u8]) -> bool {
    let mut lines = b.chunks_exact(LINE);
    for l in &mut lines {
        let mut acc = 0u64;
        for w in l.chunks_exact(8) {
            acc |= u64::from_ne_bytes(w.try_into().unwrap());
        }
        if acc != 0 {
            return false;
        }
    }
    lines.remainder().iter().all(|&x| x == 0)
}

/// Mark each [`CHUNK`] of each range that is all zero in the snapshot, setting each
/// range's `zero_from`: the flags, and the bytes they cover.
fn zero_chunks(blob: &[u8], ranges: &mut [Range]) -> (Vec<bool>, u64) {
    let mut flags = Vec::new();
    let mut bytes = 0u64;
    for r in ranges.iter_mut() {
        r.zero_from = flags.len();
        for off in (0..r.len).step_by(CHUNK) {
            let n = CHUNK.min(r.len - off);
            let z = is_zero(&blob[r.offset + off..r.offset + off + n]);
            if z {
                bytes += n as u64;
            }
            flags.push(z);
        }
    }
    (flags, bytes)
}

// ---------------------------------------------------------------------------
// Timing the reset's phases
// ---------------------------------------------------------------------------

/// One phase boundary: the clock, and the cycles this thread has run so far.
struct Mark {
    qpc: i64,
    cycles: u64,
}

impl Mark {
    fn now() -> Mark {
        Mark { qpc: crate::serve::now_qpc(), cycles: thread_cycles() }
    }
}

/// `QueryThreadCycleTime` of the current thread: the reference-clock (TSC) ticks it
/// has run, kernel time included, waits not.
fn thread_cycles() -> u64 {
    use windows_sys::Win32::System::Threading::GetCurrentThread;
    use windows_sys::Win32::System::WindowsProgramming::QueryThreadCycleTime;
    let mut c = 0u64;
    unsafe { QueryThreadCycleTime(GetCurrentThread(), &mut c) };
    c
}

/// The process's page-fault count, soft faults included; 0 if it cannot be read.
fn page_faults() -> u32 {
    use windows_sys::Win32::System::ProcessStatus::{K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS};
    use windows_sys::Win32::System::Threading::GetCurrentProcess;
    let mut c: PROCESS_MEMORY_COUNTERS = unsafe { core::mem::zeroed() };
    let size = core::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
    match unsafe { K32GetProcessMemoryInfo(GetCurrentProcess(), &mut c, size) } {
        0 => 0,
        _ => c.PageFaultCount,
    }
}

/// A reading of the time-stamp counter and the clock together, taken when the
/// snapshot is armed. The cycles `QueryThreadCycleTime` reports are time-stamp
/// counter ticks (checked by a test below), so their rate is the counter's, and the
/// interval since this reading measures it without a calibration loop.
static CALIBRATION: Mutex<Option<(u64, i64)>> = Mutex::new(None);

fn calibrate_cycles() {
    let tsc = unsafe { core::arch::x86_64::_rdtsc() };
    *CALIBRATION.lock().unwrap_or_else(|e| e.into_inner()) = Some((tsc, crate::serve::now_qpc()));
}

/// Time-stamp counter ticks per millisecond, from the interval since
/// [`calibrate_cycles`]; 0 until that interval is long enough to say.
fn cycles_per_ms() -> f64 {
    let Some((tsc0, qpc0)) = *CALIBRATION.lock().unwrap_or_else(|e| e.into_inner()) else {
        return 0.0;
    };
    let tsc = unsafe { core::arch::x86_64::_rdtsc() };
    let ms = crate::serve::elapsed_ms_since(qpc0);
    // A clock tick is 100 ns, so a millisecond already pins the rate to 1e-4.
    if ms < 1.0 {
        return 0.0;
    }
    tsc.wrapping_sub(tsc0) as f64 / ms
}

/// Why a reset must not run, if it must not: a thread of the job is alive, or the job
/// handed work to a thread pool whose threads the reset cannot see.
fn refusal() -> Option<String> {
    // The one thing a restore cannot survive. rpmalloc gives every thread its own
    // `heap_t` in `initial-exec` TLS, and only the serve thread's TLS block is
    // captured — so a thread started since the snapshot and still running holds a
    // pointer into memory `reclaim` is about to release, and there is nothing to fix
    // it up with. `llvm::parallel`'s executor threads live until the process exits,
    // so any job that used it lands here.
    match crate::heap::live_threads_since_snapshot() {
        Ok(0) => {}
        Ok(n) => {
            return Some(format!(
                "{n} thread(s) started during this job are still running; their rpmalloc heaps \
                 are outside the snapshot, so the worker is retired rather than reset"
            ))
        }
        Err(why) => {
            return Some(format!(
                "a reset cannot be shown to be safe ({why}), so the worker is retired instead"
            ))
        }
    }
    // And for what the private heap saw and the restore cannot undo: a block of the
    // process heap freed, a heap function looked up that it does not answer.
    if let Some(why) = crate::private_heap::noted() {
        return Some(format!("{why}, so the worker is retired rather than reset"));
    }
    // The same for threads a real thread pool runs: they are not created through the
    // `CreateThread` import, and they outlive the job. Work objects the emulation took
    // ([`crate::threadpool`]) do not set this.
    crate::heap::pooled_work_since_snapshot()
        .map(|why| format!("{why}, so the worker is retired rather than reset"))
}

// ---------------------------------------------------------------------------
// Capture
// ---------------------------------------------------------------------------

/// Copy the committed, writable, non-guard parts of `[start, end)` into `blob`.
///
/// `VirtualQuery` rather than a straight read of the whole range, and every clause
/// of that earns its place:
///
/// * **Committed** — a reservation can be partly uncommitted, and reading an
///   uncommitted page is an access violation, not a zero.
/// * **Writable** — anything we cannot write back is not worth reading, and
///   capturing it would make the restore fault instead of the capture.
/// * **Non-guard** — touching a guard page raises `STATUS_GUARD_PAGE_VIOLATION`
///   and, for a stack, silently consumes the guard that would have grown it.
unsafe fn capture(
    start: usize,
    end: usize,
    stack: (usize, usize),
    ranges: &mut Vec<Range>,
    blob: &mut Vec<u8>,
) {
    let mut addr = start;
    while addr < end {
        let mut mbi: MEMORY_BASIC_INFORMATION = unsafe { core::mem::zeroed() };
        let size = core::mem::size_of::<MEMORY_BASIC_INFORMATION>();
        if unsafe { VirtualQuery(addr as *const c_void, &mut mbi, size) } != size {
            return;
        }
        let region_start = mbi.BaseAddress as usize;
        let region_end = region_start.saturating_add(mbi.RegionSize);
        if region_end <= addr {
            return; // no forward progress; refuse to spin
        }

        let from = addr.max(region_start);
        let to = region_end.min(end);
        if to > from && mbi.State == MEM_COMMIT && is_capturable(mbi.Protect) {
            // The guard that makes this whole module survivable. Our own stack is
            // never a tracked region, so this should be unreachable — but a restore
            // that overwrote the frame it is running in would be unattributable
            // memory corruption rather than a failed check.
            if overlaps((from, to), stack) {
                log!(s "refusing to capture a range overlapping the serve thread's stack");
            } else {
                let offset = blob.len();
                blob.extend_from_slice(unsafe {
                    core::slice::from_raw_parts(from as *const u8, to - from)
                });
                ranges.push(Range { addr: from, offset, len: to - from, zero_from: 0 });
            }
        }
        addr = region_end;
    }
}

/// The end of the reservation starting at `base`, by following `AllocationBase`.
///
/// Asked rather than remembered because the recorded size is the *requested* one:
/// `MEM_RESERVE` rounds up, rpmalloc over-allocates by a span for alignment, and
/// the reservation may have been committed and decommitted in pieces since. What
/// has to be captured is what is really there.
unsafe fn reservation_end(base: usize) -> usize {
    let mut addr = base;
    loop {
        let mut mbi: MEMORY_BASIC_INFORMATION = unsafe { core::mem::zeroed() };
        let size = core::mem::size_of::<MEMORY_BASIC_INFORMATION>();
        if unsafe { VirtualQuery(addr as *const c_void, &mut mbi, size) } != size {
            return addr;
        }
        // A different allocation base means we have walked off the end of this
        // reservation into the next one. A *free* region says the reservation is
        // gone, which the walk reports as "nothing here" rather than as an error.
        if mbi.AllocationBase as usize != base {
            return addr;
        }
        let next = (mbi.BaseAddress as usize).saturating_add(mbi.RegionSize);
        if next <= addr {
            return addr;
        }
        addr = next;
    }
}

/// `(State, Protect)` at `addr`, for diagnostics. `(0, 0)` if it cannot be queried.
///
/// Safe for any address: `VirtualQuery` is a question about the address space, not a
/// dereference, so an unmapped or nonsensical pointer is answered rather than faulted.
fn query(addr: usize) -> (u32, u32) {
    let mut mbi: MEMORY_BASIC_INFORMATION = unsafe { core::mem::zeroed() };
    let size = core::mem::size_of::<MEMORY_BASIC_INFORMATION>();
    if unsafe { VirtualQuery(addr as *const c_void, &mut mbi, size) } != size {
        return (0, 0);
    }
    (mbi.State, mbi.Protect)
}

/// Modifier bits that say something about caching or guarding rather than access.
const PROTECT_MODIFIERS: u32 = PAGE_GUARD | PAGE_NOCACHE | PAGE_WRITECOMBINE;

fn is_capturable(protect: u32) -> bool {
    if protect & PAGE_GUARD != 0 {
        return false;
    }
    matches!(
        protect & !PROTECT_MODIFIERS,
        PAGE_READWRITE | PAGE_EXECUTE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_WRITECOPY
    )
}

fn overlaps(a: (usize, usize), b: (usize, usize)) -> bool {
    a.0 < b.1 && b.0 < a.1
}

// ---------------------------------------------------------------------------
// The two things only the running thread can answer
// ---------------------------------------------------------------------------

/// This thread's static-TLS block: where the image's `initial-exec` thread-locals
/// actually live, as opposed to the template they were copied from.
///
/// The route is the one the compiler generates for a thread-local access, minus the
/// symbol: the TLS data directory names the address of the image's TLS *index*, and
/// the TEB's `ThreadLocalStoragePointer` is an array indexed by it. Size is the
/// template's raw extent plus its zero fill, which is what the loader allocated.
fn tls_block() -> Option<(usize, usize)> {
    let base = image::base();
    let nt = unsafe { image::nt_headers(base) }?;
    let (rva, _) = unsafe { image::data_directory(nt, image::DIR_TLS) };
    if rva == 0 {
        return None; // the image has no thread-locals at all
    }

    // IMAGE_TLS_DIRECTORY64. These four are *virtual addresses*, not RVAs, and the
    // loader has already relocated them, so they are absolute in this process.
    let dir = unsafe { base.add(rva as usize) };
    let raw_start = unsafe { image::read_u64(dir) } as usize;
    let raw_end = unsafe { image::read_u64(dir.add(8)) } as usize;
    let index_addr = unsafe { image::read_u64(dir.add(16)) } as usize;
    let zero_fill = unsafe { image::read_u32(dir.add(32)) } as usize;

    if index_addr == 0 || raw_end < raw_start {
        return None;
    }
    let len = (raw_end - raw_start) + zero_fill;
    if len == 0 {
        return None;
    }

    let index = unsafe { core::ptr::read_unaligned(index_addr as *const u32) } as usize;
    let slots = tls_slots();
    if slots.is_null() {
        return None;
    }
    let block = unsafe { *slots.add(index) };
    if block.is_null() {
        return None;
    }
    Some((block as usize, len))
}

/// `NtCurrentTeb()->ThreadLocalStoragePointer`.
///
/// Read straight out of the TEB because there is no API for it: `TlsGetValue`
/// answers for *dynamic* TLS, which is a different array, and the block we need is
/// the one `initial-exec` thread-locals — rpmalloc's thread heap among them — are
/// addressed through. On x64 the TEB is at the `gs` base and the field is at 0x58.
fn tls_slots() -> *const *mut u8 {
    let p: usize;
    unsafe {
        core::arch::asm!(
            "mov {}, gs:[0x58]",
            out(reg) p,
            options(nostack, preserves_flags, readonly),
        )
    };
    p as *const *mut u8
}

/// This thread's stack, as `(low, high)`, from the TIB at the start of the TEB.
///
/// Exact rather than probed with the address of a local, because the guard exists
/// to be trustworthy: `StackLimit` is the lowest committed page and `StackBase` the
/// top, so a range overlapping them is unambiguously part of this stack.
fn current_stack() -> (usize, usize) {
    let base: usize;
    let limit: usize;
    unsafe {
        core::arch::asm!(
            "mov {}, gs:[0x08]", // NT_TIB::StackBase — the high end
            out(reg) base,
            options(nostack, preserves_flags, readonly),
        );
        core::arch::asm!(
            "mov {}, gs:[0x10]", // NT_TIB::StackLimit — the low end
            out(reg) limit,
            options(nostack, preserves_flags, readonly),
        );
    }
    (limit, base)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_writable_non_guard_protections_are_captured() {
        assert!(is_capturable(PAGE_READWRITE));
        assert!(is_capturable(PAGE_WRITECOPY));
        assert!(is_capturable(PAGE_READWRITE | PAGE_NOCACHE), "modifiers are ignored");
        // Reading a guard page consumes the guard and raises an exception; for a
        // stack that also removes the thing that would have grown it.
        assert!(!is_capturable(PAGE_READWRITE | PAGE_GUARD));
        assert!(!is_capturable(0x02 /* PAGE_READONLY */), "nothing to write back");
        assert!(!is_capturable(0x01 /* PAGE_NOACCESS */));
    }

    #[test]
    fn overlap_is_half_open() {
        assert!(overlaps((10, 20), (15, 25)));
        assert!(overlaps((10, 20), (0, 11)));
        assert!(!overlaps((10, 20), (20, 30)), "touching is not overlapping");
        assert!(!overlaps((10, 20), (0, 10)));
    }

    #[test]
    fn the_stack_bounds_contain_a_local() {
        // If this ever fails, the TEB offsets are wrong and the guard in `capture`
        // is silently testing nothing.
        let local = 0u8;
        let addr = &local as *const u8 as usize;
        let (low, high) = current_stack();
        assert!(low < high, "StackLimit must be below StackBase");
        assert!(addr >= low && addr < high, "a local must be inside this thread's stack");
    }

    /// A snapshot of `live`'s ranges as they are now, the way `arm` builds one.
    fn snapshot_of(live: &mut [Vec<u8>]) -> Snapshot {
        let mut blob = Vec::new();
        let mut ranges = Vec::new();
        for l in live.iter_mut() {
            ranges.push(Range { addr: l.as_mut_ptr() as usize, offset: blob.len(), len: l.len(), zero_from: 0 });
            blob.extend_from_slice(l);
        }
        let (zero, _) = zero_chunks(&blob, &mut ranges);
        Snapshot { blob, ranges, tls_from: 0, pool_from: 0, zero }
    }

    #[test]
    fn a_restore_puts_back_every_byte_and_writes_only_what_changed() {
        // Ranges of odd lengths, so the last page and the last line are partial,
        // with pages that are all zero in the snapshot and pages that are not.
        let mut a: Vec<u8> = (0..3 * CHUNK + 100).map(|i| (i % 251) as u8).collect();
        a[CHUNK..2 * CHUNK].fill(0);
        let mut b = vec![0u8; 2 * CHUNK + 7];
        b[CHUNK + 3] = 9;
        let mut live = [a, b];
        let s = snapshot_of(&mut live);
        let want: Vec<Vec<u8>> = live.to_vec();
        let size = (want[0].len() + want[1].len()) as u64;
        let r = std::hint::black_box(restore(&s, 0, 2));
        assert_eq!((r.0, r.1), (size, 0), "nothing changed yet");

        // A job: one byte in a data page, a zeroed page dirtied, the tail of the
        // last partial line, a whole page scribbled, the zero range's set byte cleared.
        live[0][5] ^= 0xff;
        live[0][CHUNK + 70] = 1;
        live[0][3 * CHUNK + 99] ^= 1;
        live[1][..CHUNK].fill(0xaa);
        live[1][CHUNK + 3] = 0;
        let (covered, written, pages) = std::hint::black_box(restore(&s, 0, 2));
        for (l, w) in live.iter().zip(&want) {
            assert!(l[..] == w[..], "every byte is the snapshot's again");
        }
        assert_eq!(covered, size);
        assert_eq!(written, (64 + 64 + 36 + CHUNK + 64) as u64);
        assert_eq!(pages, 5, "a[0], a[1], a[3], b[0], b[1]");
    }

    #[test]
    fn zero_pages_are_found_and_lines_tested_whole() {
        assert!(is_zero(&[0u8; 200]));
        let mut v = [0u8; 200];
        v[199] = 1;
        assert!(!is_zero(&v), "the remainder past the last whole line counts");
        v[199] = 0;
        v[64] = 1;
        assert!(!is_zero(&v));
        let blob = vec![0u8; CHUNK * 2 + 10];
        let mut ranges = vec![Range { addr: 0, offset: 0, len: blob.len(), zero_from: 0 }];
        let (flags, bytes) = zero_chunks(&blob, &mut ranges);
        assert_eq!(flags, vec![true, true, true]);
        assert_eq!(bytes, blob.len() as u64);
    }

    #[test]
    fn thread_cycles_count_time_stamp_counter_ticks() {
        // The processor times of the reset's phases convert thread cycles at the
        // time-stamp counter's rate. That is only right if a thread spinning on a
        // processor accrues cycles as fast as the counter advances. Best of five, so
        // that a preemption in one try cannot fail the test.
        let best = (0..5)
            .map(|_| {
                let (c0, t0) = (thread_cycles(), unsafe { core::arch::x86_64::_rdtsc() });
                let until = std::time::Instant::now() + std::time::Duration::from_millis(20);
                while std::time::Instant::now() < until {
                    core::hint::spin_loop();
                }
                let (c1, t1) = (thread_cycles(), unsafe { core::arch::x86_64::_rdtsc() });
                (c1 - c0) as f64 / (t1 - t0) as f64
            })
            .fold(0.0f64, |a, b| if (b - 1.0).abs() < (a - 1.0).abs() { b } else { a });
        assert!((0.97..1.03).contains(&best), "thread cycles per counter tick: {best}");
    }

    #[test]
    fn the_cycle_rate_is_measured_from_the_arming() {
        *CALIBRATION.lock().unwrap() = None;
        assert_eq!(cycles_per_ms(), 0.0, "no rate before a calibration");
        calibrate_cycles();
        std::thread::sleep(std::time::Duration::from_millis(30));
        let r = cycles_per_ms();
        // Any x64 processor of the last fifteen years: 0.5 to 10 GHz.
        assert!(r > 5e5 && r < 1e7, "ticks per ms: {r}");
    }

    #[test]
    fn page_faults_are_counted() {
        let before = page_faults();
        assert!(before > 0, "a running process has faulted at least once");
        // Fresh pages, touched: each is a demand-zero fault.
        let v = unsafe {
            windows_sys::Win32::System::Memory::VirtualAlloc(
                core::ptr::null(),
                64 * 4096,
                windows_sys::Win32::System::Memory::MEM_RESERVE | MEM_COMMIT,
                PAGE_READWRITE,
            )
        } as *mut u8;
        assert!(!v.is_null());
        for i in 0..64 {
            unsafe { v.add(i * 4096).write_volatile(1) };
        }
        assert!(page_faults() - before >= 64);
        unsafe {
            windows_sys::Win32::System::Memory::VirtualFree(
                v as *mut c_void,
                0,
                windows_sys::Win32::System::Memory::MEM_RELEASE,
            )
        };
    }

    #[test]
    fn the_tls_slot_array_is_reachable() {
        // The host process has thread-locals of its own, so this must be non-null
        // here; a null would mean the TEB offset is wrong and every worker would
        // silently skip restoring rpmalloc's thread heap.
        assert!(!tls_slots().is_null());
    }
}
