//! A heap of the worker's own for a static C runtime that allocates with `HeapAlloc`.
//!
//! The reset restores the image's writable sections, the serve thread's TLS block and
//! the reservations rpmalloc made before the snapshot ([`crate::snapshot`]). It cannot
//! restore the Windows process heap: the loader, every system DLL and this DLL
//! allocate from it too, so its state at the end of a job is not the tool's alone. So
//! without this module a static-CRT image without rpmalloc, whose `malloc` is
//! `HeapAlloc` on the process heap, would have to be refused, and LLVM built without
//! `LLVM_INTEGRATED_CRT_ALLOC` could not run warm.
//!
//! This module gives such an image a heap of its own instead. Every heap import of the
//! main image ([`buildozer_common::heapapi::HANDLED`]) is pointed at a function here,
//! from `DllMain`, before the image's entry point has run: the C runtime has not asked
//! for its heap yet, and when it does, `GetProcessHeap` answers with this heap's
//! handle. Nothing else in the process is redirected: system DLLs and this DLL keep
//! the process heap.
//!
//! # The heap is memory the reset can restore
//!
//! One reservation ([`RESERVE`], address space only), committed as it fills. All of
//! the allocator's state lives inside it: an [`Arena`] header on the first page (the
//! bump pointer and one free list per size class), then the blocks, each with a
//! 16-byte header. So the snapshot captures the heap by capturing a byte range, as it
//! captures rpmalloc's pool: `[base, bump)` at snapshot time, rounded up to a page.
//! The reset copies that range back, which puts every block, every free list and the
//! bump pointer where they were, and [`trim`] then gives back what the job added above
//! it, except [`keep`] bytes kept committed for the next job.
//!
//! What lies above the snapshot's bump pointer after a reset is stale: blocks of the
//! job before. That is what `HeapAlloc` without `HEAP_ZERO_MEMORY` may return anyway;
//! with the flag, the block is cleared here, never assumed to be fresh from the OS.
//!
//! What lives outside the reservation is the lock, the committed extent and the
//! snapshot's mark: facts about the process rather than about the heap's contents,
//! which a restore must not rewind.
//!
//! # Blocks
//!
//! Sizes are rounded to one of [`CLASSES`] classes: steps of 16 bytes to 1 KB, then
//! four per power of two. A free block goes on its class's list (LIFO) and is reused by
//! the next request of that class; otherwise a request takes the next block at the
//! bump pointer. A free block of [`DECOMMIT_MIN`] or more gives its interior pages back
//! to the OS, as the process heap does for a large block, so a job's peak is not much
//! above what it is cold; they are committed again when the block is reused. Blocks
//! below the snapshot's bump pointer never give pages back while the reset is armed,
//! so that the range the restore writes is always committed.
//!
//! The blocks are contiguous and each header names its class, which is what makes
//! `HeapWalk` possible: LLVM's `Process::GetMallocUsage` walks the heap through the
//! CRT's `_heapwalk` for `-time-passes`, and every LLVM tool imports it.
//!
//! One lock (an SRW lock) guards the arena. Correctness first; what it costs a
//! multi-threaded tool is measured in docs/design.md, section 3.10.
//!
//! # Pointers that are not ours
//!
//! A block is ours if its address is inside the reservation; nothing else is looked at.
//! `HeapFree`, `HeapReAlloc` and `HeapSize` of any other pointer go to the real
//! functions on the process heap: a block a system DLL allocated and the image frees,
//! or one allocated before the hooks were in (the image's TLS callbacks run before this
//! DLL is loaded). Before the snapshot that is fine. After it, a free or a reallocation
//! on the process heap is something the restore cannot undo, so it is noted
//! ([`note`]) and the next reset is refused: the worker is retired rather than reset.
//! The same for every other case nothing here can show sound: a free of something
//! inside the reservation that is not a live block, a heap function looked up with
//! `GetProcAddress` that is not one of ours, a heap handle that is not ours used after
//! the snapshot, an information class nobody asked for before.
//!
//! The reverse, one of our blocks given to a system function that frees it on the
//! process heap, cannot be seen from here. The process heap would find no block of its
//! own at that address and end the process (`STATUS_HEAP_CORRUPTION`), so it fails
//! loudly. No Win32 function the LLVM tools call does this.
//!
//! # Threads
//!
//! The C runtime's per-thread data (`__acrt_ptd`) and every thread's FLS blocks come
//! from this heap. A thread started during a job has ended before its reset (the
//! thread guard in [`crate::heap`] refuses the reset otherwise), and an ending thread
//! frees its blocks through the image's FLS callbacks, which reach `HeapFree` here. The
//! serve thread's own blocks were allocated before the snapshot and are restored with
//! it.

use core::cell::UnsafeCell;
use core::ffi::c_void;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use windows_sys::core::BOOL;
use windows_sys::Win32::Foundation::{
    GetLastError, SetLastError, ERROR_INVALID_PARAMETER, ERROR_NO_MORE_ITEMS, HANDLE, HMODULE,
};
use windows_sys::Win32::System::Memory::{
    VirtualAlloc, VirtualFree, MEM_COMMIT, MEM_DECOMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE,
    PROCESS_HEAP_ENTRY,
};
use windows_sys::Win32::System::Threading::{
    AcquireSRWLockExclusive, ReleaseSRWLockExclusive, SRWLOCK, SRWLOCK_INIT,
};

use buildozer_common::heapapi;

/// Address space reserved for the heap. Reserving costs no memory and no commit
/// charge; it only has to be more than any one job of a build tool allocates.
const RESERVE: usize = 256 << 30;
/// Address space for the unit tests' heaps.
#[cfg(test)]
const TEST_RESERVE: usize = 1 << 30;

const PAGE: usize = 4096;
/// The committed extent grows by at least this much at a time.
const COMMIT_STEP: usize = 1 << 20;
/// The block header: the size asked for, the class, and a tag.
const HDR: usize = 16;
/// Blocks this large give their interior pages back when freed.
const DECOMMIT_MIN: usize = 256 << 10;
/// What a job's growth is kept committed up to, in bytes: the next job reuses those
/// pages without faulting them in again.
const KEEP: usize = 64 << 20;

const TAG_BUSY: u32 = 0xB5A1_10C8;
const TAG_FREE: u32 = 0xB5A1_F4EE;
/// Free, with its interior pages decommitted.
const TAG_FREE_DECOMMITTED: u32 = 0xB5A1_DEC0;

/// `HeapAlloc` flags this heap acts on. Others (`HEAP_NO_SERIALIZE`, tag bits) change
/// nothing about where the memory comes from and are ignored, as by the process heap.
const HEAP_GENERATE_EXCEPTIONS: u32 = 0x4;
const HEAP_ZERO_MEMORY: u32 = 0x8;
const HEAP_REALLOC_IN_PLACE_ONLY: u32 = 0x10;
const STATUS_NO_MEMORY: u32 = 0xC000_0017;
/// `PROCESS_HEAP_ENTRY::wFlags`.
const PROCESS_HEAP_ENTRY_BUSY: u16 = 0x4;
/// `HEAP_INFORMATION_CLASS` values.
const HEAP_COMPATIBILITY_INFORMATION: i32 = 0;
const HEAP_ENABLE_TERMINATION_ON_CORRUPTION: i32 = 1;
const HEAP_OPTIMIZE_RESOURCES: i32 = 3;
/// What `HeapCompatibilityInformation` reports: the low-fragmentation heap, which is
/// what the process heap reports, and what the CRT's `_expand` asks about.
const HEAP_LFH: u32 = 2;

// ---------------------------------------------------------------------------
// Size classes
// ---------------------------------------------------------------------------

/// Steps of 16 bytes up to 1 KB (64 classes), then four per power of two up to
/// 2^38 bytes, more than [`RESERVE`].
const CLASSES: usize = 64 + 28 * 4;

/// The class of a block of `total` bytes, header included: at least 32, a multiple
/// of 16.
fn class_of(total: usize) -> usize {
    if total <= 1024 {
        return total / 16 - 1;
    }
    // 2^p < total <= 2^(p+1), and the class is the k-th quarter step above 2^p.
    let p = (usize::BITS - 1 - (total - 1).leading_zeros()) as usize;
    let step = 1usize << (p - 2);
    let k = (total - (1 << p)).div_ceil(step);
    64 + (p - 10) * 4 + (k - 1)
}

/// The block size of class `c`.
fn class_size(c: usize) -> usize {
    if c < 64 {
        return (c + 1) * 16;
    }
    let i = c - 64;
    let p = 10 + i / 4;
    (1 << p) + (i % 4 + 1) * (1 << (p - 2))
}

/// The block a request of `n` bytes needs, header included; `None` past any class.
fn total_for(n: usize) -> Option<usize> {
    let t = n.checked_add(HDR + 15)? & !15;
    let t = t.max(32);
    (t <= class_size(CLASSES - 1)).then_some(t)
}

fn round_up(v: usize, to: usize) -> usize {
    (v + to - 1) & !(to - 1)
}

fn round_down(v: usize, to: usize) -> usize {
    v & !(to - 1)
}

// ---------------------------------------------------------------------------
// The heap
// ---------------------------------------------------------------------------

/// The allocator's state, at the start of the reservation, so that the snapshot
/// captures it with the blocks.
#[repr(C)]
struct Arena {
    /// The next block not yet handed out, as an address.
    bump: usize,
    /// The first free block of each class, as an address; 0 when there is none. A
    /// free block's next is the first word after its header.
    free: [usize; CLASSES],
}

/// Where the first block starts: the page after the arena.
const FIRST_BLOCK: usize = PAGE;
const _: () = assert!(core::mem::size_of::<Arena>() <= FIRST_BLOCK);

#[repr(C)]
struct Block {
    /// The size asked for, which `HeapSize` answers.
    size: usize,
    class: u32,
    tag: u32,
}

/// One heap: a reservation and what is known about it from outside it.
pub(crate) struct Heap {
    base: AtomicUsize,
    limit: AtomicUsize,
    /// The end of what is committed. Below it everything is committed except the
    /// interiors of free large blocks; at and above the bump pointer, everything.
    committed: AtomicUsize,
    /// The bump pointer when the snapshot was taken; 0 before. Blocks below it never
    /// give pages back while it is set.
    snap_bump: AtomicUsize,
    /// Whether a block at or above `snap_bump` gave pages back since the last reset.
    holes: AtomicBool,
    /// Bytes of a job's growth [`Heap::trim`] keeps committed.
    keep: AtomicUsize,
    lock: UnsafeCell<SRWLOCK>,
}

unsafe impl Sync for Heap {}

/// Holds [`Heap::lock`].
struct Locked<'a>(&'a Heap);

impl Drop for Locked<'_> {
    fn drop(&mut self) {
        unsafe { ReleaseSRWLockExclusive(self.0.lock.get()) };
    }
}

/// Runs `f` with the thread's last-error value put back afterwards: a commit or
/// decommit must not change what the image reads from `GetLastError` after an
/// allocation, which the process heap does not change either.
fn keeping_last_error<T>(f: impl FnOnce() -> T) -> T {
    let e = unsafe { GetLastError() };
    let r = f();
    unsafe { SetLastError(e) };
    r
}

impl Heap {
    const fn new() -> Heap {
        Heap {
            base: AtomicUsize::new(0),
            limit: AtomicUsize::new(0),
            committed: AtomicUsize::new(0),
            snap_bump: AtomicUsize::new(0),
            holes: AtomicBool::new(false),
            keep: AtomicUsize::new(KEEP),
            lock: UnsafeCell::new(SRWLOCK_INIT),
        }
    }

    /// Reserve `bytes` of address space and commit the arena. False if the OS
    /// refused either.
    fn reserve(&self, bytes: usize) -> bool {
        let base = unsafe { VirtualAlloc(core::ptr::null(), bytes, MEM_RESERVE, PAGE_READWRITE) } as usize;
        if base == 0 {
            return false;
        }
        if unsafe { VirtualAlloc(base as *const c_void, COMMIT_STEP, MEM_COMMIT, PAGE_READWRITE) }.is_null() {
            unsafe { VirtualFree(base as *mut c_void, 0, MEM_RELEASE) };
            return false;
        }
        self.limit.store(base + bytes, Ordering::SeqCst);
        self.committed.store(base + COMMIT_STEP, Ordering::SeqCst);
        // Committed pages are zero, so every free list starts empty.
        unsafe { (*(base as *mut Arena)).bump = base + FIRST_BLOCK };
        self.base.store(base, Ordering::SeqCst);
        true
    }

    /// The heap's handle, as `GetProcessHeap` gives it: the reservation's base.
    fn handle(&self) -> usize {
        self.base.load(Ordering::Relaxed)
    }

    fn contains(&self, p: usize) -> bool {
        let base = self.base.load(Ordering::Relaxed);
        base != 0 && p >= base && p < self.limit.load(Ordering::Relaxed)
    }

    fn lock(&self) -> Locked<'_> {
        unsafe { AcquireSRWLockExclusive(self.lock.get()) };
        Locked(self)
    }

    /// # Safety
    /// The caller holds the lock, and the heap is reserved.
    #[allow(clippy::mut_from_ref)]
    unsafe fn arena(&self, _: &Locked<'_>) -> &mut Arena {
        unsafe { &mut *(self.base.load(Ordering::Relaxed) as *mut Arena) }
    }

    /// Commit up to at least `end`. Under the lock.
    fn commit_to(&self, end: usize) -> bool {
        let from = self.committed.load(Ordering::Relaxed);
        if end <= from {
            return true;
        }
        let to = round_up(end.max(from + COMMIT_STEP), 64 << 10).min(self.limit.load(Ordering::Relaxed));
        let ok = keeping_last_error(|| unsafe {
            !VirtualAlloc(from as *const c_void, to - from, MEM_COMMIT, PAGE_READWRITE).is_null()
        });
        if ok {
            self.committed.store(to, Ordering::Relaxed);
        }
        ok
    }

    /// The pages strictly inside a free block of `size` bytes at `blk`, past its
    /// header and its free-list link: those it can give back.
    fn interior(blk: usize, size: usize) -> (usize, usize) {
        (round_up(blk + HDR + 8, PAGE), round_down(blk + size, PAGE))
    }

    /// The live block whose user pointer is `p`, under the lock: its header address,
    /// or why it is not one.
    fn live_block(&self, l: &Locked<'_>, p: usize) -> Result<usize, &'static str> {
        let base = self.base.load(Ordering::Relaxed);
        let blk = p.wrapping_sub(HDR);
        let bump = unsafe { self.arena(l) }.bump;
        if p % 16 != 0 || blk < base + FIRST_BLOCK || blk >= bump {
            return Err("a pointer inside the private heap that is not a block of it was freed or resized");
        }
        let b = unsafe { &*(blk as *const Block) };
        if b.tag != TAG_BUSY || b.class as usize >= CLASSES || blk + class_size(b.class as usize) > bump {
            return Err("a block of the private heap that is not allocated was freed or resized");
        }
        Ok(blk)
    }

    /// `HeapAlloc`: `n` bytes, cleared if `zero`. Null when the heap is full or the
    /// OS refused to commit.
    fn alloc(&self, n: usize, zero: bool) -> *mut u8 {
        let Some(total) = total_for(n) else {
            return core::ptr::null_mut();
        };
        let c = class_of(total);
        let size = class_size(c);
        let l = self.lock();
        let arena = unsafe { self.arena(&l) };
        let blk = match arena.free[c] {
            0 => {
                let b = arena.bump;
                let end = match b.checked_add(size) {
                    Some(e) if e <= self.limit.load(Ordering::Relaxed) => e,
                    _ => return core::ptr::null_mut(),
                };
                if !self.commit_to(end) {
                    return core::ptr::null_mut();
                }
                arena.bump = end;
                b
            }
            b => {
                if unsafe { (*(b as *const Block)).tag } == TAG_FREE_DECOMMITTED {
                    let (from, to) = Self::interior(b, size);
                    let ok = keeping_last_error(|| unsafe {
                        !VirtualAlloc(from as *const c_void, to - from, MEM_COMMIT, PAGE_READWRITE).is_null()
                    });
                    if !ok {
                        return core::ptr::null_mut();
                    }
                }
                arena.free[c] = unsafe { *((b + HDR) as *const usize) };
                b
            }
        };
        unsafe { (blk as *mut Block).write(Block { size: n, class: c as u32, tag: TAG_BUSY }) };
        drop(l);
        let p = (blk + HDR) as *mut u8;
        if zero {
            unsafe { core::ptr::write_bytes(p, 0, n) };
        }
        p
    }

    /// `HeapFree` of a pointer inside the heap.
    fn free(&self, p: usize) -> Result<(), &'static str> {
        let l = self.lock();
        let blk = self.live_block(&l, p)?;
        let arena = unsafe { self.arena(&l) };
        let b = unsafe { &mut *(blk as *mut Block) };
        let c = b.class as usize;
        let size = class_size(c);
        b.tag = TAG_FREE;
        unsafe { *((blk + HDR) as *mut usize) = arena.free[c] };
        arena.free[c] = blk;
        if size >= DECOMMIT_MIN && blk >= self.snap_bump.load(Ordering::Relaxed) {
            let (from, to) = Self::interior(blk, size);
            if to > from {
                let ok = keeping_last_error(|| unsafe { VirtualFree(from as *mut c_void, to - from, MEM_DECOMMIT) } != 0);
                if ok {
                    b.tag = TAG_FREE_DECOMMITTED;
                    self.holes.store(true, Ordering::Relaxed);
                }
            }
        }
        Ok(())
    }

    /// `HeapSize` of a pointer inside the heap.
    fn size(&self, p: usize) -> Result<usize, &'static str> {
        let l = self.lock();
        let blk = self.live_block(&l, p)?;
        Ok(unsafe { (*(blk as *const Block)).size })
    }

    /// `HeapReAlloc` of a pointer inside the heap: the block, moved or not, or null
    /// when it cannot be done (`in_place_only` and it does not fit, or no memory).
    fn realloc(&self, p: usize, n: usize, zero: bool, in_place_only: bool) -> Result<*mut u8, &'static str> {
        let l = self.lock();
        let blk = self.live_block(&l, p)?;
        let b = unsafe { &mut *(blk as *mut Block) };
        let old = b.size;
        let size = class_size(b.class as usize);
        let fits = total_for(n).is_some_and(|t| t <= size);
        // In place when it fits, unless a large block would end up mostly empty: then
        // it moves, so that the rest can be given back.
        if fits && (in_place_only || size <= 4096 || total_for(n).unwrap() * 2 > size) {
            b.size = n;
            drop(l);
            if zero && n > old {
                unsafe { core::ptr::write_bytes((p + old) as *mut u8, 0, n - old) };
            }
            return Ok(p as *mut u8);
        }
        drop(l);
        if in_place_only {
            return Ok(core::ptr::null_mut());
        }
        let q = self.alloc(n, false);
        if q.is_null() {
            return Ok(q);
        }
        unsafe { core::ptr::copy_nonoverlapping(p as *const u8, q, old.min(n)) };
        if zero && n > old {
            unsafe { core::ptr::write_bytes(q.add(old), 0, n - old) };
        }
        self.free(p)?;
        Ok(q)
    }

    /// `HeapValidate`: every block's header if `p` is null, else whether `p` is a live
    /// block.
    fn validate(&self, p: usize) -> bool {
        let l = self.lock();
        if p != 0 {
            return self.live_block(&l, p).is_ok();
        }
        let base = self.base.load(Ordering::Relaxed);
        let bump = unsafe { self.arena(&l) }.bump;
        let mut blk = base + FIRST_BLOCK;
        while blk < bump {
            let b = unsafe { &*(blk as *const Block) };
            if !matches!(b.tag, TAG_BUSY | TAG_FREE | TAG_FREE_DECOMMITTED) || b.class as usize >= CLASSES {
                return false;
            }
            blk += class_size(b.class as usize);
        }
        blk == bump
    }

    /// `HeapWalk`: the block after `entry.lpData`, or the first when it is null.
    /// False with `ERROR_NO_MORE_ITEMS` past the last, as the process heap does.
    fn walk(&self, entry: &mut PROCESS_HEAP_ENTRY) -> bool {
        let l = self.lock();
        let base = self.base.load(Ordering::Relaxed);
        let bump = unsafe { self.arena(&l) }.bump;
        let blk = if entry.lpData.is_null() {
            base + FIRST_BLOCK
        } else {
            let cur = (entry.lpData as usize).wrapping_sub(HDR);
            if cur < base + FIRST_BLOCK || cur >= bump || cur % 16 != 0 {
                unsafe { SetLastError(ERROR_INVALID_PARAMETER) };
                return false;
            }
            let b = unsafe { &*(cur as *const Block) };
            if !matches!(b.tag, TAG_BUSY | TAG_FREE | TAG_FREE_DECOMMITTED) || b.class as usize >= CLASSES {
                unsafe { SetLastError(ERROR_INVALID_PARAMETER) };
                return false;
            }
            cur + class_size(b.class as usize)
        };
        if blk >= bump {
            unsafe { SetLastError(ERROR_NO_MORE_ITEMS) };
            return false;
        }
        let b = unsafe { &*(blk as *const Block) };
        let busy = b.tag == TAG_BUSY;
        let size = class_size(b.class as usize);
        entry.lpData = (blk + HDR) as *mut c_void;
        entry.cbData = if busy { b.size } else { size - HDR } as u32;
        entry.cbOverhead = HDR as u8;
        entry.iRegionIndex = 0;
        entry.wFlags = if busy { PROCESS_HEAP_ENTRY_BUSY } else { 0 };
        true
    }

    /// Bytes committed and not yet handed out, for `HeapCompact`.
    fn uncommitted_tail(&self) -> usize {
        let l = self.lock();
        let bump = unsafe { self.arena(&l) }.bump;
        self.committed.load(Ordering::Relaxed).saturating_sub(bump)
    }

    /// Make the heap ready to be captured, and return the range to capture.
    ///
    /// Everything below the bump pointer is committed (a free large block's interior
    /// comes back as zero pages), and nothing above it, so that the restore only ever
    /// writes committed pages and the job's growth starts at the end of the range.
    fn arm(&self) -> Result<(usize, usize), &'static str> {
        let l = self.lock();
        let base = self.base.load(Ordering::Relaxed);
        let bump = unsafe { self.arena(&l) }.bump;
        let end = round_up(bump, PAGE);
        let committed = self.committed.load(Ordering::Relaxed);
        let ok = keeping_last_error(|| unsafe {
            !VirtualAlloc(base as *const c_void, end - base, MEM_COMMIT, PAGE_READWRITE).is_null()
        });
        if !ok {
            return Err("the private heap's blocks could not all be committed");
        }
        if committed > end {
            keeping_last_error(|| unsafe { VirtualFree(end as *mut c_void, committed - end, MEM_DECOMMIT) });
        }
        self.committed.store(end, Ordering::Relaxed);
        self.snap_bump.store(bump, Ordering::Relaxed);
        self.holes.store(false, Ordering::Relaxed);
        Ok((base, end))
    }

    /// After the restore: give back what the job committed above the snapshot's range,
    /// keeping [`Heap::keep`] bytes of it committed for the next job. The bytes given
    /// back.
    fn trim(&self) -> u64 {
        let _l = self.lock();
        let snap_end = round_up(self.snap_bump.load(Ordering::Relaxed), PAGE);
        let live = self.committed.load(Ordering::Relaxed);
        let keep_end = round_up(snap_end + self.keep.load(Ordering::Relaxed), 64 << 10).min(live).max(snap_end);
        if live > keep_end {
            keeping_last_error(|| unsafe { VirtualFree(keep_end as *mut c_void, live - keep_end, MEM_DECOMMIT) });
        }
        // A large block of the job gave pages back inside what is kept: commit them
        // again, so that everything above the restored bump pointer is committed.
        if self.holes.swap(false, Ordering::Relaxed) && keep_end > snap_end {
            keeping_last_error(|| unsafe {
                VirtualAlloc(snap_end as *const c_void, keep_end - snap_end, MEM_COMMIT, PAGE_READWRITE)
            });
        }
        self.committed.store(keep_end, Ordering::Relaxed);
        live.saturating_sub(keep_end) as u64
    }
}

// ---------------------------------------------------------------------------
// The worker's heap, and what can stop it being sound
// ---------------------------------------------------------------------------

static HEAP: Heap = Heap::new();

/// Whether the image's heap imports point here.
static ACTIVE: AtomicBool = AtomicBool::new(false);

/// Set when the image allocates from the process heap and this module could not take
/// it over: the snapshot is refused with [`WHY_NOT`].
static NOT_COVERED: AtomicBool = AtomicBool::new(false);
static WHY_NOT: Slot<&'static str> = Slot(UnsafeCell::new(""));

/// Set when something happened that the restore cannot undo ([`note`]); never cleared.
static NOTED: AtomicBool = AtomicBool::new(false);
static NOTED_WHY: Slot<&'static str> = Slot(UnsafeCell::new(""));

/// Whether the snapshot is armed, so that a pass-through is the reset's business.
static ARMED: AtomicBool = AtomicBool::new(false);

struct Slot<T>(UnsafeCell<T>);
unsafe impl<T> Sync for Slot<T> {}

/// Something the restore cannot undo happened: the next reset is refused, or the
/// snapshot if it is not armed yet. The first reason wins.
fn note(why: &'static str) {
    if !NOTED.swap(true, Ordering::SeqCst) {
        unsafe { *NOTED_WHY.0.get() = why };
        log!(s "private heap: ", s why, s " - the worker will not be reset");
    }
}

fn not_covered(why: &'static str) {
    unsafe { *WHY_NOT.0.get() = why };
    NOT_COVERED.store(true, Ordering::SeqCst);
    log!(s "private heap: ", s why);
}

/// Whether the image's allocator is this heap.
pub fn active() -> bool {
    ACTIVE.load(Ordering::SeqCst)
}

/// Why the snapshot must not be armed, if it must not: the image allocates from the
/// process heap and this module did not take it over, or something it could not
/// follow happened since.
pub fn refusal() -> Option<&'static str> {
    if NOT_COVERED.load(Ordering::SeqCst) {
        return Some(unsafe { *WHY_NOT.0.get() });
    }
    noted()
}

/// What [`note`] recorded, if anything.
pub fn noted() -> Option<&'static str> {
    NOTED.load(Ordering::SeqCst).then(|| unsafe { *NOTED_WHY.0.get() })
}

/// Make the heap ready for the snapshot: the range to capture. See [`Heap::arm`].
pub fn arm() -> Result<(usize, usize), &'static str> {
    let r = HEAP.arm()?;
    ARMED.store(true, Ordering::SeqCst);
    Ok(r)
}

/// After the restore, give back the job's growth: the bytes given back.
pub fn trim() -> u64 {
    HEAP.trim()
}

/// For the snapshot's log line.
pub fn kept_bytes() -> usize {
    HEAP.keep.load(Ordering::Relaxed)
}

// ---------------------------------------------------------------------------
// Installation
// ---------------------------------------------------------------------------

type HeapAllocFn = unsafe extern "system" fn(HANDLE, u32, usize) -> *mut c_void;
type HeapFreeFn = unsafe extern "system" fn(HANDLE, u32, *mut c_void) -> BOOL;
type HeapReAllocFn = unsafe extern "system" fn(HANDLE, u32, *mut c_void, usize) -> *mut c_void;
type HeapSizeFn = unsafe extern "system" fn(HANDLE, u32, *const c_void) -> usize;
type HeapValidateFn = unsafe extern "system" fn(HANDLE, u32, *const c_void) -> BOOL;
type HeapWalkFn = unsafe extern "system" fn(HANDLE, *mut PROCESS_HEAP_ENTRY) -> BOOL;
type HeapQueryFn = unsafe extern "system" fn(HANDLE, i32, *mut c_void, usize, *mut usize) -> BOOL;
type HeapSetFn = unsafe extern "system" fn(HANDLE, i32, *const c_void, usize) -> BOOL;
type HeapCompactFn = unsafe extern "system" fn(HANDLE, u32) -> usize;
type GetProcAddressFn = unsafe extern "system" fn(HMODULE, *const u8) -> *const c_void;

/// The real functions, indexed as [`heapapi::HANDLED`], for what is not ours.
static REAL: [AtomicUsize; 10] = [const { AtomicUsize::new(0) }; 10];
static REAL_GET_PROC_ADDRESS: AtomicUsize = AtomicUsize::new(0);
/// The real process heap, for a pointer of it handed to us with our handle.
static PROCESS_HEAP: AtomicUsize = AtomicUsize::new(0);
/// kernel32, kernelbase and ntdll, for an ordinal looked up in one of them.
static SYSTEM_MODULES: [AtomicUsize; 3] = [const { AtomicUsize::new(0) }; 3];

/// Our function for each of [`heapapi::HANDLED`], in the same order.
fn replacements() -> [*const c_void; 10] {
    [
        get_process_heap_hook as *const c_void,
        heap_alloc_hook as *const c_void,
        heap_free_hook as *const c_void,
        heap_realloc_hook as *const c_void,
        heap_size_hook as *const c_void,
        heap_validate_hook as *const c_void,
        heap_walk_hook as *const c_void,
        heap_query_hook as *const c_void,
        heap_set_hook as *const c_void,
        heap_compact_hook as *const c_void,
    ]
}

/// Take over the image's heap imports, if it allocates from the process heap.
///
/// Called from `DllMain`, before the image's entry point. An image that imports
/// neither `HeapAlloc` nor `HeapFree` (an LLVM tool linked with rpmalloc) is left
/// exactly as it was: nothing is hooked and nothing here runs again. For one that
/// does, either every heap import it has is redirected, or none is and the snapshot
/// will be refused with the reason ([`refusal`]). Never half: a `HeapAlloc` here and a
/// `HeapSize` on the process heap would be a crash, not a cold run.
pub fn install() {
    let uses = [&b"HeapAlloc"[..], b"HeapFree"].map(crate::iat::is_imported);
    match uses {
        [Some(false), Some(false)] => return,
        [None, _] | [_, None] => return not_covered("the image's imports could not be read in full"),
        _ => {}
    }
    if switched_off() {
        return not_covered("switched off (BUILDOZER_PRIVATE_HEAP=off), so the process heap stays the image's");
    }

    // Every heap import must be one this module answers, and not delay-loaded.
    let mut unhandled = false;
    let mut delayed = false;
    let complete = unsafe {
        buildozer_common::iat::for_each_import_name_in(crate::image::base(), &mut |name, delay| {
            let Ok(name) = core::str::from_utf8(name) else { return };
            if heapapi::is_unhandled_heap_function(name) {
                if !unhandled {
                    log!(s "private heap: the image imports ", s name, s ", which it does not answer");
                }
                unhandled = true;
            }
            if delay && heapapi::HANDLED.contains(&name) {
                delayed = true;
            }
        })
    };
    match complete {
        Ok(true) => {}
        _ => return not_covered("the image's imports could not be read in full"),
    }
    if unhandled {
        return not_covered("the image imports a heap function the private heap does not answer");
    }
    if delayed {
        return not_covered("the image delay-loads a heap function, whose slot cannot be redirected");
    }

    if !HEAP.reserve(RESERVE) {
        return not_covered("the private heap's address space could not be reserved");
    }
    PROCESS_HEAP.store(unsafe { windows_sys::Win32::System::Memory::GetProcessHeap() } as usize, Ordering::SeqCst);
    for (i, m) in ["kernel32.dll", "kernelbase.dll", "ntdll.dll"].iter().enumerate() {
        SYSTEM_MODULES[i].store(module_handle(m), Ordering::SeqCst);
    }

    // Every slot of every heap import, or none of them.
    let mut done: [Option<buildozer_common::iat::Hooked>; 11] = [None; 11];
    let mut ok = true;
    let names = heapapi::HANDLED.iter().copied().chain(core::iter::once("GetProcAddress"));
    let hooks = replacements().into_iter().chain(core::iter::once(get_proc_address_hook as *const c_void));
    for (i, (name, hook)) in names.zip(hooks).enumerate() {
        if crate::iat::is_imported(name.as_bytes()) != Some(true) {
            continue;
        }
        match unsafe { crate::iat::hook_keeping(name.as_bytes(), hook) } {
            Some(h) => {
                let real = h.previous[0] as usize;
                match i {
                    10 => REAL_GET_PROC_ADDRESS.store(real, Ordering::SeqCst),
                    _ => REAL[i].store(real, Ordering::SeqCst),
                }
                done[i] = Some(h);
            }
            None => {
                ok = false;
                break;
            }
        }
    }
    if !ok {
        for (i, h) in done.iter().enumerate() {
            if let Some(h) = h {
                let name = heapapi::HANDLED.get(i).copied().unwrap_or("GetProcAddress");
                unsafe { crate::iat::unhook(name.as_bytes(), h) };
            }
        }
        return not_covered("a heap import could not be redirected, so none is");
    }
    ACTIVE.store(true, Ordering::SeqCst);
    let mut l = crate::log::Line::new();
    l.str("private heap at ").hex(HEAP.handle() as u64).str(": the image's heap imports answer from it, ");
    l.dec((HEAP.keep.load(Ordering::Relaxed) >> 20) as i64).str(" MB of a job's growth kept");
}

/// `BUILDOZER_PRIVATE_HEAP=off`.
fn switched_off() -> bool {
    let mut buf = [0u16; 16];
    matches!(crate::handshake::read_env(buildozer_common::env::PRIVATE_HEAP, &mut buf), Some(v) if v == [b'o' as u16, b'f' as u16, b'f' as u16])
}

fn module_handle(name: &str) -> usize {
    let mut w = [0u16; 32];
    for (i, c) in name.bytes().enumerate() {
        w[i] = c as u16;
    }
    unsafe { windows_sys::Win32::System::LibraryLoader::GetModuleHandleW(w.as_ptr()) as usize }
}

// ---------------------------------------------------------------------------
// The hooks
// ---------------------------------------------------------------------------

fn real<F: Copy>(i: usize) -> F {
    let p = REAL[i].load(Ordering::Relaxed);
    debug_assert!(p != 0);
    unsafe { core::mem::transmute_copy(&p) }
}

fn ours(h: HANDLE) -> bool {
    h as usize == HEAP.handle()
}

/// The handle to give the real function for a pointer that is not ours: the process
/// heap's for ours, which is the only heap the image was ever told about.
fn real_handle(h: HANDLE) -> HANDLE {
    match ours(h) {
        true => PROCESS_HEAP.load(Ordering::Relaxed) as HANDLE,
        false => h,
    }
}

/// A pass-through that changes the process heap: the restore cannot undo it.
fn passed_through(why: &'static str) {
    if ARMED.load(Ordering::Relaxed) {
        note(why);
    }
}

unsafe extern "system" fn get_process_heap_hook() -> HANDLE {
    HEAP.handle() as HANDLE
}

unsafe extern "system" fn heap_alloc_hook(h: HANDLE, flags: u32, n: usize) -> *mut c_void {
    if !ours(h) {
        passed_through("the image allocated from a heap other than its own after the snapshot");
        return unsafe { real::<HeapAllocFn>(1)(h, flags, n) };
    }
    let p = HEAP.alloc(n, flags & HEAP_ZERO_MEMORY != 0);
    if p.is_null() && flags & HEAP_GENERATE_EXCEPTIONS != 0 {
        unsafe { windows_sys::Win32::System::Diagnostics::Debug::RaiseException(STATUS_NO_MEMORY, 0, 0, core::ptr::null()) };
    }
    p as *mut c_void
}

unsafe extern "system" fn heap_free_hook(h: HANDLE, flags: u32, p: *mut c_void) -> BOOL {
    if p.is_null() {
        return 1;
    }
    if !HEAP.contains(p as usize) {
        passed_through("the image freed a block of the process heap after the snapshot");
        return unsafe { real::<HeapFreeFn>(2)(real_handle(h), flags, p) };
    }
    match HEAP.free(p as usize) {
        Ok(()) => 1,
        Err(why) => {
            note(why);
            unsafe { SetLastError(ERROR_INVALID_PARAMETER) };
            0
        }
    }
}

unsafe extern "system" fn heap_realloc_hook(h: HANDLE, flags: u32, p: *mut c_void, n: usize) -> *mut c_void {
    if p.is_null() {
        return core::ptr::null_mut();
    }
    if !HEAP.contains(p as usize) {
        passed_through("the image resized a block of the process heap after the snapshot");
        return unsafe { real::<HeapReAllocFn>(3)(real_handle(h), flags, p, n) };
    }
    let r = HEAP.realloc(p as usize, n, flags & HEAP_ZERO_MEMORY != 0, flags & HEAP_REALLOC_IN_PLACE_ONLY != 0);
    match r {
        Ok(q) => {
            if q.is_null() && flags & HEAP_GENERATE_EXCEPTIONS != 0 {
                unsafe { windows_sys::Win32::System::Diagnostics::Debug::RaiseException(STATUS_NO_MEMORY, 0, 0, core::ptr::null()) };
            }
            q as *mut c_void
        }
        Err(why) => {
            note(why);
            core::ptr::null_mut()
        }
    }
}

unsafe extern "system" fn heap_size_hook(h: HANDLE, flags: u32, p: *const c_void) -> usize {
    if !HEAP.contains(p as usize) {
        return unsafe { real::<HeapSizeFn>(4)(real_handle(h), flags, p) };
    }
    match HEAP.size(p as usize) {
        Ok(n) => n,
        Err(why) => {
            note(why);
            usize::MAX
        }
    }
}

unsafe extern "system" fn heap_validate_hook(h: HANDLE, flags: u32, p: *const c_void) -> BOOL {
    if !ours(h) {
        return unsafe { real::<HeapValidateFn>(5)(h, flags, p) };
    }
    HEAP.validate(p as usize) as BOOL
}

unsafe extern "system" fn heap_walk_hook(h: HANDLE, entry: *mut PROCESS_HEAP_ENTRY) -> BOOL {
    if !ours(h) {
        return unsafe { real::<HeapWalkFn>(6)(h, entry) };
    }
    if entry.is_null() {
        unsafe { SetLastError(ERROR_INVALID_PARAMETER) };
        return 0;
    }
    HEAP.walk(unsafe { &mut *entry }) as BOOL
}

unsafe extern "system" fn heap_query_hook(h: HANDLE, class: i32, info: *mut c_void, len: usize, ret: *mut usize) -> BOOL {
    if !ours(h) {
        return unsafe { real::<HeapQueryFn>(7)(h, class, info, len, ret) };
    }
    if !ret.is_null() {
        unsafe { *ret = 4 };
    }
    if class != HEAP_COMPATIBILITY_INFORMATION {
        note("the image asked the private heap for information it does not keep");
        unsafe { SetLastError(ERROR_INVALID_PARAMETER) };
        return 0;
    }
    if info.is_null() || len < 4 {
        unsafe { SetLastError(windows_sys::Win32::Foundation::ERROR_INSUFFICIENT_BUFFER) };
        return 0;
    }
    unsafe { *(info as *mut u32) = HEAP_LFH };
    1
}

unsafe extern "system" fn heap_set_hook(h: HANDLE, class: i32, info: *const c_void, len: usize) -> BOOL {
    if !ours(h) {
        // A null handle (`HeapEnableTerminationOnCorruption` for every heap) is the
        // process's business, and not a change to any heap's contents.
        return unsafe { real::<HeapSetFn>(8)(h, class, info, len) };
    }
    match class {
        // Settings of the process heap that change nothing about where blocks are.
        HEAP_COMPATIBILITY_INFORMATION | HEAP_ENABLE_TERMINATION_ON_CORRUPTION | HEAP_OPTIMIZE_RESOURCES => 1,
        _ => {
            note("the image set heap information the private heap does not keep");
            unsafe { SetLastError(ERROR_INVALID_PARAMETER) };
            0
        }
    }
}

unsafe extern "system" fn heap_compact_hook(h: HANDLE, flags: u32) -> usize {
    if !ours(h) {
        return unsafe { real::<HeapCompactFn>(9)(h, flags) };
    }
    let n = HEAP.uncommitted_tail();
    if n == 0 {
        unsafe { SetLastError(0) };
    }
    n
}

/// The image's `GetProcAddress`: a heap function looked up by name is answered with
/// ours, as its import is; one this module does not answer, or an ordinal of a system
/// module, which could be one, is noted.
unsafe extern "system" fn get_proc_address_hook(module: HMODULE, name: *const u8) -> *const c_void {
    let real: GetProcAddressFn = unsafe { core::mem::transmute(REAL_GET_PROC_ADDRESS.load(Ordering::Relaxed)) };
    let found = unsafe { real(module, name) };
    if (name as usize) >> 16 == 0 {
        if SYSTEM_MODULES.iter().any(|m| m.load(Ordering::Relaxed) == module as usize) {
            note("the image looked up a function of a system module by ordinal, which may be a heap function");
        }
        return found;
    }
    let mut n = 0usize;
    while n < 256 && unsafe { *name.add(n) } != 0 {
        n += 1;
    }
    let Ok(s) = core::str::from_utf8(unsafe { core::slice::from_raw_parts(name, n) }) else {
        return found;
    };
    if let Some(i) = heapapi::HANDLED.iter().position(|h| *h == s) {
        if !found.is_null() {
            // An import the image does not have has no real function stored yet, and
            // ours passes what is not its own on to it.
            let _ = REAL[i].compare_exchange(0, found as usize, Ordering::SeqCst, Ordering::SeqCst);
            return replacements()[i];
        }
    } else if heapapi::is_unhandled_heap_function(s) {
        log!(s "private heap: the image looked up ", s s, s " with GetProcAddress");
        note("the image looked up a heap function the private heap does not answer");
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A heap of its own for each test, in this process, where nothing is hooked.
    struct TestHeap(Heap);
    // The lock is an SRW lock, which any thread may take and release.
    unsafe impl Send for TestHeap {}

    impl TestHeap {
        fn new() -> TestHeap {
            let h = Heap::new();
            assert!(h.reserve(TEST_RESERVE));
            TestHeap(h)
        }
    }

    impl Drop for TestHeap {
        fn drop(&mut self) {
            unsafe { VirtualFree(self.0.handle() as *mut c_void, 0, MEM_RELEASE) };
        }
    }

    impl core::ops::Deref for TestHeap {
        type Target = Heap;
        fn deref(&self) -> &Heap {
            &self.0
        }
    }

    #[test]
    fn classes_are_ordered_and_hold_what_maps_to_them() {
        let mut last = 0;
        for c in 0..CLASSES {
            let s = class_size(c);
            assert!(s > last && s % 16 == 0, "class {c}: {s}");
            assert_eq!(class_of(s), c, "a class's own size maps to it");
            last = s;
        }
        for t in (32..1 << 20).step_by(16) {
            let c = class_of(t);
            assert!(class_size(c) >= t && (c == 0 || class_size(c - 1) < t), "total {t}");
        }
        assert!(class_size(CLASSES - 1) >= RESERVE, "the largest class is past the reservation");
        assert_eq!(total_for(0), Some(32));
        assert_eq!(total_for(17), Some(48));
        assert_eq!(total_for(usize::MAX), None);
    }

    #[test]
    fn blocks_are_aligned_sized_and_reused_by_class() {
        let h = TestHeap::new();
        let a = h.alloc(10, false) as usize;
        let b = h.alloc(10, false) as usize;
        assert_eq!(a % 16, 0);
        assert_ne!(a, b);
        assert_eq!(h.size(a), Ok(10));
        h.free(a).unwrap();
        assert_eq!(h.size(a).map_err(|_| ()), Err(()), "a freed block has no size");
        assert_eq!(h.alloc(12, false) as usize, a, "the same class reuses the freed block");
        assert_eq!(h.free(a + 16), Err("a block of the private heap that is not allocated was freed or resized"));
        h.free(a).unwrap();
        assert!(h.free(a).is_err(), "a double free is refused, not done");
    }

    #[test]
    fn zeroed_blocks_are_zero_even_where_memory_was_used() {
        let h = TestHeap::new();
        let p = h.alloc(4000, false);
        unsafe { core::ptr::write_bytes(p, 0xAB, 4000) };
        h.free(p as usize).unwrap();
        let q = h.alloc(4000, true);
        assert_eq!(q, p, "the dirty block comes back");
        assert!(unsafe { core::slice::from_raw_parts(q, 4000) }.iter().all(|&b| b == 0));
    }

    #[test]
    fn realloc_keeps_the_contents_across_sizes_and_zeroes_what_it_adds() {
        let h = TestHeap::new();
        let mut p = h.alloc(8, true);
        unsafe { core::ptr::copy_nonoverlapping(b"buildoze".as_ptr(), p, 8) };
        for n in [9usize, 100, 1000, 5000, 300_000, 3_000_000, 64 << 10, 8] {
            let q = h.realloc(p as usize, n, true, false).unwrap();
            assert!(!q.is_null());
            let got = unsafe { core::slice::from_raw_parts(q, 8.min(n)) };
            assert_eq!(got, &b"buildoze"[..8.min(n)], "to {n}");
            if n > 8 {
                assert!(unsafe { core::slice::from_raw_parts(q.add(8), n - 8) }.iter().all(|&b| b == 0), "to {n}");
            }
            assert_eq!(h.size(q as usize), Ok(n));
            // Scribble past the old contents, so a later growth is checked for zeroes.
            if n > 8 {
                unsafe { core::ptr::write_bytes(q.add(8), 0x5A, n - 8) };
                let r = h.realloc(q as usize, 8, false, false).unwrap();
                p = r;
            } else {
                p = q;
            }
        }
        // A shrink keeps what fits.
        let p = h.realloc(p as usize, 3, false, false).unwrap();
        assert_eq!(unsafe { core::slice::from_raw_parts(p, 3) }, b"bui");
        assert_eq!(h.size(p as usize), Ok(3));
        // In place only: growth past the class fails and leaves the block alone.
        let s = h.alloc(20, false);
        assert!(h.realloc(s as usize, 10_000, false, true).unwrap().is_null());
        assert_eq!(h.size(s as usize), Ok(20));
        assert_eq!(h.realloc(s as usize, 24, false, true).unwrap(), s, "inside the class it fits");
    }

    #[test]
    fn a_large_free_block_gives_its_pages_back_and_takes_them_again_when_reused() {
        let h = TestHeap::new();
        let p = h.alloc(4 << 20, false);
        unsafe { core::ptr::write_bytes(p, 1, 4 << 20) };
        h.free(p as usize).unwrap();
        let blk = p as usize - HDR;
        assert_eq!(unsafe { (*(blk as *const Block)).tag }, TAG_FREE_DECOMMITTED);
        let mid = p as usize + (2 << 20);
        assert_eq!(query_state(mid), MEM_DECOMMIT_STATE, "the interior is decommitted");
        let q = h.alloc(4 << 20, true);
        assert_eq!(q, p);
        assert!(unsafe { core::slice::from_raw_parts(q, 4 << 20) }.iter().all(|&b| b == 0));
    }

    const MEM_DECOMMIT_STATE: u32 = 0x2000; // MEM_RESERVE as a state

    fn query_state(addr: usize) -> u32 {
        let mut m: windows_sys::Win32::System::Memory::MEMORY_BASIC_INFORMATION = unsafe { core::mem::zeroed() };
        let n = core::mem::size_of_val(&m);
        assert_eq!(unsafe { windows_sys::Win32::System::Memory::VirtualQuery(addr as *const c_void, &mut m, n) }, n);
        m.State
    }

    #[test]
    fn the_walk_sees_every_block_in_order_and_says_when_it_ends() {
        let h = TestHeap::new();
        let ps: Vec<usize> = [1usize, 100, 2000, 70_000].iter().map(|&n| h.alloc(n, false) as usize).collect();
        h.free(ps[1]).unwrap();
        let mut e: PROCESS_HEAP_ENTRY = unsafe { core::mem::zeroed() };
        let mut seen = Vec::new();
        while h.walk(&mut e) {
            seen.push((e.lpData as usize, e.cbData, e.wFlags & PROCESS_HEAP_ENTRY_BUSY != 0));
        }
        assert_eq!(unsafe { GetLastError() }, ERROR_NO_MORE_ITEMS);
        assert_eq!(seen.len(), 4);
        assert_eq!(seen[0], (ps[0], 1, true));
        assert_eq!((seen[1].0, seen[1].2), (ps[1], false));
        assert_eq!(seen[3], (ps[3], 70_000, true));
        assert!(h.validate(0));
        assert!(h.validate(ps[0]) && !h.validate(ps[1]));
    }

    /// What the reset does to the heap, done by hand: capture the range, let a job
    /// allocate, free, leak and grow, copy the range back, trim.
    #[test]
    fn a_restore_of_the_range_and_a_trim_put_the_heap_back_and_give_back_the_growth() {
        let h = TestHeap::new();
        h.keep.store(1 << 20, Ordering::SeqCst);
        // "Static constructors": blocks that jobs then modify.
        let kept: Vec<usize> = (0..100).map(|i| {
            let p = h.alloc(64 + i, true) as usize;
            unsafe { *(p as *mut u64) = i as u64 };
            p
        }).collect();
        let big = h.alloc(1 << 20, false) as usize;
        h.free(big).unwrap();
        let (start, end) = h.arm().unwrap();
        assert!(h.validate(0));
        let snap: Vec<u8> = unsafe { core::slice::from_raw_parts(start as *const u8, end - start) }.to_vec();
        let committed_at_arm = h.committed.load(Ordering::SeqCst);
        assert_eq!(committed_at_arm, end);

        for round in 0..20 {
            // A job: change a static block, free one, leak lots, grow a large one.
            unsafe { *(kept[3] as *mut u64) = 1000 + round };
            h.free(kept[7]).unwrap();
            for _ in 0..1000 {
                h.alloc(200, false);
            }
            let mut v = h.alloc(16, false);
            for n in [100_000usize, 1 << 20, 8 << 20] {
                v = h.realloc(v as usize, n, false, false).unwrap();
            }
            h.free(v as usize).unwrap();
            assert!(h.committed.load(Ordering::SeqCst) > end + (1 << 20));

            // The reset.
            unsafe { core::ptr::copy_nonoverlapping(snap.as_ptr(), start as *mut u8, snap.len()) };
            let given = h.trim();
            assert!(given > 0, "round {round}");
            let kept_to = round_up(end + (1 << 20), 64 << 10);
            assert_eq!(h.committed.load(Ordering::SeqCst), kept_to, "the growth is kept up to the cap");
            assert!(h.validate(0));
            assert_eq!(unsafe { *(kept[3] as *const u64) }, 3);
            assert_eq!(h.size(kept[7]), Ok(64 + 7), "the block the job freed is live again");
            // Everything kept above the range is committed: the next job can use it.
            let mut a = end;
            while a < kept_to {
                assert_eq!(query_state(a), MEM_COMMIT, "{a:#x}");
                a += PAGE;
            }
        }
    }

    #[test]
    fn many_threads_allocate_and_free_without_losing_a_block() {
        let h = std::sync::Arc::new(TestHeap::new());
        let threads: Vec<_> = (0..8)
            .map(|t| {
                let h = h.clone();
                std::thread::spawn(move || {
                    let mut live: Vec<(usize, usize)> = Vec::new();
                    for i in 0..20_000usize {
                        let n = (i * 37 + t * 11) % 3000;
                        let p = h.alloc(n, false) as usize;
                        unsafe { core::ptr::write_bytes(p as *mut u8, t as u8, n) };
                        live.push((p, n));
                        if i % 3 == 0 {
                            let (q, m) = live.swap_remove((i * 7) % live.len());
                            assert!(unsafe { core::slice::from_raw_parts(q as *const u8, m) }.iter().all(|&b| b == t as u8));
                            h.free(q).unwrap();
                        }
                    }
                    for (p, _) in live {
                        h.free(p).unwrap();
                    }
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
        assert!(h.validate(0));
        let mut e: PROCESS_HEAP_ENTRY = unsafe { core::mem::zeroed() };
        while h.walk(&mut e) {
            assert_eq!(e.wFlags & PROCESS_HEAP_ENTRY_BUSY, 0, "every block was freed");
        }
    }
}
