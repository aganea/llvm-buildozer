//! Which heap imports the worker's private heap answers.
//!
//! A static C runtime takes its memory from the process heap through five imports
//! (`GetProcessHeap`, `HeapAlloc`, `HeapFree`, `HeapReAlloc`, `HeapSize`), and an
//! LLVM tool adds three more through the CRT's `_heapwalk` (`HeapWalk`,
//! `HeapValidate`, `HeapQueryInformation`), which `Process::GetMallocUsage` calls.
//! The bootstrap redirects every one of [`HANDLED`] to a heap of its own, whose
//! memory the between-job reset restores (`crates/bootstrap/src/private_heap.rs`).
//!
//! The host reads this list to decide what to refuse before launching anything, and
//! the bootstrap reads it again in the worker. Kept here so the two cannot disagree.

/// The heap functions the private heap answers, by import name.
pub const HANDLED: [&str; 10] = [
    "GetProcessHeap",
    "HeapAlloc",
    "HeapFree",
    "HeapReAlloc",
    "HeapSize",
    "HeapValidate",
    "HeapWalk",
    "HeapQueryInformation",
    "HeapSetInformation",
    "HeapCompact",
];

/// Whether an image with this import allocates from the process heap: `HeapAlloc` or
/// `HeapFree`. That is what a static C runtime without a replacement allocator does,
/// and what an LLVM tool linked with rpmalloc does not (it imports `HeapReAlloc`,
/// `HeapSize` and the walk functions, never the pair).
pub fn allocates_from_the_process_heap(name: &str) -> bool {
    name == "HeapAlloc" || name == "HeapFree"
}

/// Whether `name` is a heap function the private heap does not answer.
///
/// By name rather than from a list of known ones, so that an import nobody has
/// thought of is refused rather than missed: `HeapCreate`, `HeapLock`,
/// `GetProcessHeaps`, ntdll's `RtlAllocateHeap` and every other name with `Heap` in
/// it that is not in [`HANDLED`].
pub fn is_unhandled_heap_function(name: &str) -> bool {
    name.contains("Heap") && !HANDLED.contains(&name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_static_crt_and_llvm_s_walk_are_handled_and_other_heap_functions_are_not() {
        for n in HANDLED {
            assert!(!is_unhandled_heap_function(n), "{n}");
        }
        for n in ["HeapCreate", "HeapDestroy", "HeapLock", "GetProcessHeaps", "RtlAllocateHeap", "RtlFreeHeap"] {
            assert!(is_unhandled_heap_function(n), "{n}");
        }
        for n in ["LocalAlloc", "VirtualAlloc", "GetProcAddress"] {
            assert!(!is_unhandled_heap_function(n), "{n} is not a heap function");
        }
        assert!(allocates_from_the_process_heap("HeapAlloc"));
        assert!(allocates_from_the_process_heap("HeapFree"));
        assert!(!allocates_from_the_process_heap("HeapReAlloc"), "rpmalloc images import it");
    }
}
