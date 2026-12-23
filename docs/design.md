# llvm-buildozer: design

This document describes how llvm-buildozer works, why it is built the way it is, what it
has been measured to do, and what could come next. The [README](../README.md) says how to
build and use it.

## Contents

1. [Scope](#1-scope)
2. [How a command travels](#2-how-a-command-travels)
3. [The worker](#3-the-worker)
4. [The server](#4-the-server)
5. [The clients](#5-the-clients)
6. [The same as cold](#6-the-same-as-cold)
7. [Measured results](#7-measured-results)
8. [Limits](#8-limits)
9. [Tried and not kept](#9-tried-and-not-kept)
10. [Future plans](#10-future-plans)
11. [Repository layout](#11-repository-layout)

## 1. Scope

On Windows, starting a process is expensive, and an LLVM tool pays more than most programs
before `main` runs: the image is mapped and relocated, its imports are bound, the C
runtime initializes, and the static constructors register targets, passes and command-line
options. A lit test suite starts hundreds of thousands of short tool processes, and for
most of them this start-up cost is most of the work. A build pays it once per command too,
but a compile runs for seconds, so its start-up is a small part of it: on compiles alone,
warm workers saved about 5%. The builds measured took less than half the time with
`buildozer ninja` all the same. Where that was looked into, the cause was a delay that the
machine's antivirus adds to every process ninja starts ([section 7](#7-measured-results)).

llvm-buildozer removes that cost by keeping tools resident. It starts a tool once, stops it
just before `main` would run, and from then on calls `main` again for every command that
names that tool. Between two commands it puts the tool's memory back to what it was before
the first one. The tools are not modified: buildozer works on the executables as they were
linked, without symbols, debug information or exports.

Terms used throughout:

- An **image** is an executable file, such as `clang-cl.exe` or `FileCheck.exe`.
- A **job** is one command line that would have started one process: a program, its
  arguments, a working directory, an environment and three standard handles.
- A **worker** is a process of an image that runs jobs, one at a time, by calling the
  image's `main` once per job.
- The **snapshot** is a copy of a worker's mutable memory, taken after start-up and before
  its first job. The **reset** puts that memory back after every job.
- The **server** (`buildozer serve`) owns the workers. It keeps one **pool** of workers
  per image and launch environment, and takes jobs from **clients** over a named pipe.
- A job runs **warm** when a worker runs it, and **cold** when it runs as an ordinary
  process, as it would without buildozer.

What it requires:

- Windows on x64.
- Tools linked with the static C runtime (`/MT`). LLVM's default on Windows is the C
  runtime as DLLs (`/MD`), and such tools always run cold; sections
  [3.10](#310-the-private-heap-for-tools-without-rpmalloc) and
  [10](#tools-linked-with-the-dynamic-c-runtime-md) explain why, and the README says how to
  configure LLVM.
- Tools whose `main` is reached through the MSVC C runtime's start-up code, with narrow
  arguments (`main`, not `wmain` or `WinMain`). Every LLVM tool is built this way.

What it does not do:

- It does not change what a tool computes. A warm job must give the same exit code, the
  same output bytes and the same files as the same job run cold
  ([section 6](#6-the-same-as-cold)). Whenever a job cannot be shown to run the same way
  warm, it runs cold. Falling back to cold is never an error.
- It does not cache results. Every job runs the tool's code in full.
- It does not keep anything between builds: the server ends with the build or the lit run
  that started it ([section 10](#10-future-plans) discusses a daemon that would not).

## 2. How a command travels

```
  ninja.exe ............. hook DLL inside ninja ---+
  (buildozer ninja)                                 |
                                                    |   one connection per job
  lit + shim ...... Python inside lit's processes --+-->  \\.\pipe\<name>  -->  buildozer serve
  (lit\buildozer_lit.py, or a check-* target)       |                              |
                                                    |                              | one pool per image
  buildozer run -- <program> <args> ----------------+                              | and launch environment
                                                                                   v
                                         +-----------------------------------------------+
                                         | worker: clang-cl.exe, opt.exe, FileCheck.exe   |
                                         |   bootstrap DLL loaded before the tool's code  |
                                         |   main(argc, argv, envp) called once per job   |
                                         |   reset after each job                         |
                                         +-----------------------------------------------+
                                           a process the job starts goes back to the
                                           server as a job of its own
```

One command, from ninja to a worker:

1. ninja calls `CreateProcessA` for a command. The hook DLL that `buildozer ninja` loaded
   into ninja has redirected that import. It decides whether it understands the command;
   if not, the real `CreateProcessA` runs it as usual.
2. The hook duplicates the command's standard handles, returns a stand-in process handle to
   ninja at once, and sends a `run` request to the server from a thread of its own: the
   program, the arguments, the directory, the whole environment, and the values of the
   three handles.
3. The server finds the pool for the program's image and environment. If the image has
   never been seen, it decides whether it can be served (section 4.2). It takes an idle
   worker, or launches one if the pool and the server are under their caps. If it cannot,
   it answers `fallback`, and the hook starts the command as an ordinary process.
4. The server duplicates the three handles from ninja into the worker and sends the job.
5. The worker installs the job's command line, module name, standard handles, environment
   and working directory, and calls `main`. The tool reads and writes ninja's pipe
   directly; nothing is copied.
6. When `main` returns (or the tool calls `exit`), the worker flushes what the C runtime
   still buffers, closes every copy of the job's standard handles, and reports the exit
   code. The server passes it on; the hook stores it in the stand-in and signals it. ninja
   sees its pipe close and a process that has exited.
7. The worker resets itself and goes back to the pool.

lit and `buildozer run` follow the same path from step 2, with their own process as the
client.

## 3. The worker

The bootstrap DLL (`crates/bootstrap`, `buildozer_bootstrap.dll`) turns a process of an
unmodified image into a worker. Its module documentation is the reference for every
mechanism below; this section gives the shape and the reasons.

### 3.1 Finding `main` in an executable without symbols

The worker has to call `main`, and the images carry no symbols and export nothing. But
every x64 executable linked with the MSVC C runtime reaches `main` the same way: the entry
point is `mainCRTStartup`, which jumps to `__scrt_common_main_seh`, which calls `main` once
after three calls that fetch `envp`, `argv` and `argc`. This start-up code is precompiled in
the Visual C++ libraries and linked as it is, whatever compiled the program, so neither the
compiler nor link-time optimization changes it.

The host's `image/entry.rs` walks that code with a small x64 decoder (`image/x64.rs`). It
starts at the entry point, follows each direct call or jump to the start of another
function (function extents come from `.pdata`, which every x64 image keeps even when it is
stripped), and looks for a call made after two calls to argument accessors (functions that
are exactly `lea rax, [rip+X]; ret`, which is what `__p___argc` and `__p___argv` are), with
the three argument registers written after them. Exactly one such call must exist. None, or
more than one, is an error that lists what was examined; nothing is guessed. The same walk
finds the C runtime's `exit`, the function `__scrt_common_main_seh` calls with `main`'s
result, which the worker hooks (section 3.6).

The result is cached beside the image as `<stem>.rvacache.json`, keyed and validated by the
image's BLAKE3 hash: a tool rebuilt in place keeps its path, and a cache keyed by path
would hand a worker an address in different code. `buildozer detect --image <exe>` runs the
same analysis and prints what it found.

When the image's folder cannot be written, as for a toolchain installed under
`C:\Program Files`, the cache goes to
`<temp>\llvm-buildozer\rvacache\<stem>-<image hash>.rvacache.json` instead, where `<temp>` is
the user's temporary folder. That file is read when the one beside the image is missing or
describes other bytes, and it is checked against the hash in the same way. Old files there
are never pruned.

The walk cannot tell `main` from `wmain`, whose start-up code has the same shape. The worker
checks that at run time (section 3.3).

### 3.2 Launch and injection

The server starts a worker with `CreateProcessW` and `CREATE_SUSPENDED`. While the process is
suspended, the image and `ntdll` are mapped but none of the tool's code has run. The server
puts the process into its job object, then starts a remote thread at `LoadLibraryW` with the
bootstrap's path. That thread performs the loader's process initialization and loads the
bootstrap; the tool's entry point, where its static C runtime initializes, still waits for
the main thread. Only then is the main thread resumed. So the bootstrap is always in place
before any of the tool's code runs, by construction rather than by timing.

What the worker needs before it can read a pipe travels in its environment: the address of
`main` and the bytes it should find there, the same for `exit`, and the two pipe handles
it inherits. The worker's other launch arguments are a marker (`--buildozer-serve`) that
is never run. Its standard input is an empty pipe, its working directory is the image's own
folder, and its priority is normal (the server itself runs above normal, see section 4.3).

### 3.3 The one-shot patch on `main`

In `DllMain`, the bootstrap compares the first bytes of `main` in memory with the bytes the
host read from the file, and writes a 14-byte absolute jump to its own hook over them. When
the C runtime calls `main` after the static constructors have run, the hook puts the
original bytes back and never returns: the thread becomes the worker's serve loop.

A one-shot patch needs no trampoline, no instruction-length decoder and no relocation of
the prologue, which is where inline hooks usually go wrong. Jumping into a function with
`main`'s exact signature is transparent to the calling convention. And once the bytes are
restored, the image's code is byte for byte what was linked, so neither the snapshot nor any
job sees a modification.

Before it trusts the call, the hook checks that it really is `main(argc, argv, envp)`:
`argv` must be an array of `argc` readable strings followed by NULL, and `envp` must be the
C runtime's narrow environment, recognized because it holds a variable the host put there
for this launch. `wmain`'s wide array, or a wrong address, fails the check, and the worker
exits with code 3 without serving. Every pointer is checked with `VirtualQuery` before it is
read.

Also from `DllMain`, before the tool's code runs, the bootstrap redirects the imports it
needs to watch (section 3.9 says why they must be in place that early). Every hook in a
worker is an entry in the image's own import table; nothing else in the process is
redirected.

### 3.4 A job is `main` called again

A job runs on the thread the C runtime called `main` on, not on a new thread: LLVM's
rpmalloc keeps each thread's heap in thread-local storage, and the snapshot covers that
one thread's thread-local block.

Everything `main` learns about its invocation it asks Windows for, so the worker answers
those questions per job:

| What the tool reads | How it reads it | What the worker does |
|---|---|---|
| its arguments | `InitLLVM` ignores the `argv` it is given and re-reads `GetCommandLineW` | answers with the job's command line (`cmdline.rs`): the client's own string when it sends one, otherwise the arguments quoted with the usual Windows rules |
| its own path | `GetModuleFileNameW(NULL)`, from which `InitLLVM` rebuilds `argv[0]` | answers with the job's program path (`identity.rs`) |
| its standard handles | `GetStdHandle`, and the C runtime's file descriptors 0 to 2 | installs the client's handles in the process parameters and in the static C runtime's descriptor table, with the flags start-up code would have given them (`stdio.rs`) |
| its environment | `GetEnvironmentVariableW`, and `getenv` from the C runtime's own copy | replaces the Win32 block and points the C runtime's two `environ` roots at a copy built for the job; that copy is also `main`'s `envp` (`stdio.rs`) |
| its working directory | the process's current directory | sets it for the job, without a `\\?\` prefix, and goes back to the image's folder afterwards |

Three of these have reasons worth stating:

- **The module name decides which program runs.** The LLVM multicall driver chooses its
  tool from the `argv[0]` that `InitLLVM` rebuilds from the module name, and the name also
  ends up in output: CodeView build-info records embed the compiler's path, and clang finds
  its resource directory from it. So a worker answers to a job's program only when that
  program is the image's own file (the image, or a hardlink or symbolic link to it,
  compared by volume and file ID). An `opt.exe` worker given an `llc.exe` job from the same
  folder would otherwise run `opt` on `llc`'s command line and report success. Such a job
  is refused before anything runs, and the worker is kept.
- **The C runtime's tables are found by value.** The descriptor table and the two
  `environ` roots are unexported data of the static C runtime. The worker finds them in
  the image's writable sections by what they hold: the three standard handles at the right
  stride, and the `envp` pointer the C runtime passed to `main`. A worker that does not find
  exactly what it expects refuses every job, and the image is refused (section 3.10).
- **The working directory must go back.** The current directory is a handle the process
  holds open, outside the memory the reset restores. A worker left in the last job's
  directory keeps it from being deleted, which a cold process that has exited would not.

### 3.5 When `main` returns

A cold process returns from `main` into `exit`, which runs the `atexit` table and flushes C
stdio before the process ends. A warm `main` returns to the serve loop, so the worker does
the part of that a job can observe:

1. It runs the `atexit` entries the job registered, newest first (`terminators.rs`).
   LLVM's `fouts()` stream registers its destructor this way the first time it is used, and
   that destructor writes the tail of the output of tools such as `llvm-readobj`. The table
   is found as the one triple of pointers in the image's writable sections that decodes,
   with the image's security cookie, to entries in the image's code. Entries registered
   before the snapshot belong to the worker and are left alone.
2. It writes out what the C runtime still buffers for `stdout`, the only stream that can
   hold bytes at that point.
3. It closes every handle that refers to the job's standard streams, including duplicates
   the job made, which the worker tracks through its `CloseHandle` and `DuplicateHandle`
   hooks. The client's reader therefore sees end-of-file exactly when it would with a cold
   process.
4. It sends the result, then resets. The client does not wait for the reset.

### 3.6 Jobs that call `exit` or end the process

Many LLVM tools report errors with `exit(1)`, and lld ends every link, successful or not,
with `TerminateProcess` of itself after its own clean-up. A worker survives both when that
is sound (`exits.rs`).

`exit` is hooked at its first instruction, before the C runtime tears anything down. There,
the worker runs the job's own `atexit` entries as `exit` would, then abandons the job's
stack and returns to the serve loop as if `main` had returned the exit code. This is
`bz_call_main` and `bz_resume`, two small assembly functions that save and restore the
callee-saved registers, the stack pointer and the floating-point control state. The
abandoned frames leave nothing behind that the reset does not discard: everything they
could have touched lives in the image's writable sections, the serving thread's
thread-local block, or the allocator's memory, all of which the reset restores. A
`TerminateProcess` of the process itself with a small exit code is survived the same way,
running nothing on the way out, as a cold `TerminateProcess` would.

The exit is not survived, and the worker ends with it after reporting the job, when any of
these holds: the exit is not on the serving thread inside a job; a crash is being handled; no
snapshot is armed; a thread the job started is still running, or work is queued on a thread
pool (a cold exit would kill them where they stand); the loader lock is held; the thread
has a CET shadow stack; or `exit` was not found in the image. `_exit`, `quick_exit`,
`abort` and a `TerminateProcess` with a status above 255 (the C runtime's own fatal paths
use status words) always end the worker.

### 3.7 Crashes

A cold process may die however it likes; its parent reads the exit code. A warm job must be
reported before its worker dies (`containment.rs`). Two layers do this:

- The `ExitProcess` and `TerminateProcess` imports, for the exits that are not survived.
- A top-level unhandled-exception filter, for access violations, assertions,
  `report_fatal_error` and `abort` (which LLVM turns into a trap). The filter calls LLVM's
  own filter first, so the stack trace, temporary-file clean-up and crash reports are as a
  cold crash has them, then reports the exception code as the job's exit code and lets the
  process die.

A top-level filter runs only after every frame-based handler has declined. A vectored
handler would run first and steal exceptions the tool handles itself, such as clang's crash
recovery. `InitLLVM` installs its filter again in every job, so the image's
`SetUnhandledExceptionFilter` import is answered by the worker: the filter the tool asks
for becomes the one the worker's filter chains to. `SetConsoleCtrlHandler` is answered the
same way, so that a registration repeated after every reset does not grow the process's
handler list by one entry per job.

A crashed worker is never reused: after a crash nothing is known about its state.

### 3.8 Threads and thread pools

The reset restores the serving thread's thread-local block only. Any other thread that
allocated memory holds a pointer into the allocator's per-thread state, which the reset
restores or releases. So a reset is sound only if every thread the job started has ended.

- **Threads.** The image's `CreateThread` import, where the static C runtime's
  `_beginthreadex` and `std::thread` end up, is hooked, and every thread it creates is
  remembered. The reset asks the kernel whether each one is still running; if any is, the
  reset is refused and the worker is retired. An image that does not import `CreateThread`
  at all (`opt`, `FileCheck`, `llc`) cannot start a thread through that door, which the
  worker establishes once from a complete read of the import table.
- **Thread-pool work objects** are emulated (`threadpool.rs`). lld opens its inputs through
  `std::async`, which the static MSVC STL runs on the Windows thread pool, and real pool
  threads outlive the job. The worker hooks `CreateThreadpoolWork`,
  `SubmitThreadpoolWork`, `WaitForThreadpoolWorkCallbacks`, `CloseThreadpoolWork` and
  `FreeLibraryWhenCallbackReturns`, and runs the callbacks on threads it starts for the job:
  up to the processor count, plus one each time queued work waits 250 ms without progress,
  so that callbacks that wait for other callbacks cannot deadlock. Before the reset, queued
  work is dropped (a cold process's queued work dies with it), the threads are stopped and
  joined, and the objects are freed. A thread that has ended ran the image's thread-exit
  code, which frees its allocator state.
- **Everything else** that would start a thread outside the job's control makes the reset
  refuse: other thread-pool, timer and wait functions, a work object with a callback
  environment, an image that imports an entry point to work objects that is not handled,
  and a callback still running five seconds after the job ended.

### 3.9 The reset

After every job, the worker puts back the memory a cold process would have had at the same
point: just after start-up (`snapshot.rs`, `heap.rs`, `handles.rs`).

**What the snapshot holds.** It is taken once, after the static constructors have run and
every hook is installed, before the first job:

1. Every writable page of the image's sections, decided from the pages' protection at run
   time rather than from the section flags. This resets every `cl::opt` and every other
   mutable global without naming any of them.
2. The serving thread's static thread-local block, where rpmalloc keeps its thread heap
   pointer.
3. The contents of every memory reservation that existed when the snapshot was taken: the
   allocator's pool as start-up left it. This item is required because rpmalloc keeps its
   heap and span headers inside mapped spans, not in `.data`; restoring `.data` alone would
   put back a pointer to a heap that still describes the job that just ended.
4. For an image that allocates from the process heap, the private heap (section 3.10).

A snapshot larger than 512 MB is refused. For the small tools of a lit run, a snapshot is a
few megabytes, about 94% of it pages of zeros, and a job changes a few hundred kilobytes of
it.

**Why the allocator hooks start in `DllMain`.** The pool that matters is the one the static
constructors build, long before the serve loop exists. Hooks installed later would not see
those reservations, so their contents would not be in the snapshot. The image's
`VirtualAlloc`, `VirtualFree`, `MapViewOfFile` and `UnmapViewOfFile` imports are therefore
hooked before the tool's code runs. Reservations made before the snapshot are pinned: a free
of one is denied, because the restored allocator state still refers to it.

**What a reset does**, in order:

1. Refuses if a thread or a thread pool makes it unsound (section 3.8), after stopping the
   emulated pool's threads.
2. Releases every reservation and every mapped file view the job added. Under clang's
   default `-disable-free`, a job's memory is never freed, so the allocator would never
   give it back; releasing it at the operating-system level is the only way.
3. Restores the image's sections, the thread-local block and the pinned pool. The restore
   compares before it writes: a page that is all zeros in the snapshot is only read, any
   other page is compared, and only the 64-byte lines that differ are written. Under a
   parallel lit run, a full copy is limited by memory bandwidth (section 9).
4. Closes the file handles the job opened and left open. Two leaks are common: LLVM keeps a
   duplicate of the file handle of every mapped input until the view is unmapped, which a
   `-disable-free` compile never does, and clang leaves open the headers it found but did
   not read (include guards, precompiled headers). The worker records each disk-file handle
   the image's `CreateFileW` and `DuplicateHandle` return after the snapshot, with its
   volume serial number and file ID. At the reset it closes those still open, but only if
   the value still names the same file and is neither a standard handle nor the current
   directory, because Windows reuses handle values. Closing them is sound because the
   restore has just erased every place the image could hold such a value. In one set of 160
   real `clang-cl` compiles through one worker, 59 handles per job were closed this way on
   average; without closing them, the worker's handle count grows from 191 to 9,623, and
   with it, it stays at 125.

What the reset does not restore: the stack below the serve loop, other modules' memory, the
process heap, and the process parameters (standard handles, current directory,
environment), which the worker sets and clears per job itself. Destructors that static
constructors registered never run; they belong to the worker.

**What retires a worker.** A worker is retired, and a new one launched in its place
(section 4.3), when its job crashed or ended the process in a way it cannot survive
(sections 3.6 and 3.7), or when the reset refuses: a thread the job started still runs;
work went to a real thread pool, timer or wait; an emulated callback did not finish; the
private heap saw something it cannot undo (section 3.10); or the job made more duplicates of
its standard handles than the worker tracks.

### 3.10 The private heap, for tools without rpmalloc

The reset covers rpmalloc, which LLVM can be built with (`LLVM_ENABLE_RPMALLOC`), because
rpmalloc takes its memory with `VirtualAlloc` and keeps all its state in memory the snapshot
holds. A tool built with the static C runtime but without rpmalloc allocates with
`HeapAlloc` on the process heap, which the loader, every system DLL and the bootstrap use
too. Its state at the end of a job is not the tool's alone, so it cannot be rolled back.

Such an image gets a heap of its own (`private_heap.rs`). From `DllMain`, before the C
runtime asks for its heap, the image's heap imports (`GetProcessHeap`, `HeapAlloc`,
`HeapFree`, `HeapReAlloc`, `HeapSize`, `HeapValidate`, `HeapWalk`, `HeapQueryInformation`,
`HeapSetInformation`, `HeapCompact`) and its `GetProcAddress` are pointed at an allocator
that lives entirely in one reserved range: a header with a bump pointer and free lists by
size class, then the blocks. The snapshot captures the used part of the range like any
other region, and the reset copies it back, then decommits what the job added above 64 MB.
System DLLs keep the process heap.

After the snapshot, anything the private heap cannot undo makes the next reset refuse and
the worker retire: a block of the real process heap freed or reallocated by the image, a free
of something inside the range that is not a block, a heap function looked up by name that is
not one of the above. The heap has one lock; a multi-threaded tool is slower with it than
with rpmalloc (a warm `lld-link` of `opt.exe`: 0.53 s against 0.44 s).

The server gives the private heap only to LLVM tools, recognized by their folder: one that
holds a well-known LLVM tool (`FileCheck.exe`, `llvm-tblgen.exe`, the other table
generators, `clang.exe`, `lld-link.exe`, `opt.exe`, ...; `LLVM_TOOLS` in
`crates/host/src/serve/pool.rs`), or one named in `BUILDOZER_PRIVATE_HEAP_IMAGES`. Other
programs are not known to work with it, and a program a test has just built must stay
replaceable (section 5.3). `BUILDOZER_PRIVATE_HEAP=off` in the server's environment turns
the private heap off.

### 3.11 Which images are refused

An image is checked once, on the first request that names it. A refusal is remembered, and
every later request for that image is answered `fallback` at once.

| Image | Verdict, as the server reports it |
|---|---|
| imports from the C runtime DLLs (`ucrtbase`, `vcruntime*`, `msvcp*`, `msvcr*`, `api-ms-win-crt-*`), such as `python.exe` and LLVM built `/MD` | "it uses the C runtime as a DLL ..., whose heap the between-job reset does not restore" |
| a static C runtime on the process heap, signed (`cmake.exe`) | refused: "it is signed, and the private heap would rewrite the imports of a vendor's program" |
| a static C runtime on the process heap that also imports a heap function the private heap does not answer (`HeapCreate`, `HeapLock`, ...) or delay-loads one | refused, naming the function |
| a static C runtime on the process heap in a folder without LLVM tools (`ninja.exe`) | refused for now; asked again on later requests, as the folder may fill up during a build |
| no `main` found from the entry point (`WinMain`, programs without the MSVC start-up code, such as the Unix tools that come with Git for Windows) | "main was not found: ..." |
| `wmain`, or a first worker that cannot install a job's standard handles, or whose snapshot is not armed | refused with the worker's reason |
| an LLVM tool linked `/MT`, with rpmalloc or with the private heap | served |

The client also runs a job cold when one of its standard handles is a console or missing: a
console handle cannot be given to another process's job.

## 4. The server

`buildozer serve` (`crates/host/src/serve/`) owns the workers and answers clients.

### 4.1 The pipe, and who may connect

The default pipe is `\\.\pipe\llvm-buildozer-<USERNAME>`; `--pipe` or `BUILDOZER_PIPE` names
another. The pipe's security descriptor admits only the user who started the server, at the
server's integrity level or above, and rejects remote clients. The integrity label matters
because an elevated and an unelevated process of the same administrator are the same user:
without it, an unelevated process could have an elevated server run a program of its
choice. A client checks that the pipe's owner is its own user before it sends anything,
because a request carries the whole environment and anyone can create a pipe of a given name
first. A client that is not admitted runs its command cold.

### 4.2 Pools

A pool is keyed by the file the program resolves to (links followed), its size and
modification time, and the launch environment. A tool rebuilt in place gets a new pool.

The environment is part of the key because static constructors read it before the snapshot,
and the reset cannot undo what they read: GoogleTest reads its `GTEST_*` flags that way,
and the IR symbol table writer reads `LLVM_OVERRIDE_PRODUCER`. A worker is launched with the
environment of the request that created its pool, and serves only requests with that
environment. A request may name variables that change per job and that no static
constructor reads (`job_only_env`); they are left out of the launch and of the key. lit's
shim names `LIT_CURRENT_TESTCASE`, which lit sets per test; without that, every test would
get pools of its own.

The first request for an image decides whether it can be served: the import-table check
(section 3.11), finding `main`, and one worker launched, armed and able to run jobs. The
server also remembers for one second which pool a program path and environment led to, so
that a busy lit run does not open the file for every job.

### 4.3 Sizing, eviction, idle time and replacement

- `--per-image <N>`: workers per pool, by default the number of logical processors.
- `--max-workers <N>`: workers in all, by default twice that. To make room, the server ends
  the longest-idle worker of any pool.
- `--idle <s>`: a worker idle this long is ended, 30 s by default. A warm worker keeps its
  image open, so a rebuild of that tool fails while one lives.
- A worker that is retired is replaced at once, in the background. When a request takes the
  last idle worker of a pool whose jobs have exited or crashed before, a spare is started.
  A request that finds nothing idle while such a launch is under way waits for it instead of
  starting another.
- The server runs above normal priority. Its own work per job is small, but every warm job
  waits on it several times, and on a machine kept busy by lit each of those wake-ups would
  otherwise wait for a processor. Workers are launched at normal priority.

What the limit on all workers trades is launches against memory. A lit suite uses far more
tools than the limit: the llvm suite asks for 211 pools. Once the limit is reached, a job for
a tool that has no idle worker makes the server end the longest-idle worker of another tool
and launch one for this tool. A launch takes 0.1 to 0.25 s on a busy machine (the process
starts, the DLL is injected, the tool runs to `main`, its memory is captured), the job waits
for it, and the tool whose worker was ended pays the same the next time it is asked for. A
higher limit means fewer launches and more idle workers holding memory. On a 32-processor
machine the llvm suite launches 16,215 workers at the default of 64 and 1,054 at 192, and
runs a fifth faster for about 1.5 GB more ([section 7](#7-measured-results)). The default is
low because a worker's size depends on its tool and its jobs: in those lit runs the workers
committed 20 to 60 MB each on average, in a build of `opt`, where most are compilers, about
140 MB.

`buildozer ninja` sizes its own server from ninja's `-j`. A pool gets the larger of `-j` and
the processor count, plus a headroom of a quarter of `-j`; the limit on all workers is twice
the larger of the two, plus the same headroom. With ninja's default of `-j34` on 32
processors that is 42 and 76.

### 4.4 When the server cannot take a job

A request that finds its pool at the cap with nothing idle is answered `fallback` at once,
not queued. lit pipelines such as `opt | FileCheck` hold one worker per stage, and a job
waiting for a worker that another stage of the same pipeline holds would deadlock. The client
then runs the command cold, with the same handles, directory and environment. The same
happens for an image that is refused, a server that is stopping, or any error before the job
started. Falling back is never an error.

A job is cancelled when its client goes away: the server keeps a read posted on the
connection while the job runs, and when it completes (the client closed the connection,
died, or wrote to it) the server kills the worker, which closes the job's handles.

### 4.5 Lifetime

The server runs until `buildozer serve --stop`, until the process named by `--parent` ends,
or until it is killed. Its workers are in a job object that kills them when the server
goes, however it goes. `buildozer ninja` and `lit\buildozer_lit.py` each start a server of
their own on a pipe of their own, tied to themselves with `--parent`, and stop it at the
end.

### 4.6 The protocol

A client in any language can use the server. Each job is one connection; every message is
a 4-byte little-endian length followed by that many bytes of UTF-8 JSON
(`crates/common/src/lib.rs`, module `serve`; `lit/buildozer_client.py` is a complete client
in plain Python).

The client sends one request:

```json
{"kind": "run", "version": 1,
 "program": "C:\\llvm\\build\\bin\\opt.exe",
 "argv": ["opt", "-S", "-"],
 "cwd": "C:\\llvm\\build\\test",
 "env": ["PATH=...", "SYSTEMROOT=..."],
 "stdin": 412, "stdout": 416, "stderr": 420}
```

- `program` is the absolute path, resolved as `CreateProcess` would. A link to the image is
  fine: it is what the job answers to.
- `env` is the complete environment, `NAME=value`.
- `stdin`, `stdout` and `stderr` are handle values in the client's process. They need not
  be inheritable: the server duplicates them, using the client's process id from the pipe.
- Optional: `command_line`, the exact string a cold `CreateProcess` would have been given;
  `job_only_env` (section 4.2); `exit_event` (section 5.4).

The server answers `{"kind": "fallback", "reason": ...}` (run the program yourself; nothing
was started), `{"kind": "error", "message": ...}` (a malformed request; run it yourself), or
`{"kind": "accepted", "worker_pid": N}`. After `accepted`, the client may close its copies
of the handles, and the server later sends `{"kind": "exit", "code": C, "outcome": ...,
"ms": T}`. `code` is all 32 bits a cold process would have exited with; a crash gives its
exception code. `outcome` is `returned`, `exited`, `crashed` or `lost` (the worker died
without reporting). Closing the connection before the `exit` reply cancels the job.

`{"kind": "status"}` and `{"kind": "stop"}` are the other two requests. The first is
answered with `{"kind": "status", ...}` (section 4.7), the second with
`{"kind": "stopping"}`.

### 4.7 Status and timing

`buildozer serve --status` prints the server's counters as JSON: per pool, its verdict, live
and idle workers, jobs that returned, exited, crashed, were lost or cancelled, fallbacks by
reason, launches, retirements, replacements, job times, and the reset's phases; per server,
evictions, peak workers, the workers' commit and the processes warm jobs started.
`--verbose` logs every decision to stderr. With `--timing`, each `exit` reply also carries
the server's and the worker's clock readings for the job, on the same
`QueryPerformanceCounter` clock in every process, so that a client can split a job's time
between itself, the server and the tool.

## 5. The clients

### 5.1 `buildozer run`

`buildozer run [--pipe <name>] -- <program> <args...>` sends one job with its own working
directory, environment and standard handles, and exits with the job's exit code. When the
server does not take the job, or there is no server, it runs the program itself as an ordinary
child. It is a generic client for tools that can only take a command line. It is not
recommended as CMake's compiler launcher for builds: it is a process of its own per command,
and on machine two that made builds slower than no launcher at all (section 7).

### 5.2 `buildozer ninja`

`buildozer ninja <ninja arguments...>` is the way to build with warm workers. It starts no
process for a command that runs warm.

What the command does (`crates/host/src/ninja.rs`):

1. Finds `ninja.exe` (`BUILDOZER_NINJA`, else `PATH`) and checks that it is an x64
   executable that imports the five functions the hook redirects.
2. Starts a server on a pipe of its own, sized for ninja's `-j` (by default the processor
   count plus two, as ninja's) with some headroom: a worker that has just finished a job is
   still resetting when ninja starts the next one. `BUILDOZER_PIPE` names a running server
   to use instead.
3. Puts lit's shim on `PYTHONPATH`, so that a `check-*` target's lit runs its tools warm
   through the same server.
4. Starts ninja suspended, loads `buildozer_ninja_hook.dll` into it and resumes it.
5. Waits for ninja, stops the server, prints a summary on stderr (how many processes ninja
   asked for, how many ran warm, cold, or were left to ninja, and the main reasons), and
   exits with ninja's exit code.

If anything keeps the hook from being set up, one line says why and ninja runs plain.

What the hook does inside ninja (`crates/ninjahook`): it redirects ninja's `CreateProcessA`,
`GetExitCodeProcess`, `GetProcessId`, `GenerateConsoleCtrlEvent` and `CloseHandle`. A
command it takes returns at once with a stand-in: an event as the process handle and an odd
process id that no process has. A thread of the hook asks the server to run the command, or
starts it as an ordinary process when the server says to run it cold. When the command ends,
the thread stores the exit code and signals the stand-in before it closes the last copies of
ninja's pipe, so ninja never finds the stand-in unsignalled. ninja's main thread never waits
for the server.

What it takes:

- **A direct command**: a program given by a path to an existing `.exe`, with ninja's usual
  standard handles and flags. Commands of ninja's `console` pool, and programs given
  without a path, are left to ninja's own `CreateProcessA`.
- **The launcher form** `buildozer.exe run -- <compiler> ...`, from a tree configured with
  buildozer as CMake's compiler launcher: the compiler runs directly, warm or cold, and no
  `buildozer run` process starts.
- **CMake's `cmd.exe /C` lines**, such as `cd /D <dir> && <tblgen> ... && cmake -E
  cmake_transform_depfile ...`: the hook runs the steps itself, in order, sharing the
  command's output pipe, and stops at the first that fails. No `cmd.exe` starts. Each step
  gets the directory and environment `cmd.exe` would have given it. The line is decided in
  full before anything runs, and it goes to the real `cmd.exe`, unchanged, unless it is the
  system's `cmd.exe` with `/C "..."`; the steps are joined by `&&`; nothing in it is
  something `cmd.exe` would interpret (`|`, `<`, `>`, `^`, `%`, `!`, a lone `&`, `||`,
  parentheses, `@`, a line break); the only built-ins are `cd /D <existing dir>` and
  `cd .`; and every other step names an existing `.exe` by its path. Every line goes to
  `cmd.exe` when it has an `AutoRun` command or its extensions turned off.
- **Three `cmake -E` steps**, done by the hook itself in the forms CMake's Ninja generator
  writes: `copy` and `copy_if_different` with one source and one target, and
  `cmake_transform_depfile Ninja gccdepfile`. They give the same bytes, exit codes and file
  attributes as `cmake.exe`; anything unexpected runs the real `cmake.exe` for that step,
  having written nothing. `BUILDOZER_NINJA_REAL_CMAKE=1` always runs `cmake.exe`.

What it leaves to `cmd.exe`: link steps (`cmake -E vs_link_exe` and `vs_link_dll`) and other
`cmake` commands. `cmake.exe` is refused by the server (section 3.11), so the linker it
starts runs cold.

Ctrl+C reaches ninja, which sends a break to each command's process group. For a stand-in the
hook cancels the command instead: a warm one by closing its connection, a cold one by passing
the event on. Either way the command ends with `STATUS_CONTROL_C_EXIT`, as a cold one would.

A warm tool keeps its `.exe` open. Within one build this does no harm: a tool's users depend
on its link, so ninja relinks a tool before any of them runs it, and the private server ends
with the build. A server named by `BUILDOZER_PIPE` outlives the build, and a later build
cannot relink a tool while that server holds a worker of it.

### 5.3 lit

lit runs warm through `lit\buildozer_lit.py`, or through a `check-*` target under
`buildozer ninja`. Nothing in the llvm-project checkout changes.

The wrapper starts a server tied to itself, puts `lit\buildozer_lit` on `PYTHONPATH`, runs
the lit command, stops the server and prints what the pools did and where the processor time
went. The folder holds a `sitecustomize.py` that loads `lit\buildozer_lit_shim.py` into lit
and into each of lit's worker processes.

The shim replaces `subprocess.Popen` with a subclass that overrides only `_execute_child`.
By then `Popen` has prepared the child's three handles; the shim sends them with the job,
and on a fallback calls the original `_execute_child` with the same arguments, so the cold
child is exactly the one lit would have made. A warm job's waits, polls, kills and lit's
timeouts go through the connection; a worker's process id is never killed by mistake. The
job gets lit's command-line string as its `GetCommandLineW`.

lit runs `not` itself, except for `not --crash` and a `| not` that a substitution turned into
a path; then it starts `not.exe`, which would start its tool cold. The shim applies
`not.exe`'s rules to the tool's warm result instead: its program search, its exit-status
mapping, the variables `--crash` sets, and nesting. What it cannot answer exactly goes to the
real `not.exe`.

What the shim always runs cold, and why:

- **GoogleTest shards.** Each shard has its own `GTEST_*` environment, which GoogleTest reads
  in static constructors, so a worker would serve one job.
- **JIT tools** (`lli`, `lli-child-target`, `llvm-jitlink`, `llvm-jitlink-executor`,
  `clang-repl`). The code they generate calls `printf` from `msvcrt.dll`, whose standard
  streams still name the worker's own handles.
- **`c-index-test`.** Seven tests of clang's `Index` directory end differently warm, also on
  a worker's first job. Not root-caused.
- **Programs created or written after lit started.** A test that builds or copies a program
  may rebuild or delete it later, which a warm worker would prevent while it maps the image.
- Programs in `BUILDOZER_LIT_EXCLUDE` (`llc,opt`; `*` for all).

`BUILDOZER_LIT_TRACE=<dir>` writes one JSON line per child, warm or cold, with clock
readings at each step; the wrapper then passes `--timing` to the server.

### 5.4 Processes that warm jobs start

A tool in a worker can start processes of its own: clang's driver starts `clang -cc1` and the
linker when a command has more than one job (two sources, a `/Yc` compile,
`-fno-integrated-cc1`), and `llvm-reduce` starts its interestingness test for every
candidate. The worker hooks the image's `CreateProcessW` and sends a call it can reproduce
exactly to the server that launched it, as an ordinary `run` request (`children.rs`). If the
server takes it, the child runs in another worker.

The tool waits on a stand-in: an event that the server creates for the child's run,
duplicates into the worker (`exit_event` in the request), and signals after it has written
the `exit` reply, or when the run ends any other way. The tool's own `WaitForSingleObject`
waits on it; no thread of the worker's does. The worker answers `GetExitCodeProcess`,
`TerminateProcess` and `CloseHandle` for the stand-in.

A call stays cold when it cannot be reproduced exactly (creation flags, handles not
inherited, a `STARTUPINFO` asking for more than the standard handles, a console handle, no
application name), when the parent asks for process statistics (`-fproc-stat-report`,
`CC_PRINT_PROC_STAT`: a stand-in has no process times to report, and none are invented), for
`llvm-symbolizer` and the tools the lit shim runs cold, and when the server answers
`fallback`. A parent holds its worker while its children run; a child whose pool is at its cap
starts cold at once, so a waiting parent cannot block the pool. A child still running when
its parent's job ends is stopped. `BUILDOZER_CHILDREN=cold`, in the server's environment or in
a job's, keeps children cold.

### 5.5 Settings

Command-line options are in `buildozer --help` and at the top of `lit\buildozer_lit.py`.
Everything else is an environment variable:

| Variable | Read by | Effect |
|---|---|---|
| `BUILDOZER_PIPE` | `serve`, `run`, `ninja`, `buildozer_client.py` | the pipe to use; for `buildozer ninja`, a running server to use instead of starting one |
| `BUILDOZER_NINJA` | `ninja` | the `ninja.exe` to run (default: the one on `PATH`) |
| `BUILDOZER_NINJA_LOG` | `ninja` | a file to append one JSON line to per process ninja asks for: how it ran, and why |
| `BUILDOZER_NINJA_SERVER_LOG` | `ninja` | where the server it starts writes its `--verbose` log |
| `BUILDOZER_NINJA_EXCLUDE` | `ninja` | programs to leave to ninja, by name: `llvm-tblgen,lld-link` |
| `BUILDOZER_NINJA_REAL_CMAKE` | `ninja` | `1`: run the `cmake -E` steps of `cmd.exe` lines with `cmake.exe` |
| `BUILDOZER_LIT_SHIM` | `ninja` | the folder of lit's `sitecustomize.py` (default: `buildozer_lit` beside `buildozer.exe`, else `lit\buildozer_lit` of the checkout it was built in) |
| `BUILDOZER_EXE` | `buildozer_lit.py`, the tests | the `buildozer.exe` to use |
| `BUILDOZER_LIT_EXCLUDE` | the lit shim | tools to always run cold, by name; `*` for all |
| `BUILDOZER_LIT_TRACE` | the lit shim | a folder: one JSON line per child, with clock readings |
| `BUILDOZER_CHILDREN` | the server, a job | `cold`: processes that warm jobs start run cold |
| `BUILDOZER_PRIVATE_HEAP` | the server, passed to workers | `off`: no private heap; tools without rpmalloc run cold |
| `BUILDOZER_PRIVATE_HEAP_IMAGES` | the server | executables or folders, separated by `;`, that get a private heap although their folder holds no LLVM tool |

buildozer sets a few more for its own use: `BUILDOZER_LIT_PIPE`, `BUILDOZER_LIT_STATS` and
`BUILDOZER_LIT_SINCE` for the lit shim, `BUILDOZER_NINJA_HOOK` for the hook in ninja, and the
worker handshake (`BUILDOZER_DISPATCH_RVA`, `BUILDOZER_DISPATCH_PROLOGUE`,
`BUILDOZER_EXIT_RVA`, `BUILDOZER_EXIT_STUB`, `BUILDOZER_CMD_PIPE`, `BUILDOZER_RES_PIPE`,
`BUILDOZER_CHILD_PIPE`). The tests read `BUILDOZER_TEST_*` variables, described in each test.

## 6. The same as cold

A warm job is correct when a client cannot tell it from a cold one: the same exit code, all
32 bits of it; the same bytes on stdout and stderr, with end-of-file at the same point; the
same files written; and the same answers to everything the tool asks about itself (command
line, module name, working directory, environment, standard handles and their types).
Comparing object files requires `/Brepro`, because an object carries the time it was made.

Known differences, all small and stated:

- A crash's stack dump has a few more frames, below `main`, from the worker's serve loop.
- A warm process id is the worker's (lit) or a stand-in's (ninja, warm children), and a
  stand-in has no process times or memory counters.
- A child still running when its parent's job ends is stopped; a cold child would outlive
  its parent.
- Only `stdout`'s C stdio buffer is flushed when `main` returns. A `FILE` the job opened and
  left unflushed loses its tail. LLVM tools do not do this.
- A standard handle a static constructor cached before `main` still names the worker's own
  handle; none was found in the LLVM tools tested.
- Without the client's command-line string, `GetCommandLineW` is the arguments re-quoted.

How this is tested:

- `cargo test` runs the unit tests of every crate: the `main` search on synthetic code, the
  import-table checks, command-line quoting and `cmd.exe` parsing, the pool decisions, the
  private heap's allocator, the assembly that returns from an abandoned `main`, and more.
- `tests\test_buildozer_serve.py` runs jobs warm through a server with one worker per pool,
  then cold, and compares exit codes, output and the files written, including compiles,
  links, resource and assembler jobs on the same worker one after the other. It also checks
  the server's counters, so that a test cannot pass because everything ran cold.
- `tests\test_buildozer_ninja.py` builds the same tree with plain ninja and with
  `buildozer ninja` and compares what ninja printed, exit codes and every file written,
  including `cmd.exe` lines, `cmake -E` steps, failures, and Ctrl+C.
- `tests\test_buildozer_children.py` compares warm and cold runs of commands that start
  children, among them two sources compiled and linked in one `clang-cl` call.
- `tests\test_buildozer_lit_shim.py` covers how lit waits for, polls, times out and kills a
  warm job, and `not`.
- `tests\test_buildozer_lit_rebuild.py` runs a small lit suite whose tests build, copy,
  rebuild and delete programs, and shows that it fails without the shim's rule for new
  programs.
- `tests\test_buildozer_private_heap.py` builds `tests\private_heap_test.cpp` with the
  static C runtime and without a replacement allocator, and runs it warm and cold.

Each Python test says in its first lines which variables it needs; it is skipped without
them. Tests that compile programs need a folder where compiling and running programs is
allowed (not the temporary folder, which security software may watch).

On full suites, measured on two machines with their antivirus active: no test of the LLVM,
clang and lld suites changed its result between cold and warm.

## 7. Measured results

The figures below come from two machines, both with their antivirus active:

- machine one: AMD Ryzen 9 5950X, 16 cores and 32 logical processors, 64 GB, with the
  LLVM tree excluded from scanning;
- machine two: AMD Threadripper PRO 3975WX, 32 cores, with other security software.

Times are medians of repeated runs unless stated otherwise. Cold is a run without buildozer,
where every command starts a process; warm is the same run with buildozer.

**lit**, machine one, `-j32`, an optimized build of unmodified LLVM (Release, ThinLTO,
assertions off, all targets, `LLVM_ENABLE_RPMALLOC=ON`). The tests timed are those that pass
in every build that was measured, and some of those builds have the X86 target only: 29,117
of the llvm suite's 69,208 tests, 21,328 of clang's 26,721 and 2,026 of lld's 3,294. The
server ran with `--max-workers 97`; the default on machine one is 64.

| Suite | Tests | Cold (without buildozer) | Warm (with buildozer) | Linux |
|---|---:|---:|---:|---:|
| llvm | 29,117 | 372.9 s | 120.1 s | 49.2 s |
| clang | 21,328 | 545.9 s | 262.1 s | 126.0 s |
| lld | 2,026 | 70.9 s | 24.6 s | 6.3 s |

The Linux column is the floor: the same tests at the same LLVM commit on machine one, on a
system where starting a process costs so little that there is nothing to keep warm. Windows
is unlikely to reach it. Warm runs cover 68% to 78% of the distance from cold to Linux. The
Linux runs were made under WSL 2 with 32 processors and 31 GB, with the sources and the
build on the Linux file system, no Windows folder in `PATH`, and lit at `-j32`; the figures
are medians of three rounds. That build is Release, assertions off, all targets, compiled by
clang 21 and linked by lld, without LTO and with one executable per tool, so a build
configured like the Windows one would be somewhat faster still. Of the tests listed, Linux
does not support 52 of llvm's, 24 of clang's and 13 of lld's, and lit skips them.

The saving is processor time, much of it in the kernel. All three suites together kept the
machine busy for 30,894 processor-seconds cold, 66% of them in the kernel, and 10,300
processor-seconds warm, 49% in the kernel.

The same three suites on an assertions build add up to 974 s cold and 442 s warm on
machine one. Changes to lit itself, outside this repository, add to the saving: with them,
the same comparison (cold without them, warm with them) is 974 s to 330 s on machine one
and 893 s to 286 s on machine two.

**Whole suites, and the limit on workers** (`--max-workers`), machine one, `-j32`, one run
each, on the optimized build that has those lit changes. Every test ended as it did cold in
every run; two tests of the clang suite fail, cold and warm alike. The time is that of the
lit command; stopping the server comes after it.

| Suite | Workers in all | Time | Workers launched | Idle workers ended | Most memory the workers committed | Stopping the server |
|---|---:|---:|---:|---:|---:|---:|
| llvm, 69,208 tests | cold | 511 s | | | | |
| | 64 (default) | 279 s | 16,215 | 15,545 | 2.8 GB | 0.5 s |
| | 97 | 232 s | 4,612 | 3,909 | 3.4 GB | 3 s |
| | 128 | 223 s | 2,036 | 1,302 | 3.7 GB | 26 s |
| | 192 | 217 s | 1,054 | 205 | 4.3 GB | 6 s |
| | 256 | 220 s | 977 | 74 | 4.9 GB | 31 s |
| clang, 26,721 tests | cold | 475 s | | | | |
| | 64 (default) | 248 s | 2,539 | 2,462 | 3.8 GB | 0.6 s |
| | 97 | 239 s | 458 | 327 | 4.5 GB | 0.7 s |
| | 128 | 239 s | 329 | 86 | 4.2 GB | 7 s |
| | 192 | 238 s | 285 | 51 | 4.8 GB | 60 s |

The llvm suite spreads its jobs over many tools (211 pools), so the limit decides how often
a worker is ended to make room and launched again: 97 workers save 47 s over 64, and 192
save 15 s more. The clang suite runs mostly clang: it gains 9 s from 97 workers and nothing
beyond. Memory does not set the limit for these suites, where a further 64 workers commit
well under 1 GB. Stopping the server is what gets slow with many workers, unevenly, and has
not been looked into. Three times the processor count, 96 here, gets most of the gain and
still stops quickly.

**One small tool from start to exit** (`count.exe`, one job at a time, machine one): about
14 to 16 ms cold, 0.53 ms warm.

**A build with `buildozer ninja`**, machine one: the `opt` target of an LLVM tree
configured for X86, compiled by the optimized `clang-cl` above and linked by `lld-link`,
1,949 steps from a clean tree, plain ninja and `buildozer ninja` alternating:

| Compiled with | Runs each way | Plain ninja | `buildozer ninja` |
|---|---:|---:|---:|
| `/Od` | 3 | 235 to 258 s | 102 to 106 s |
| `/O2` | 2 | 320 to 333 s | 131 to 133 s |

Of the 1,949 processes ninja asked for, 1,868 ran warm in each; 70 of the others were runs
of the tree's own table generators, which that tree links with the C runtime as DLLs. Of the
2,029 files a build writes, all are identical between plain ninja and `buildozer ninja`
except four objects that the Microsoft assembler stamps with the time, and the library that
holds them. Not yet timed on machine two.

The start-up of the tools does not account for this gain. `clang-cl --version` takes 38 ms
from start to exit alone and 120 ms with 32 starting at once, which for 1,949 processes is a
few seconds of a build on machine one.

**Why a build can gain that much on machine one.** Its antivirus delays the processes that
ninja starts. This was measured on 689 Chromium compiles whose files were outside the folder
excluded from scanning, 24 at a time. Two traces taken during such a build show the
antivirus's process-creation callback making one blocking request per command-line argument
of the new process, about 340 for such a compile, to six threads of its own, each bound to
one processor, where a request can wait behind a compiler. That came to 0.6 to 0.7 s per
process when the parent was `ninja.exe` (a signed one or not) or `buildozer.exe`, against
about 20 ms when the parent was `python.exe`, for which the callback made no such request.
Why the parents are treated differently is not known. Ninja starts every command from one
thread, so with that delay only 7 or 8 of the 24 compiles were alive at once.
`buildozer ninja` answers ninja's `CreateProcessA` without starting a process, so a warm
command is not delayed, and the server starts only its workers.

| The 689 compiles, started by | Time |
|---|---:|
| plain ninja | 425 s |
| a Python script, one process per compile | 174 to 176 s |
| warm workers | 165 to 167 s |

Against a launcher that is not delayed, warm workers saved about 5% on these compiles. The
rest of what `buildozer ninja` gains in such a build is the delay it avoids. Plain ninja loses
most of the delay in two other ways: 160 of those compiles took 87 s as they are, 45 to 49 s
with each command's arguments in a response file, and 47 to 50 s with ninja started at
below-normal priority, against 46 s from the Python script.

The delay depends on where the files are. With compiler, sources and objects all inside the
excluded folder, 160 LLVM compiles took the same time from ninja and from the Python script
(32 to 34 s against 31 to 32 s); with only the objects written outside it, 49 s against 31 s.
Which case the `opt` builds above were in was not recorded: a gain of their size is what the
delay produces, and warm workers alone do not.

A full Windows release build of LLVM on machine one (two stages, ThinLTO and PGO, with the
test suites) showed the delayed pattern. Sampled every 15 s, the compile phases used 18% to
28% of the processors under plain ninja and 61% to 100% under `buildozer ninja`, while
`check-llvm`, whose commands lit starts from Python, used 91% without buildozer. The build
took 20,015 s and 19,187 s with plain ninja (two runs) and 12,634 s with `buildozer ninja`
(one run): its first-stage configure and build went from 1,965 s to 599 s, and its first
`check-llvm` from 378 s to 143 s. Which exclusions were in effect during those runs was not
checked.

**`buildozer run` as CMake's compiler launcher** (not recommended): ninja building seven LLVM
libraries, 778 objects, `/O2` and `/Od`. On machine one it took 0.79 to 0.85 of the
time without a launcher, with identical objects. On machine two the same
configuration was 25% to 67% slower than no launcher, and `ninja.exe` itself used three
times the processor time. This is why `buildozer ninja` exists: it starts no process per
warm command.

**Tools without rpmalloc (the private heap)**, machine one: LLVM tools built `/MT` without
rpmalloc, X86 only, assertions on, lit on 12,471 tests at `-j32`: 106 s cold, 64 s warm, every
test ending as it did cold.

**Where a warm build's processor time goes.** A profile of the compile phase of a
`buildozer ninja` build (`/Od`, 35 warm workers, machine one): of the busy processor time,
76% was the compilers' own code, 4.3% file-system calls made by the compilers, and 3.4% page
faults. The worker's reset took 0.7% of the workers' time.

**Warm children** made the children themselves faster (`FileCheck` under `llvm-reduce`: 6 ms
against 39 ms) but did not measurably shorten `check-llvm` or the `opt` build on the first
machine. They are on by default; `BUILDOZER_CHILDREN=cold` turns them off.

## 8. Limits

What stays cold today, and why:

- **Tools linked with the C runtime as DLLs (`/MD`)**, LLVM's default on Windows: their heap
  cannot be restored ([section 10](#10-future-plans)). On 14,403 lit tests of LLVM, clang and
  lld on machine one (X86, assertions on, without rpmalloc, `-j32`), such a build takes
  221 s, against about 211 s for the same build `/MT` cold and about 130 s `/MT` warm. What matters
  is how the tool that runs was built, not what it builds: an `/MT` `clang-cl.exe` runs warm
  while it builds an `/MD` tree, and only the tools that tree builds and runs (mostly the
  table generators) stay cold.
- **Programs that are not LLVM tools**: Python, `cmd.exe`, `cmake.exe`, and the Unix tools of
  Git for Windows that lit tests use (`sed`, `grep`, `cp`, ...). In the clang suite, about
  3,700 of about 128,500 processes stayed cold, most of them these.
- **Link steps of a CMake build**, which go through `cmake -E vs_link_exe`, and tools that
  `cmcldeps.exe` starts for resource compiles: `cmake.exe` and `cmcldeps.exe` are not
  workers, so the processes they start are not warm children.
- **JIT tools, `c-index-test`, GoogleTest shards and programs written during a lit run**
  (section 5.3).
- **Jobs whose worker cannot be reset** (section 3.9) still run warm, but retire their
  worker, and a later job may wait for a new one. A tool that leaves a thread of its own
  running after `main` returns is the usual case.
- **Rebuilding a tool a worker holds.** A warm worker keeps its image open, so a tool cannot be
  rebuilt or deleted while a worker of it lives. The private servers of `buildozer ninja` and
  `buildozer_lit.py` end with their run; an idle worker of a long-running server ends after
  30 s.
- **Memory.** Every worker is a process of its tool, with its own memory. On a 32-processor
  machine, a lit run keeps up to 64 workers by default.
- **Build gains depend on the machine.** On machine one, most of what `buildozer ninja`
  gains in a build is a delay that its antivirus adds to the processes ninja starts; warm
  workers themselves saved about 5% on compiles (section 7). `buildozer ninja` has not been
  timed on machine two, or on any machine without such a delay, where a build may gain no
  more than that. `buildozer run` as a launcher was slower than no launcher on machine two.

## 9. Tried and not kept

These were built or measured and set aside. They are recorded so that nobody repeats them
without a new reason.

- **Keeping a job's memory mapped for the next job.** A cache in front of rpmalloc kept the
  regions a job had used mapped and resident, instead of releasing them at the reset, to save
  mapping about 80 MB fresh per compile and faulting it in again. On builds through two
  machines it stayed within the run-to-run spread, for 6 to 10 GB more committed memory, and
  through the server on `check-llvm` it gave no gain. Removed.
- **Taking the snapshot after a warm-up job.** A larger pinned pool lets later jobs allocate
  into memory that is already mapped, but every reset then restores the larger pool, and the
  pool holds more memory in every worker. The two costs roughly cancel, and the memory does
  not. The snapshot is taken before the first job.
- **Copying the whole snapshot back at every reset.** Under a lit run at `-j32` the copy is
  limited by memory bandwidth: a reset took 6.90 ms on average, against 0.54 ms on a quiet
  machine. Comparing first and writing only the lines that differ brought it to 3.03 ms, and
  `check-llvm` on machine one from 160.0 s to 128.9 s and 127.4 s in the same session,
  with the same results.
- **`buildozer run` as CMake's compiler launcher for builds.** One extra process per compile:
  faster than no launcher on machine one, clearly slower on machine two (section 7). Kept as
  a generic client; `buildozer ninja` replaces it for builds.
- **Hooking the multicall driver's `findTool` instead of `main`**, found by searching the
  executable for references to the names of its tools. It worked for the llvm-driver up to
  LLVM 23 only, where `findTool` was replaced by a class `main` constructs and calls through a
  C++ member. Finding `main` from the entry point works for every executable linked with the
  MSVC C runtime, the driver and plain tools alike, in well under a second.
- **Exporting a tool table from LLVM.** It only helps toolchains that can be rebuilt with the
  change, and finding `main` needs none. A trap for anyone who tries: `LLVM_ABI_EXPORT` expands
  to nothing in a static build, so such a table compiles and exports nothing; an explicit
  `extern "C" __declspec(dllexport)` would be needed.
- **Translating handles at every import.** A first design for standard streams replaced the
  worker's handles with the job's at every import that takes a handle (`ReadFile`,
  `WriteFile`, `GetFileType`, `GetConsoleMode`, ...). Its completeness rested on a list. The
  design kept replaces the handles at the two places a standard stream's handle is read from
  (section 3.4), so every function sees the job's real handle.
- **A read posted on the connection as a child's stand-in.** An overlapped read on the child's
  connection, whose event would be the process handle the tool waits on, does not work:
  Windows cancels the reads a thread posted when that thread exits, with or without a
  completion port, so a tool thread ending before its child would see the child end. The
  server-signalled event replaced it.
- **Redirecting the heap imports of the shared `ucrtbase.dll`**, to serve `/MD` tools. System
  DLLs allocate through it during jobs (in every run of some tools), and those blocks must
  survive the reset. See [section 10](#10-future-plans) for the approach that might work.

## 10. Future plans

These are directions, not commitments. Gains given here are estimates unless stated.

### A resident daemon

Today nothing warm survives between builds. The server ends with the build or the lit run that
started it (`--parent`) or on `--stop`, and its workers end when idle. A server that stays
resident would keep workers warm across builds and lit runs, and would be the natural owner of
anything worth remembering between jobs: the caches below, the verdicts on images, Visual
Studio detection. Incremental builds would gain most, because they consist of a few short
steps and pay start-up cost on every one.

What a daemon has to solve:

- **Replacing tools it holds.** A warm worker keeps its executable mapped, so a rebuilt tool
  cannot be written while a worker holds it. Today lit runs cold every program written after
  it started, and the private servers end with their run. A daemon would need to notice that a
  build is about to write a tool it holds (or that it was replaced under a new name) and end
  those workers first.
- **Invalidation.** Pools are keyed by an image's path, size and modification time, and the
  `main` cache by its hash; a daemon must also drop pools, verdicts and cached results when an
  image or what it depends on changes.
- **A memory budget.** Idle workers of dozens of tools add up. A daemon needs a budget and an
  eviction policy across builds, not just within one.
- **The pipe.** Its lifetime, and its security for a server that outlives the session that
  started it.

### Tools linked with the dynamic C runtime (`/MD`)

LLVM's default configuration on Windows uses the C runtime as DLLs, so most LLVM builds get
nothing from buildozer until they are configured with `CMAKE_MSVC_RUNTIME_LIBRARY=MultiThreaded`.
The reset covers the executable's own data, the serving thread's thread-local block and the
allocator's regions. The dynamic C runtime allocates from the process heap, which the loader
and system DLLs share, so it cannot be rolled back, and redirecting the shared `ucrtbase.dll`
is ruled out (section 9).

Giving the executable private copies of the C runtime DLLs, whose heap imports the worker
would redirect and whose writable data the snapshot would hold, worked in a cold experiment:
297 build steps gave identical files and 15,021 lit results were unchanged. It was never run
warm, relies on undocumented loader behaviour and on finding unexported C runtime data, and
would touch most worker modules (an estimated 1,300 to 2,000 lines). The possible gain is the
difference between 221 s for `/MD` cold and about 130 s for `/MT` warm on the lit run of
section 8. Until then, configure LLVM with the static C runtime.

### A cache for file lookups and file contents

clang builds a fresh `FileManager` per invocation, so its caches never span jobs; a cache in
buildozer would be new reuse. The profile in section 7 bounds the gain: the compilers' file
system calls are about 4% of busy processor time (opening files 1.7%, status by name 0.8%), so
the ceiling is a few percent. The risks are real: a file handle is used by many other Win32
calls, which a synthesized handle would have to answer, and a stale entry gives a wrong object
silently. If it is built:

- start with status results (and failed lookups) for folders that cannot change during a
  build, such as the Visual Studio and Windows SDK include folders, where no handle is
  synthesized;
- take a profile with file names first, to know which lookups repeat;
- let the daemon own the cache, in a shared memory section that workers map before their
  snapshot, so that a lookup is a read in the worker's own address space rather than a
  round trip to the server.

### Visual Studio and Windows SDK detection

clang's driver looks for Visual Studio and the Windows SDK in every compile (the `PATH`, the
setup configuration, the version of the MSVC tools). It is under 0.1% of the profiled build,
but a natural question for a daemon to answer once.

### Processes that workers do not start

LLVM tools that `cmcldeps.exe` starts for resource compiles, and links that go through
`cmake -E vs_link_exe`, run cold: those helpers are not workers, and `buildozer ninja` leaves
link lines to `cmd.exe`. The hook could read a `vs_link_exe` line and run its linker and
manifest steps itself, as it does for `cmake -E copy`, if CMake's behaviour for those steps can
be reproduced exactly.

### A faster reset under load

The reset reads the whole snapshot to find the few hundred kilobytes a job changed. A write
watch on the pinned pool (`MEM_WRITE_WATCH` and `GetWriteWatch`) or write protection on the
image's sections would name the changed pages directly. Each changes how the restore decides
what to restore, which is where an error would be silent, so each needs a measurement first.

### CMake's configure step

In one profiled run of a full LLVM configure on machine one, configuring took 76 s and
generating 41 s. The 92 compiler probes take 26 s, of which 14 s are the probe builds
themselves; running them warm would save about 5 s, and about 47 s is CMake's own script
processing. Remembering probe results between fresh configures is the more promising idea (an
upper limit of about 24 s, not tried).

### Integration with LLVM's own build

The `check-*` targets and the build could use warm workers without a wrapper command, for
example through an option of LLVM's CMake that starts a server for the build and points lit at
it.

### Smaller items

- Redirect the standard streams of the C runtime DLL already loaded in a worker, so that JIT
  tools can run warm.
- Find why `c-index-test` behaves differently warm.
- Choose the limit on workers from the memory there is and from the number of tools a run
  uses, not from the processor count alone, and find why stopping a server that holds many
  workers can take up to a minute (section 7).

### Signing and security software

buildozer injects a DLL into ninja and into every tool it serves, which is what security
software watches for. Its own executable and DLLs are not signed, and it has been run under two
security products only. Signed releases, and tests under more products, are open.

### Timing on more machines

`buildozer run` as a launcher was faster than no launcher on machine one and clearly slower
on machine two. `buildozer ninja` should be timed on machine two and on more machines before
its build gains are relied on: on machine one, most of the gain is a delay that the antivirus
adds to the processes ninja starts (section 7). The measurement to make is a build on a
machine without that delay, with a profile of the cold build beside it.

## 11. Repository layout

```
Cargo.toml                    the workspace
crates/common/                shared by every crate
  src/lib.rs                  the worker protocol, the server protocol (module serve),
                              the environment variables of the handshake
  src/client.rs               the client side of the server's pipe (run, ninja hook, children)
  src/cmdline.rs              Windows command-line quoting and cmd.exe /C parsing
  src/iat.rs                  redirecting an import of the main image
  src/heapapi.rs              the heap functions the private heap answers
  src/image.rs                reading the loaded image's headers
crates/host/                  buildozer.exe
  src/main.rs                 the commands and the usage text
  src/ninja.rs                buildozer ninja
  src/client.rs               buildozer run
  src/worker.rs               launching a worker suspended and injecting the bootstrap
  src/image/                  reading an executable: pe.rs (headers, imports, the allocator
                              check), x64.rs (instruction decoder), entry.rs (finding main and
                              exit), detect.rs (the cache beside the image)
  src/serve/                  buildozer serve: mod.rs (options, lifetime), pipe.rs (the pipe
                              and its security), pool.rs (pools, verdicts, launches),
                              connection.rs (one request and its job), status.rs
crates/bootstrap/             buildozer_bootstrap.dll, loaded into every worker
  src/lib.rs                  DllMain and the one-shot patch on main
  src/serve.rs                the serve loop: one job, then the reset
  src/mainargs.rs             checking that main was called as main(argc, argv, envp)
  src/handshake.rs            reading the handshake and checking main's bytes
  src/cmdline.rs              GetCommandLineW per job
  src/identity.rs             GetModuleFileNameW per job
  src/stdio.rs                standard handles and environment per job
  src/terminators.rs          the atexit entries a job registered
  src/exits.rs                surviving exit and TerminateProcess
  src/containment.rs          reporting crashes and exits that end the worker
  src/heap.rs                 memory tracking, reclaim, the thread guard
  src/threadpool.rs           thread-pool work objects, emulated
  src/snapshot.rs             the snapshot and the restore
  src/handles.rs              closing the file handles a job left open
  src/private_heap.rs         the heap for tools without rpmalloc
  src/children.rs             processes a job starts, sent to other workers
  src/iat.rs, image.rs, ipc.rs, log.rs   helpers
crates/ninjahook/             buildozer_ninja_hook.dll, loaded into ninja.exe
  src/lib.rs                  the CreateProcessA hook, stand-ins, cmd.exe lines
  src/cmake.rs                cmake -E copy, copy_if_different, cmake_transform_depfile
lit/
  buildozer_lit.py            runs lit with a server of its own and reports
  buildozer_lit_shim.py       the shim loaded into lit's processes
  buildozer_lit/sitecustomize.py   loads the shim
  buildozer_client.py         the server's protocol in plain Python
tests/                        end-to-end tests, warm against cold (section 6)
tools/
  trace_build.ps1             records an xperf trace of a build that is running
  analyze_profile.py          attributes such a trace by process and module
docs/design.md                this document
```
