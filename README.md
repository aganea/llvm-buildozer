# llvm-buildozer 2.0

llvm-buildozer runs LLVM's lit tests faster on Windows, and speeds up builds of LLVM, by
keeping LLVM tools resident instead of starting a process for every command.

[![A yellow bulldozer with a silhouetted driver and an LLVM wyvern badge pushes a pile of printed C and C++ code, sending sheets flying to the right](docs/buildozer-banner.jpg)](docs/buildozer-llvm-code.png)

<!--
Banner source excerpts from the LLVM Project, licensed under Apache-2.0 with LLVM exceptions.
https://github.com/llvm/llvm-project/blob/cbd76019d696935e136b91d63ed2470f6ad33345/llvm/tools/llvm-c-test/metadata.c#L35-L54
https://github.com/llvm/llvm-project/blob/cbd76019d696935e136b91d63ed2470f6ad33345/llvm/examples/HowToUseJIT/HowToUseJIT.cpp#L45-L102
https://github.com/llvm/llvm-project/blob/cbd76019d696935e136b91d63ed2470f6ad33345/llvm/lib/IR/IRBuilder.cpp#L61-L73
-->

Starting a process on Windows is expensive, and an LLVM tool does a lot before `main`: its
image is loaded and relocated, the C runtime initializes, and static constructors register
targets, passes and options. A lit run starts hundreds of thousands of short tool processes,
and for most of them that start-up is most of the work. buildozer starts each tool once as a
**worker**, stops it just before `main`, and then calls `main` again for every command that
names the tool, putting the tool's memory back to its start-up state after each one. The
tools are not modified; buildozer needs no symbols and no change to LLVM.

A command that runs in a worker is called **warm** here. One that cannot runs **cold**: as
an ordinary process, exactly as it would without buildozer. Every command must give the same
exit code, output and files either way.

**Status:** experimental. Windows on x64 only. It has been used on LLVM's own build and
test suites on two machines.

An earlier in-tree prototype of the same name ([D86351](https://reviews.llvm.org/D86351))
made LLVM thread-safe and ran tools on a thread pool in one process. This version needs no
change to LLVM: each worker is a separate process of the unmodified tool.

## What it needs

- Windows on x64.
- A Rust toolchain for `x86_64-pc-windows-msvc`, to build buildozer.
- Python 3, for lit.
- LLVM tools built with the static C runtime (below). Tools built with the C runtime as DLLs,
  LLVM's default on Windows, still work but always run as ordinary processes.

## Building

```
cargo build --release
```

This gives `target\release\buildozer.exe`, `buildozer_bootstrap.dll` (loaded into every
worker) and `buildozer_ninja_hook.dll` (loaded into ninja). Keep the three together.

## Building LLVM so that its tools can run warm

The tools must be linked with the static C runtime. The simplest way is LLVM's option for
its rpmalloc allocator, which selects the static C runtime by itself:

```
cmake ... -DLLVM_ENABLE_RPMALLOC=ON
```

The results below were measured with this option. LLVM does not support it for Debug builds.

Without rpmalloc, select the static C runtime directly:

```
cmake ... -DCMAKE_MSVC_RUNTIME_LIBRARY=MultiThreaded
```

The tools then allocate from the Windows heap, and buildozer gives each worker a heap of its
own. This works too, but multi-threaded tools such as `lld-link` are somewhat slower warm
than they are with rpmalloc.

Changing either option in an existing build folder rebuilds everything. Libraries built
elsewhere and linked into the tools, such as zlib, must use the static C runtime too.

What matters is how the tool that runs was built: an `/MT` `clang-cl.exe` runs warm while it
builds a tree configured with the default `/MD`; only the tools that tree builds and runs
stay cold.

buildozer writes a small cache file, `<tool>.rvacache.json`, beside each tool it serves.
When it cannot write there, as in `C:\Program Files\LLVM\bin`, it writes
`llvm-buildozer\rvacache\<tool>-<hash>.rvacache.json` in your temporary folder instead,
without a warning. buildozer never deletes those files.

## Using it

### Builds and `check-*` targets: `buildozer ninja`

```
buildozer ninja -C C:\llvm\build check-llvm
buildozer ninja -C C:\llvm\build clang lld
```

Every argument goes to ninja unchanged. buildozer starts ninja with a hook that sends each
command to a warm worker instead of starting a process, runs CMake's
`cmd.exe /C "cd ... && ..."` lines without `cmd.exe`, and makes lit, when a `check-*` target
runs it, send its commands to the same workers. When ninja exits, a one-line summary on
stderr says how many commands ran warm and why the others did not. If ninja cannot be hooked,
it runs plain.

### lit directly

```
python lit\buildozer_lit.py -- python C:\llvm\build\bin\llvm-lit.py -sv -j32 C:\llvm\build\test
```

The wrapper starts a server for the run, loads a small shim into lit's Python processes, runs
lit, and prints what ran warm. Nothing in the llvm-project checkout changes.

`--serve <option>` passes an option on to the server. The one that matters for lit is the
limit on workers, for example `--serve --max-workers --serve 96` (see [Results](#results)).

### Other uses

`buildozer serve` runs the server on its own, and `buildozer run -- <program> <args>` sends one
command to it, or runs it cold when it cannot. `buildozer run` is not recommended as CMake's
compiler launcher: it is a process of its own per command, which can cost more than it saves.
`buildozer --help` gives the full usage.

## Settings

The ones most users need; [the design document](docs/design.md#55-settings) lists them all.

| Variable | Effect |
|---|---|
| `BUILDOZER_NINJA` | the `ninja.exe` to run (default: the one on `PATH`) |
| `BUILDOZER_NINJA_LOG` | a file to append one JSON line to per command: how it ran, and why |
| `BUILDOZER_NINJA_EXCLUDE` | programs to leave to ninja, comma-separated: `llvm-tblgen,lld-link` |
| `BUILDOZER_LIT_EXCLUDE` | tools lit always runs cold, comma-separated; `*` for all |
| `BUILDOZER_CHILDREN` | `cold`: processes started by warm tools (clang's `-cc1`, `llvm-reduce`'s tests) run cold |

## Results

**Cold** is a run without buildozer, where every command starts a process. **Warm** is the
same run with buildozer.

Measured on machine one, a 16-core Ryzen 9 5950X with 32 logical processors, its antivirus
active. Times are medians of repeated runs.

lit at `-j32`, an optimized build of unmodified LLVM (`LLVM_ENABLE_RPMALLOC=ON`), on the
part of each suite that an X86-only build also passes, the server run with
`--max-workers 97`:

| Suite | Tests | Cold (without buildozer) | Warm (with buildozer) | Linux |
|---|---:|---:|---:|---:|
| llvm | 29,117 | 373 s | 120 s | 49 s |
| clang | 21,328 | 546 s | 262 s | 126 s |
| lld | 2,026 | 71 s | 25 s | 6 s |

**Linux** is the same tests at the same LLVM commit on the same machine, under WSL 2. It is
the floor: a system where starting a process is cheap, which Windows is unlikely to reach.

- The whole llvm suite (69,208 tests), one run each, on a build that also has changes to lit
  from outside this repository: 511 s cold, 232 s warm with the same limit on workers.
- One small tool, from start to exit: about 14 to 16 ms cold, 0.53 ms warm.
- A build of `opt` from a clean tree (1,949 steps), plain ninja against `buildozer ninja`:
  241 s against 104 s compiled with `/Od`, 326 s against 132 s with `/O2`. The files written
  are the same, except four objects that the assembler stamps with the time and the library
  that holds them. Not yet timed on other machines. A gain of this size is particular to
  machine one, whose antivirus can delay every process that ninja starts, while
  `buildozer ninja` starts almost none. Against a launcher that is not delayed, warm workers
  saved about 5% on compiles, so a build on a machine without such a delay may gain no more
  than that ([design document](docs/design.md#7-measured-results)).
- On machine one and on machine two (a 32-core Threadripper PRO 3975WX with other security
  software), no test of the llvm, clang and lld suites changed its result between cold and
  warm.

How much a lit run gains depends on the limit on workers (`--max-workers`, by default twice
the number of processors, 64 on machine one). When the limit is reached, the server ends an
idle worker of one tool to start one of another, and a suite that uses many tools pays for
that often. The whole llvm suite takes 279 s at 64 workers, 232 s at 97 and 217 s at 192,
for about 1.5 GB more memory; the clang suite takes 248 s at 64 and 239 s at 97, and gains
nothing beyond. The [design document](docs/design.md#7-measured-results) has the table, the
conditions and more figures.

## Tests

```
cargo test
cargo deny check
python tests\test_buildozer_serve.py
python tests\test_buildozer_ninja.py
```

`cargo test` runs the unit tests. `cargo deny check`, which needs
[cargo-deny](https://github.com/EmbarkStudios/cargo-deny), checks the dependencies for security
advisories, licenses, duplicate versions and sources, as set in [deny.toml](deny.toml). The
Python tests in `tests\` run commands warm and cold and compare them; each says in its first
lines which variables it needs (an LLVM `bin` folder, a work folder) and is skipped without
them. Tests that compile programs need a work folder where that is allowed, not the temporary
folder, which security software may watch.

## How it works

[docs/design.md](docs/design.md) describes the design: how `main` is found in an executable
without symbols, what a worker answers for each job, the reset between jobs, the server and
its clients, what "the same as cold" means, the limits, what was tried and not kept, and
future plans, among them a resident daemon that keeps workers warm across builds.

## License

llvm-buildozer is under the Apache License v2.0 with LLVM Exceptions, the same license as
LLVM. See [LICENSE](LICENSE).
