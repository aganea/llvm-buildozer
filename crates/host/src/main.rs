//! llvm-buildozer host.
//!
//! Subcommands:
//!
//! * `ninja` — run ninja with the commands it starts served warm from inside it.
//! * `serve` — warm pools behind a named pipe, for `ninja`, the lit shim and `run`.
//! * `run` — run one command through a server, or cold when it cannot take it.
//! * `detect` — find `main` in a shipped image from its entry point, with no PDB and
//!   no exports, cached by image hash.

mod client;
mod image;
mod ninja;
mod serve;
mod worker;

use anyhow::{anyhow, bail, Result};
use image::detect;
use std::path::PathBuf;

fn main() {
    if let Err(e) = real_main() {
        eprintln!("error: {e:#}");
        std::process::exit(1);
    }
}

fn real_main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("detect") => cmd_detect(&args[1..]),
        Some("serve") => serve::cmd_serve(&args[1..]),
        Some("run") => client::cmd_run(&args[1..]),
        Some("ninja") => ninja::cmd_ninja(&args[1..]),
        Some("-h") | Some("--help") | Some("help") | None => {
            print_usage();
            Ok(())
        }
        Some(other) => {
            eprintln!("unknown subcommand: {other}\n");
            print_usage();
            std::process::exit(2);
        }
    }
}

fn print_usage() {
    eprintln!(
        "llvm-buildozer 2.0\n\n\
         USAGE:\n  \
         buildozer ninja <ninja arguments...>\n  \
         buildozer serve [--pipe <name>] [--per-image <N>] [--max-workers <N>] [--idle <s>]\n                  \
         [--parent <pid>] [--verbose] [--timing] | --stop | --status\n  \
         buildozer run [--pipe <name>] -- <program> <args...>\n  \
         buildozer detect --image <exe> [--force]\n\n\
         NINJA (every argument goes to ninja; settings are environment variables):\n  \
         ninja runs with its commands served warm from inside it: no process is\n  \
         started for a command that runs warm. A server is started for the run,\n  \
         sized for ninja's -j, and lit's shim is put on PYTHONPATH so a check-*\n  \
         target's lit runs warm too. If ninja cannot be hooked, it runs plain.\n  \
         A `buildozer.exe run --` launcher is taken off: its compiler runs\n  \
         directly. CMake's `cmd.exe /C \"cd /D DIR && tool && cmake -E ...\"`\n  \
         lines run as their steps without cmd.exe, and cmake -E copy,\n  \
         copy_if_different and cmake_transform_depfile are done by the hook;\n  \
         a line it does not understand in full goes to cmd.exe unchanged.\n  \
         BUILDOZER_NINJA        ninja.exe to run (default: ninja.exe on PATH)\n  \
         BUILDOZER_PIPE         use this running server instead of starting one\n  \
         BUILDOZER_NINJA_LOG    append one JSON line per process ninja asks for\n  \
         BUILDOZER_NINJA_SERVER_LOG  the started server's own log (--verbose)\n  \
         BUILDOZER_NINJA_EXCLUDE     programs to leave to ninja: llvm-tblgen,lld-link\n  \
         BUILDOZER_NINJA_REAL_CMAKE  1: run those cmake -E steps with cmake.exe\n  \
         BUILDOZER_LIT_SHIM     folder of lit's sitecustomize.py (default: beside\n                         \
         buildozer.exe, else the checkout's lit\\buildozer_lit)\n\n\
         SERVE OPTIONS:\n  \
         --pipe <name>      the pipe to listen on, or to ask with --stop and --status;\n                     \
         `run` takes the same (default: BUILDOZER_PIPE, else one\n                     \
         per user)\n  \
         --per-image <N>    workers per executable (default: logical processors)\n  \
         --max-workers <N>  workers in all (default: twice that)\n  \
         --idle <s>         end a worker idle this long (default 30)\n  \
         --parent <pid>     end when this process ends\n  \
         --verbose          log what the server and its workers do, to stderr\n  \
         --timing           tell each client where its job's time went\n  \
         --stop, --status   ask the running server to stop, or for its counters\n\n\
         DETECT OPTIONS:\n  \
         --image <path>     x64 executable to analyze (required)\n  \
         --force            find main again, without reading or writing the cache\n                     \
         (<image-stem>.rvacache.json beside the image, or in the\n                     temporary folder)"
    );
}

/// Find `main` in a shipped image, with no PDB and no export table, by walking the
/// MSVC C runtime's startup code from the PE entry point. See `detect`.
fn cmd_detect(args: &[String]) -> Result<()> {
    let mut image: Option<PathBuf> = None;
    let mut force = false;

    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--image" => image = Some(PathBuf::from(need(&mut it, "--image")?)),
            "--force" => force = true,
            other => bail!("unknown flag: {other} (see `buildozer help`)"),
        }
    }
    let image = image.ok_or_else(|| anyhow!("--image <path> is required"))?;
    if !image.is_file() {
        bail!("--image {} does not exist", image.display());
    }

    // Go through the same cache the server uses, so the two cannot disagree about
    // where `main` is.
    let started = std::time::Instant::now();
    let d = if force {
        detect::find_dispatch(&image)?
    } else {
        detect::resolve(&image)?
    };
    let took = started.elapsed();

    println!(
        "main RVA       0x{:08X}  (VA 0x{:X} at the preferred base; ASLR moves this)",
        d.rva,
        d.preferred_base + d.rva as u64
    );
    println!("extent         0x{:08X}..0x{:08X}  ({} bytes)", d.rva, d.end_rva, d.end_rva - d.rva);
    // [entry, startup function, call site, (thunk)]
    let at = |i: usize| d.chain.get(i).map_or("?".to_string(), |r| format!("0x{r:08X}"));
    println!(
        "found          called at {} in {}, reached from the entry point {}{}",
        at(2),
        at(1),
        at(0),
        match d.chain.get(3) {
            Some(t) => format!(" through the thunk at 0x{t:08X}"),
            None => String::new(),
        }
    );
    println!("image hash     {}", d.image_hash);
    println!("took           {:.3} s", took.as_secs_f64());
    Ok(())
}

/// Consume the next argument as the value for `flag`.
fn need(it: &mut std::slice::Iter<String>, flag: &str) -> Result<String> {
    it.next()
        .cloned()
        .ok_or_else(|| anyhow!("{flag} requires a value"))
}
