//! The client of `buildozer serve` on the command line: `buildozer run`, which a build
//! or a test harness can put in front of a command line.
//!
//! `run` sends its own argv tail, working directory, environment and standard
//! handles, waits, and exits with the job's code. Whenever the server cannot take the
//! job — no server, an image it will not pool, every worker busy, a console for a
//! standard stream — it runs the program itself as an ordinary child, with the same
//! handles and environment, so what the caller observes is a cold run either way.

use anyhow::{anyhow, bail, Context, Result};
use buildozer_common::serve::{Reply, Request};
use std::path::{Path, PathBuf};

use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::System::Console::{
    GetConsoleMode, GetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE,
};

// The protocol's client side is shared with the hook `buildozer ninja` loads into
// ninja.
pub use buildozer_common::client::{environment, run_warm, Warm};

/// One request, one reply: `status` and `stop`.
pub fn ask(pipe: &str, req: &Request) -> Result<Reply> {
    buildozer_common::client::ask(pipe, req).map_err(|e| anyhow!(e))
}

/// `argv[0]` as `CreateProcess` would find it, made absolute: relative to `cwd` when
/// it names a directory, else along `path`, trying `.exe` when it has no extension.
///
/// The result is normalized as the loader normalizes an image path (backslashes, no
/// `.` or `..`), because it becomes what the job's `GetModuleFileNameW` answers, and
/// a cold child's answer is the normalized path. Links are not followed: a symlink is
/// what a cold child of that name reports.
pub fn resolve_program(argv0: &str, cwd: &Path, path: Option<&std::ffi::OsStr>) -> Option<PathBuf> {
    find_program(argv0, cwd, path).and_then(|p| std::path::absolute(p).ok())
}

fn find_program(argv0: &str, cwd: &Path, path: Option<&std::ffi::OsStr>) -> Option<PathBuf> {
    let candidates = |p: PathBuf| {
        let mut v = vec![p.clone()];
        if p.extension().is_none() {
            v.push(p.with_extension("exe"));
        }
        v
    };
    if argv0.contains(['\\', '/', ':']) {
        return candidates(cwd.join(argv0)).into_iter().find(|p| p.is_file());
    }
    for dir in std::env::split_paths(path?) {
        if dir.as_os_str().is_empty() {
            continue;
        }
        let dir = if dir.is_absolute() { dir } else { cwd.join(dir) };
        if let Some(p) = candidates(dir.join(argv0)).into_iter().find(|p| p.is_file()) {
            return Some(p);
        }
    }
    None
}

/// Whether a standard handle can be passed to the server: valid, and not a console.
fn passable(h: HANDLE) -> bool {
    if h.is_null() || h == INVALID_HANDLE_VALUE {
        return false;
    }
    let mut mode = 0u32;
    unsafe { GetConsoleMode(h, &mut mode) == 0 }
}

/// `buildozer run [--pipe P] -- <program> <args...>`.
/// Never returns: exits with the program's code.
pub fn cmd_run(args: &[String]) -> Result<()> {
    let mut pipe = buildozer_common::serve::default_pipe_name();
    let mut it = args.iter();
    let mut argv: Vec<String> = Vec::new();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--pipe" => pipe = buildozer_common::serve::full_pipe_name(&it.next().cloned().context("--pipe needs a value")?),
            "--" => {
                argv.extend(it.cloned());
                break;
            }
            other => bail!("unknown flag: {other} (see `buildozer help`)"),
        }
    }
    if argv.is_empty() {
        bail!("usage: buildozer run [options] -- <program> <args...>");
    }

    let cwd = std::env::current_dir().context("reading the current directory")?;
    let stdio = [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE].map(|id| unsafe { GetStdHandle(id) });
    // A program that cannot be found, or a console for a standard stream, is left to
    // the cold run below, as is a job the server does not take.
    if let Some(program) = resolve_program(&argv[0], &cwd, std::env::var_os("PATH").as_deref()) {
        if stdio.iter().all(|&h| passable(h)) {
            match run_warm(&pipe, &program, &argv, &cwd, environment(), stdio.map(|h| h as u64)) {
                Warm::Exit { code, .. } => std::process::exit(code as i32),
                Warm::Lost(why) => {
                    eprintln!("buildozer run: {why}");
                    std::process::exit(1);
                }
                Warm::Fallback(_) => {}
                // No cancel event was given.
                Warm::Cancelled { .. } => unreachable!("run_warm cannot be cancelled"),
            }
        }
    }
    match std::process::Command::new(&argv[0]).args(&argv[1..]).status() {
        Ok(status) => std::process::exit(status.code().unwrap_or(1)),
        Err(e) => {
            eprintln!("buildozer run: {}: {e}", argv[0]);
            std::process::exit(127);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_program_is_found_on_the_path_with_or_without_its_extension() {
        let dir = std::env::temp_dir().join(format!("bz-resolve-{}", std::process::id()));
        let bin = dir.join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::write(bin.join("tool.exe"), b"").unwrap();
        let path = std::env::join_paths([dir.join("nothing"), bin.clone()]).unwrap();
        assert_eq!(resolve_program("tool", &dir, Some(&path)), Some(bin.join("tool.exe")));
        assert_eq!(resolve_program("tool.exe", &dir, Some(&path)), Some(bin.join("tool.exe")));
        assert_eq!(resolve_program(r"bin\tool", &dir, None), Some(dir.join(r"bin\tool.exe")));
        assert_eq!(resolve_program("missing", &dir, Some(&path)), None);
        let fwd = format!("{}/bin/./tool", dir.display()).replace('\\', "/");
        assert_eq!(resolve_program(&fwd, &dir, None), Some(bin.join("tool.exe")), "normalized like the loader");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
