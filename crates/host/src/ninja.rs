//! `buildozer ninja <ninja arguments...>`: ninja, with its commands run by warm
//! workers instead of processes of their own.
//!
//! `buildozer run` as a compiler launcher starts one extra process per compile, which
//! can cost more than the warm worker saves. Here no process is started at all for a
//! command that runs warm: ninja itself is started suspended, the hook DLL
//! (`crates/ninjahook`) is loaded into it and redirects its `CreateProcessA`, and
//! each command it takes goes to `buildozer serve` from inside ninja. See that crate
//! for what it takes and how: besides a tool's command, the same tool behind the
//! launcher `buildozer.exe run --`, without the launcher, and CMake's `cmd.exe /C
//! "cd /D DIR && tool && cmake -E ..."` lines, as their steps, without cmd.exe, the
//! common `cmake -E` steps done by the hook itself.
//!
//! What this command does around it:
//!
//! 1. Finds ninja: `BUILDOZER_NINJA`, else `ninja.exe` on `PATH`. Every argument goes
//!    to ninja unchanged; buildozer's own settings are environment variables.
//! 2. Starts a server of its own on a pipe of its own, its pools sized for ninja's
//!    `-j` (CPU count + 2 by default, as ninja), unless `BUILDOZER_PIPE` names one
//!    already running. The server has no console of its own (`CREATE_NO_WINDOW`):
//!    Ctrl+C in this console does not reach it or its workers, and ninja's own
//!    handling of Ctrl+C is what stops the commands.
//! 3. Puts lit's shim on `PYTHONPATH` with the server's pipe, as
//!    `lit/buildozer_lit.py` does, so a `check-*` target's lit runs warm too.
//! 4. Reads cmd.exe's settings in the registry: with an `AutoRun` command or the
//!    command extensions off, the hook leaves every `cmd.exe` line to cmd.exe.
//! 5. Starts ninja with this console and these standard handles, waits for it,
//!    stops the server, prints a summary on stderr and exits with ninja's code.
//!
//! Anything that keeps the hook from being set up — a ninja it cannot hook, no hook
//! DLL, no server, an injection that fails — is said in one line, and ninja runs
//! plain. Slow beats wrong.

use crate::client::{ask, environment};
use crate::image::pe;
use crate::worker;
use anyhow::{anyhow, Result};
use buildozer_common::ninja::{HookConfig, HOOKED, HOOK_VAR};
use buildozer_common::serve::{Reply, Request, StatusReport};
use std::collections::BTreeMap;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use windows_sys::core::BOOL;
use windows_sys::Win32::Foundation::{FILETIME, HANDLE};
use windows_sys::Win32::System::Console::{SetConsoleCtrlHandler, CTRL_BREAK_EVENT, CTRL_C_EVENT};
use windows_sys::Win32::System::Threading::{
    GetExitCodeProcess, GetProcessTimes, WaitForSingleObject, CREATE_NO_WINDOW, INFINITE,
};

/// ninja.exe to run, instead of the one on `PATH`.
const NINJA_VAR: &str = "BUILDOZER_NINJA";
/// A file to append one JSON line to per process ninja asks for.
const LOG_VAR: &str = "BUILDOZER_NINJA_LOG";
/// The private server's own log (its `--verbose` output).
const SERVER_LOG_VAR: &str = "BUILDOZER_NINJA_SERVER_LOG";
/// Programs to leave to ninja, by name, comma separated (`llvm-tblgen,lld-link`).
const EXCLUDE_VAR: &str = "BUILDOZER_NINJA_EXCLUDE";
/// The folder holding lit's `sitecustomize.py` (`lit\buildozer_lit`).
const SHIM_VAR: &str = "BUILDOZER_LIT_SHIM";
/// Set (to anything but `0`): the `cmake -E` steps of the `cmd.exe /C` lines the hook
/// interprets run with cmake.exe instead of being done by the hook.
const REAL_CMAKE_VAR: &str = "BUILDOZER_NINJA_REAL_CMAKE";

/// Name of the hook DLL, beside this executable.
const HOOK_DLL: &str = "buildozer_ninja_hook.dll";

/// Returns TRUE for Ctrl+C and Ctrl+Break: this process outlives ninja, which
/// decides what an interruption does. Not inherited, unlike ignoring them.
unsafe extern "system" fn interrupted(ctrl: u32) -> BOOL {
    (ctrl == CTRL_C_EVENT || ctrl == CTRL_BREAK_EVENT) as BOOL
}

pub fn cmd_ninja(args: &[String]) -> Result<()> {
    let started = Instant::now();
    let ninja = find_ninja()?;
    // Reason: a handler with the signature the console expects, installed for good.
    unsafe { SetConsoleCtrlHandler(Some(interrupted), 1) };

    let work = std::env::temp_dir().join(format!("bz-ninja-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&work);
    let mut server = match Server::start(&work, jobs_from(args)) {
        Ok(s) => s,
        Err(why) => {
            eprintln!("buildozer ninja: {why}; running plain ninja");
            let _ = std::fs::remove_dir_all(&work);
            plain(&ninja, args);
        }
    };
    let code = match run_hooked(&ninja, args, &server, &work) {
        Ok(code) => code,
        Err(why) => {
            eprintln!("buildozer ninja: {why}; running plain ninja");
            server.stop();
            let _ = std::fs::remove_dir_all(&work);
            plain(&ninja, args);
        }
    };
    let status = server.status();
    server.stop();
    summary(&work, code, started, status.as_ref(), server.before.as_ref());
    let _ = std::fs::remove_dir_all(&work);
    std::process::exit(code.exit as i32);
}

/// How ninja ended.
#[derive(Clone, Copy)]
struct Ended {
    exit: u32,
    /// ninja.exe's own processor time, user + kernel, seconds.
    cpu_s: f64,
}

/// ninja without the hook, inheriting everything. Never returns.
fn plain(ninja: &Path, args: &[String]) -> ! {
    match std::process::Command::new(ninja).args(args).status() {
        Ok(s) => std::process::exit(s.code().unwrap_or(1)),
        Err(e) => {
            eprintln!("buildozer ninja: {}: {e}", ninja.display());
            std::process::exit(1);
        }
    }
}

fn find_ninja() -> Result<PathBuf> {
    if let Some(p) = std::env::var_os(NINJA_VAR).filter(|p| !p.is_empty()) {
        let p = PathBuf::from(p);
        if !p.is_file() {
            return Err(anyhow!("{NINJA_VAR} names {}, which is not a file", p.display()));
        }
        return Ok(std::path::absolute(&p)?);
    }
    let cwd = std::env::current_dir()?;
    crate::client::resolve_program("ninja.exe", &cwd, std::env::var_os("PATH").as_deref())
        .ok_or_else(|| anyhow!("ninja.exe is not on PATH (or set {NINJA_VAR})"))
}

/// The parallelism ninja will use: `-jN` or `-j N`, else its own default, CPU count
/// + 2 (3 for two processors, 2 for one). `-j0` is unlimited to ninja.
fn jobs_from(args: &[String]) -> usize {
    let cpus = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(8);
    let mut jobs = match cpus {
        0 | 1 => 2,
        2 => 3,
        n => n + 2,
    };
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if a == "--" {
            break;
        }
        let value = match a.strip_prefix("-j") {
            Some("") => it.next().map(String::as_str),
            Some(v) => Some(v),
            None => None,
        };
        if let Some(n) = value.and_then(|v| v.parse::<usize>().ok()) {
            jobs = if n == 0 { cpus * 4 } else { n };
        }
    }
    jobs
}

/// Why ninja cannot be hooked, read off its file.
fn check_ninja(ninja: &Path) -> Result<(), String> {
    let img = pe::Image::open(ninja).map_err(|e| format!("{e:#}"))?;
    let at = u32::from_le_bytes(img.bytes[0x3C..0x40].try_into().unwrap()) as usize;
    let machine = img.bytes.get(at + 4..at + 6).map(|b| u16::from_le_bytes([b[0], b[1]]));
    if machine != Some(0x8664) {
        return Err(format!("{} is not an x64 executable", ninja.display()));
    }
    let imports = img.imports().map_err(|e| format!("reading its imports: {e:#}"))?;
    for name in HOOKED {
        if !imports.iter().any(|i| i.name == name && i.dll.eq_ignore_ascii_case("kernel32.dll") && !i.delayed) {
            return Err(format!("{} does not import {name} from KERNEL32.dll", ninja.display()));
        }
    }
    Ok(())
}

/// The folder lit's `sitecustomize.py` is in: `BUILDOZER_LIT_SHIM`, else beside this
/// executable, else `lit\buildozer_lit` of the checkout it was built in.
fn find_shim() -> Option<PathBuf> {
    let ok = |d: &Path| d.join("sitecustomize.py").is_file() && d.parent().is_some_and(|p| p.join("buildozer_lit_shim.py").is_file());
    if let Some(d) = std::env::var_os(SHIM_VAR).filter(|d| !d.is_empty()) {
        let d = std::path::absolute(PathBuf::from(d)).ok()?;
        return ok(&d).then_some(d);
    }
    let exe = std::env::current_exe().ok()?;
    let dir = exe.parent()?;
    [dir.join("buildozer_lit"), dir.join(r"..\..\lit\buildozer_lit")]
        .into_iter()
        .filter_map(|d| std::path::absolute(d).ok())
        .find(|d| ok(d))
}

/// The server the hook talks to.
struct Server {
    pipe: String,
    /// Ours, to stop at the end; `None` for one named by `BUILDOZER_PIPE`.
    child: Option<std::process::Child>,
    /// Its counters when this command started, for one that is not ours.
    before: Option<StatusReport>,
}

impl Server {
    fn start(work: &Path, jobs: usize) -> Result<Server, String> {
        if let Some(p) = std::env::var_os(buildozer_common::serve::PIPE_VAR).filter(|p| !p.is_empty()) {
            let pipe = buildozer_common::serve::full_pipe_name(&p.to_string_lossy());
            return match ask(&pipe, &Request::Status) {
                Ok(Reply::Status(s)) => Ok(Server { pipe, child: None, before: Some(s) }),
                Ok(other) => Err(format!("the server on {pipe} answered {other:?}")),
                Err(e) => Err(format!("no server answers on {pipe} (BUILDOZER_PIPE): {e:#}")),
            };
        }
        let pipe = format!(r"\\.\pipe\bz-ninja-{}", std::process::id());
        let cpus = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(8);
        // Headroom over ninja's parallelism: a worker that has just finished a job is
        // still resetting when ninja, told the job is done, starts the next one; a
        // pool at exactly -j then answers "busy" and that job runs cold.
        let headroom = (jobs / 4).max(4);
        let per_image = jobs.max(cpus) + headroom;
        let total = (2 * cpus).max(2 * jobs) + headroom;
        let exe = std::env::current_exe().map_err(|e| format!("locating buildozer.exe: {e}"))?;
        let user_log = std::env::var_os(SERVER_LOG_VAR).filter(|p| !p.is_empty()).map(PathBuf::from);
        let log_path = user_log.clone().unwrap_or_else(|| work.join("serve.log"));
        let log = std::fs::File::create(&log_path).map_err(|e| format!("{}: {e}", log_path.display()))?;
        let log2 = log.try_clone().map_err(|e| e.to_string())?;
        let mut cmd = std::process::Command::new(&exe);
        cmd.args(["serve", "--pipe", &pipe, "--parent", &std::process::id().to_string()])
            .args(["--per-image", &per_image.to_string(), "--max-workers", &total.to_string()]);
        if user_log.is_some() {
            cmd.arg("--verbose");
        }
        let mut child = cmd
            .stdin(std::process::Stdio::null())
            .stdout(log)
            .stderr(log2)
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .map_err(|e| format!("starting buildozer serve: {e}"))?;
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            if let Ok(Reply::Status(_)) = ask(&pipe, &Request::Status) {
                return Ok(Server { pipe, child: Some(child), before: None });
            }
            let exited = child.try_wait().ok().flatten();
            if exited.is_some() || Instant::now() > deadline {
                if exited.is_none() {
                    let _ = child.kill();
                    let _ = child.wait();
                }
                let said = std::fs::read_to_string(&log_path).unwrap_or_default();
                let last = said.lines().rev().find(|l| !l.trim().is_empty()).unwrap_or("").trim().to_string();
                return Err(format!("buildozer serve did not start ({last})"));
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn status(&self) -> Option<StatusReport> {
        match ask(&self.pipe, &Request::Status) {
            Ok(Reply::Status(s)) => Some(s),
            _ => None,
        }
    }

    /// Stop ours and wait for it and its workers to be gone; leave one that is not.
    fn stop(&mut self) {
        let Some(mut child) = self.child.take() else { return };
        let _ = ask(&self.pipe, &Request::Stop);
        let deadline = Instant::now() + Duration::from_secs(60);
        while Instant::now() < deadline {
            if let Ok(Some(_)) = child.try_wait() {
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        // Its workers are in its kill-on-close job: they go with it.
        let _ = child.kill();
        let _ = child.wait();
    }
}

/// Start ninja with the hook, wait for it. `Err` before ninja ran: run it plain.
fn run_hooked(ninja: &Path, args: &[String], server: &Server, work: &Path) -> Result<Ended, String> {
    check_ninja(ninja)?;
    let dll = std::env::current_exe().map_err(|e| e.to_string())?.with_file_name(HOOK_DLL);
    if !dll.is_file() {
        return Err(format!("the hook DLL is missing ({})", dll.display()));
    }
    let cwd = std::env::current_dir().map_err(|e| e.to_string())?;
    let user_log = std::env::var_os(LOG_VAR).filter(|p| !p.is_empty()).map(|p| cwd.join(p));
    let config = HookConfig {
        pipe: server.pipe.clone(),
        stats: Some(work.join("hook.jsonl").to_string_lossy().into_owned()),
        log: user_log.map(|p| p.to_string_lossy().into_owned()),
        exclude: std::env::var(EXCLUDE_VAR)
            .unwrap_or_default()
            .split(',')
            .map(|n| n.trim().to_lowercase().trim_end_matches(".exe").to_string())
            .filter(|n| !n.is_empty())
            .collect(),
        real_cmake: std::env::var(REAL_CMAKE_VAR).is_ok_and(|v| !v.is_empty() && v != "0"),
        cmd_refused: cmd_refusal(),
    };
    let mut set: Vec<(String, String)> = vec![(HOOK_VAR.into(), serde_json::to_string(&config).map_err(|e| e.to_string())?)];
    match find_shim() {
        Some(shim) => {
            let lit = work.join("lit");
            let _ = std::fs::create_dir_all(&lit);
            let mut path = shim.to_string_lossy().into_owned();
            if let Some(old) = std::env::var_os("PYTHONPATH").filter(|p| !p.is_empty()) {
                path = format!("{path};{}", old.to_string_lossy());
            }
            set.push(("PYTHONPATH".into(), path));
            set.push(("BUILDOZER_LIT_PIPE".into(), server.pipe.clone()));
            set.push(("BUILDOZER_LIT_STATS".into(), lit.to_string_lossy().into_owned()));
        }
        None => eprintln!(
            "buildozer ninja: lit's shim was not found (beside buildozer.exe, in the checkout's lit, or {SHIM_VAR}): lit runs cold"
        ),
    }
    let env = environment_block(environment(), &set);
    let w = worker::launch_suspended(ninja, args, &env).map_err(|e| format!("{e:#}"))?;
    if let Err(e) = worker::inject(w.process_handle(), &dll).and_then(|()| w.resume()) {
        w.abandon();
        return Err(format!("the hook could not be loaded into ninja: {e:#}"));
    }
    let h = w.process_handle();
    // Reason: our own process handle, waited for and read after it has exited.
    unsafe { WaitForSingleObject(h, INFINITE) };
    let mut exit = 1u32;
    unsafe { GetExitCodeProcess(h, &mut exit) };
    Ok(Ended { exit, cpu_s: process_cpu_s(h) })
}

/// Why the hook must leave every `cmd.exe /C` line to cmd.exe on this machine: an
/// AutoRun command, which cmd.exe runs before each `/C` command, or its command
/// extensions turned off, which change what `cd /D` means.
fn cmd_refusal() -> Option<String> {
    use windows_sys::Win32::System::Registry::{RegGetValueW, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, RRF_RT_DWORD, RRF_RT_REG_EXPAND_SZ, RRF_RT_REG_SZ};
    let key: Vec<u16> = "Software\\Microsoft\\Command Processor\0".encode_utf16().collect();
    for root in [HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE] {
        let name: Vec<u16> = "AutoRun\0".encode_utf16().collect();
        let mut buf = [0u16; 512];
        let mut size = std::mem::size_of_val(&buf) as u32;
        // Reason: NUL-terminated names, a buffer with its size; RRF_NOEXPAND is not
        // asked for, so a REG_EXPAND_SZ comes back expanded.
        let r = unsafe {
            RegGetValueW(root, key.as_ptr(), name.as_ptr(), RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ, std::ptr::null_mut(), buf.as_mut_ptr() as *mut _, &mut size)
        };
        // ERROR_MORE_DATA (234): a long one.
        if r == 234 || (r == 0 && buf[0] != 0) {
            return Some("cmd.exe has an AutoRun command (Software\\Microsoft\\Command Processor)".into());
        }
        let name: Vec<u16> = "EnableExtensions\0".encode_utf16().collect();
        let mut v = 1u32;
        let mut size = 4u32;
        // Reason: as above, a DWORD.
        let r = unsafe { RegGetValueW(root, key.as_ptr(), name.as_ptr(), RRF_RT_DWORD, std::ptr::null_mut(), &mut v as *mut u32 as *mut _, &mut size) };
        if r == 0 && v == 0 {
            return Some("cmd.exe's command extensions are off (Software\\Microsoft\\Command Processor)".into());
        }
    }
    None
}

/// User plus kernel time of an ended process, seconds.
fn process_cpu_s(h: HANDLE) -> f64 {
    let z = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
    let (mut c, mut e, mut k, mut u) = (z, z, z, z);
    // Reason: out-pointers to locals.
    if unsafe { GetProcessTimes(h, &mut c, &mut e, &mut k, &mut u) } == 0 {
        return 0.0;
    }
    let s = |t: FILETIME| ((t.dwHighDateTime as u64) << 32 | t.dwLowDateTime as u64) as f64 / 1e7;
    s(k) + s(u)
}

/// This process's environment with `set` replacing or adding variables, as a
/// `CREATE_UNICODE_ENVIRONMENT` block. The original order is kept.
fn environment_block(env: Vec<String>, set: &[(String, String)]) -> Vec<u16> {
    let name = |e: &str| match e.char_indices().skip(1).find(|&(_, c)| c == '=') {
        Some((at, _)) => e[..at].to_string(),
        None => e.to_string(),
    };
    let mut block = Vec::new();
    for e in env.iter().filter(|e| !set.iter().any(|(k, _)| k.eq_ignore_ascii_case(&name(e)))) {
        block.extend(e.encode_utf16());
        block.push(0);
    }
    for (k, v) in set {
        block.extend(format!("{k}={v}").encode_utf16());
        block.push(0);
    }
    block.push(0);
    block
}

/// What the hook did, from its lines: kind, then reason, counted.
#[derive(Default)]
struct Tally {
    by_kind: BTreeMap<String, u64>,
    reasons: BTreeMap<(String, String), u64>,
    /// Jobs by where their steps came from (`cmd.exe`, `buildozer run`).
    via: BTreeMap<String, u64>,
    /// Steps of `cmd.exe` lines, and those of them that were `cmake -E` done here.
    cmd_steps: u64,
    cmake_steps: u64,
    /// `cmd.exe` lines passed through.
    cmd_left: u64,
}

fn tally(text: &str) -> Tally {
    let mut t = Tally::default();
    for line in text.lines() {
        let Ok(v) = serde_json::from_str::<serde_json::Value>(line) else { continue };
        let kind = v["kind"].as_str().unwrap_or("?").to_string();
        *t.by_kind.entry(kind.clone()).or_default() += 1;
        if let Some(via) = v["via"].as_str() {
            *t.via.entry(via.to_string()).or_default() += 1;
            if via == "cmd.exe" {
                let steps = v["steps"].as_array().map(Vec::as_slice).unwrap_or_default();
                t.cmd_steps += steps.len() as u64;
                t.cmake_steps += steps.iter().filter(|k| k.as_str() == Some("cmake")).count() as u64;
            }
        }
        if kind == "pass" && v["reason"].as_str().is_some_and(|r| r.starts_with("cmd.exe:")) {
            t.cmd_left += 1;
        }
        if let Some(r) = v["reason"].as_str().filter(|r| !r.is_empty()) {
            let r: String = r.chars().take(REASON_CHARS).collect();
            *t.reasons.entry((kind, r)).or_default() += 1;
        }
    }
    t
}

fn reasons_of(t: &Tally, kind: &str) -> String {
    let mut r: Vec<(&String, &u64)> = t.reasons.iter().filter(|((k, _), _)| k == kind).map(|((_, r), n)| (r, n)).collect();
    r.sort_by(|a, b| b.1.cmp(a.1));
    r.iter().take(3).map(|(r, n)| format!("{n} {}", shown(r))).collect::<Vec<_>>().join("; ")
}

/// The characters of a reason that [`tally`] keeps and counts by.
const REASON_CHARS: usize = 100;

/// A reason as [`tally`] keeps it, for printing: one cut at [`REASON_CHARS`] ends at
/// its last whole word, followed by `...`. A reason of exactly that length is taken
/// for a cut one.
fn shown(r: &str) -> String {
    if r.chars().count() < REASON_CHARS {
        return r.to_string();
    }
    let kept = r.rsplit_once(' ').map_or(r, |(head, _)| head);
    format!("{}...", kept.trim_end_matches([' ', ',', ';', ':']))
}

fn summary(work: &Path, ended: Ended, started: Instant, status: Option<&StatusReport>, before: Option<&StatusReport>) {
    let t = tally(&std::fs::read_to_string(work.join("hook.jsonl")).unwrap_or_default());
    let n = |k: &str| t.by_kind.get(k).copied().unwrap_or(0);
    let all: u64 = t.by_kind.values().sum();
    let mut line = format!(
        "buildozer ninja: ninja exited {} after {:.1} s (ninja.exe {:.1} s of processor time); {all} {} asked for: {} warm, {} cold, {} left to ninja",
        ended.exit as i32,
        started.elapsed().as_secs_f64(),
        ended.cpu_s,
        if all == 1 { "process" } else { "processes" },
        n("warm"),
        n("cold"),
        n("pass"),
    );
    for k in ["cancelled", "lost", "failed"] {
        if n(k) > 0 {
            line.push_str(&format!(", {} {k}", n(k)));
        }
    }
    eprintln!("{line}");
    for (k, label) in [("cold", "cold"), ("pass", "left to ninja"), ("lost", "lost"), ("failed", "failed")] {
        let r = reasons_of(&t, k);
        if !r.is_empty() {
            eprintln!("  {label}: {r}");
        }
    }
    let cmd = t.via.get("cmd.exe").copied().unwrap_or(0);
    if cmd + t.cmd_left > 0 {
        eprintln!(
            "  cmd.exe lines: {cmd} run as {} step{} without cmd.exe ({} cmake -E done here), {} left to cmd.exe",
            t.cmd_steps,
            if t.cmd_steps == 1 { "" } else { "s" },
            t.cmake_steps,
            t.cmd_left
        );
    }
    if let Some(n) = t.via.get("buildozer run") {
        eprintln!("  buildozer run: {n} launcher lines run without the launcher");
    }
    let (mut warm, mut cold) = (0u64, 0u64);
    let mut lit_processes = 0;
    if let Ok(dir) = std::fs::read_dir(work.join("lit")) {
        for e in dir.flatten() {
            let Ok(v) = std::fs::read_to_string(e.path()).map(|s| serde_json::from_str::<serde_json::Value>(&s)) else { continue };
            let Ok(v) = v else { continue };
            lit_processes += 1;
            for (k, c) in v["stats"].as_object().into_iter().flatten() {
                let c = c.as_u64().unwrap_or(0);
                if k.starts_with("warm") {
                    warm += c;
                } else if k.starts_with("cold") {
                    cold += c;
                }
            }
        }
    }
    if lit_processes > 0 {
        eprintln!("  lit ({lit_processes} processes): {warm} warm, {cold} cold");
    }
    if let Some(s) = status {
        // A server that is not ours counts every client's jobs: only what changed.
        let (w0, f0) = before.map_or((0, 0), |b| (b.warm_jobs, b.fallbacks));
        eprintln!(
            "  server{}: {} warm jobs, {} fallbacks, peak {} workers, peak {:.1} GB committed by them",
            if before.is_some() { " (all its clients, during this run)" } else { "" },
            s.warm_jobs.saturating_sub(w0),
            s.fallbacks.saturating_sub(f0),
            s.peak_live_workers,
            s.workers_commit[1] as f64 / (1u64 << 30) as f64
        );
        for l in children_lines(&s.children) {
            eprintln!("  {l}");
        }
    }
}

/// The processes warm jobs started (all cold), as lines for a summary: a total, then
/// the most frequent kinds. Nothing if there were none.
pub fn children_lines(children: &[buildozer_common::serve::ChildCount]) -> Vec<String> {
    let all: u64 = children.iter().map(|c| c.count).sum();
    if all == 0 {
        return Vec::new();
    }
    let warm: u64 = children.iter().filter(|c| c.warm).map(|c| c.count).sum();
    let ms: f64 = children.iter().map(|c| c.ms).sum();
    let mut lines = vec![format!(
        "children of warm jobs: {warm} run warm, {} started cold; {:.1} s from start to exit",
        all - warm,
        ms / 1e3
    )];
    for c in children.iter().take(15) {
        let how = match (c.warm, c.cold_because.as_str()) {
            (true, _) => "warm".to_string(),
            (false, "") => "cold, a worker could take it".to_string(),
            (false, why) => format!("cold: {why}"),
        };
        let each = if c.timed > 0 { format!(", {:.0} ms each", c.ms / c.timed as f64) } else { String::new() };
        lines.push(format!("  {:>6}  {} -> {}  ({how}{each})", c.count, c.parent, c.program));
    }
    if children.len() > 15 {
        lines.push(format!("  ... and {} more kinds", children.len() - 15));
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_parallelism_is_read_as_ninja_reads_it() {
        let cpus = std::thread::available_parallelism().map(|n| n.get()).unwrap();
        let a = |v: &[&str]| jobs_from(&v.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        assert_eq!(a(&["-C", "build", "check-all"]), if cpus > 2 { cpus + 2 } else { cpus + 1 });
        assert_eq!(a(&["-j8", "all"]), 8);
        assert_eq!(a(&["-j", "12"]), 12);
        assert_eq!(a(&["-j", "1", "-k", "0"]), 1);
        assert_eq!(a(&["-j0"]), cpus * 4, "unlimited is capped");
        assert_eq!(a(&["-C", "-j3"]), 3, "the last one counts");
    }

    #[test]
    fn the_environment_block_replaces_and_appends() {
        let env = vec!["=C:=C:\\x".to_string(), "Path=C:\\bin".into(), "PYTHONPATH=old".into(), "A=1".into()];
        let block = environment_block(env, &[("PythonPath".into(), "new;old".into()), ("B".into(), "2".into())]);
        let text = String::from_utf16(&block).unwrap();
        let entries: Vec<&str> = text.split('\0').filter(|e| !e.is_empty()).collect();
        assert_eq!(entries, ["=C:=C:\\x", "Path=C:\\bin", "A=1", "PythonPath=new;old", "B=2"]);
        assert!(text.ends_with("\0\0"));
    }

    #[test]
    fn the_summary_counts_kinds_and_reasons() {
        let t = tally(
            "{\"kind\":\"warm\"}\n{\"kind\":\"cold\",\"reason\":\"busy\"}\n{\"kind\":\"cold\",\"reason\":\"busy\"}\n\
             {\"kind\":\"pass\",\"reason\":\"cmd.exe\"}\nnot json\n",
        );
        assert_eq!(t.by_kind.get("warm"), Some(&1));
        assert_eq!(t.by_kind.get("cold"), Some(&2));
        assert_eq!(reasons_of(&t, "cold"), "2 busy");
        assert_eq!(reasons_of(&t, "pass"), "1 cmd.exe");
        // A long reason is printed cut at its last whole word.
        let x = "x".repeat(REASON_CHARS - 8);
        let t = tally(&format!("{{\"kind\":\"cold\",\"reason\":\"{x}reset does not cover\"}}\n"));
        assert_eq!(reasons_of(&t, "cold"), format!("1 {x}reset..."));
    }

    #[test]
    fn the_summary_counts_cmd_lines_and_their_steps() {
        let t = tally(
            "{\"kind\":\"warm\",\"via\":\"cmd.exe\",\"steps\":[\"warm\",\"cmake\"]}\n\
             {\"kind\":\"cold\",\"via\":\"cmd.exe\",\"steps\":[\"cold\"]}\n\
             {\"kind\":\"warm\",\"via\":\"buildozer run\",\"steps\":[\"warm\"]}\n\
             {\"kind\":\"pass\",\"reason\":\"cmd.exe: a link (cmake -E vs_link_exe), left to cmd.exe\"}\n",
        );
        assert_eq!((t.via.get("cmd.exe"), t.cmd_steps, t.cmake_steps, t.cmd_left), (Some(&2), 3, 1, 1));
        assert_eq!(t.via.get("buildozer run"), Some(&1));
    }

    #[test]
    fn this_ninja_can_be_hooked_if_there_is_one() {
        // Skipped without a ninja on PATH: what is checked is the reading, not ninja.
        let Ok(ninja) = find_ninja() else { return };
        assert_eq!(check_ninja(&ninja), Ok(()), "{}", ninja.display());
        let me = std::env::current_exe().unwrap();
        assert!(check_ninja(&me).unwrap_err().contains("does not import CreateProcessA"));
    }
}
