//! Find `main` in an x64 executable linked with the MSVC C runtime, from the PE
//! entry point alone — no PDB, no exports, no strings, no running the image.
//!
//! # The shape being walked
//!
//! An executable's entry point is not `main`; it is the CRT's `mainCRTStartup`,
//! which on x64 is the same five instructions in every build of the static CRT
//! (`exe_main.cpp`, with `__scrt_common_main` inlined):
//!
//! ```text
//! mainCRTStartup:
//!   sub  rsp, 28h
//!   call __security_init_cookie
//!   add  rsp, 28h
//!   jmp  __scrt_common_main_seh
//! ```
//!
//! and `__scrt_common_main_seh` (`exe_common.inl`) calls `main` exactly once, from
//! its inlined `invoke_main`:
//!
//! ```text
//!   call _get_initial_narrow_environment   ; envp
//!   mov  rdi, rax
//!   call __p___argv                        ; lea rax, [rip+__argv] / ret
//!   mov  rbx, [rax]
//!   call __p___argc                        ; lea rax, [rip+__argc] / ret
//!   mov  r8, rdi
//!   mov  rdx, rbx
//!   mov  ecx, [rax]
//!   call main
//! ```
//!
//! These are precompiled objects from the Visual C++ libraries, linked as they are
//! whatever compiled the program, so neither the compiler nor LTO changes them.
//! Measured identical on a clang-cl/lld build of trunk, its llvm-driver build with
//! ThinLTO, and the official LLVM 23.1 release.
//!
//! # What makes a call `main`, structurally
//!
//! Every step is bounded by `.pdata`, which on x64 holds every non-leaf function's
//! extent even in a fully stripped image, and every function is walked one decoded
//! instruction at a time ([`crate::image::x64`]) rather than searched for byte patterns.
//!
//! 1. The entry point must be the start of a `.pdata` function. Its direct `call` and
//!    `jmp` targets are the candidates for `__scrt_common_main_seh`.
//! 2. In each candidate, a direct `call` is `main`'s when the calls just before it
//!    reach **two different argument accessors** — functions that are exactly
//!    `lea rax, [rip+X]; ret`, which is what `__p___argc` and `__p___argv` are — and
//!    `rcx`, `rdx` and `r8` are all written after the last of them. Those three are
//!    volatile, so a call that receives three arguments must have them set up after
//!    the previous call returned: that is the `(argc, argv, envp)` signature as the
//!    code shows it.
//! 3. The call's target must be the start of a `.pdata` function (or a single
//!    `jmp` thunk to one, as an incremental link makes).
//!
//! **Exactly one such call** must be found among the entry's direct targets.
//! None, or more than one, is an error that lists what was examined — never a
//! guess. If the entry's own targets hold none, their targets are examined once
//! more, which covers a CRT that does not inline `__scrt_common_main`; the
//! exactly-one rule applies to that depth as a whole.
//!
//! What this cannot see is whether `main`'s parameters are narrow: `wmain`'s
//! startup has the same shape with the wide accessors. The worker checks that at
//! run time, when the call arrives, against an environment variable the host put
//! there (see the bootstrap's `mainargs`).

use crate::image::pe::{Function, Image};
use crate::image::x64::{self, Flow, Insn};
use anyhow::{bail, Result};

/// Where `main` is, and the path that led there, for reporting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MainSite {
    /// The entry point: `mainCRTStartup`.
    pub entry: u32,
    /// The function holding the call: `__scrt_common_main_seh`.
    pub startup: Function,
    /// RVA of the `call main` instruction.
    pub call_site: u32,
    /// The jump thunk the call went through, if there was one.
    pub thunk: Option<u32>,
    /// `main`.
    pub main: Function,
}

/// What the walk needs from an image. A trait so the unit tests can hand it
/// synthetic code.
pub trait Code {
    /// `.pdata` function extents, sorted by start.
    fn functions(&self) -> &[Function];
    /// `len` file-backed bytes at `rva`, if wholly present.
    fn bytes(&self, rva: u32, len: usize) -> Option<&[u8]>;
    /// Whether `rva` is in an executable section.
    fn is_code(&self, rva: u32) -> bool;
}

struct ImageCode<'a> {
    img: &'a Image,
    funcs: Vec<Function>,
}

impl Code for ImageCode<'_> {
    fn functions(&self) -> &[Function] {
        &self.funcs
    }
    fn bytes(&self, rva: u32, len: usize) -> Option<&[u8]> {
        self.img.bytes_at_rva(rva, len)
    }
    fn is_code(&self, rva: u32) -> bool {
        self.img.is_code(rva)
    }
}

/// Find `main` in `img`. See the module docs for what is required of the image.
pub fn find_main(img: &Image) -> Result<MainSite> {
    if img.is_dll() {
        bail!("the image is a DLL, which has no main");
    }
    if img.entry_rva == 0 {
        bail!("the image has no entry point");
    }
    let code = ImageCode { img, funcs: img.functions()? };
    find_main_in(&code, img.entry_rva)
}

/// The function whose extent starts exactly at `rva`.
fn function_at_start(code: &impl Code, rva: u32) -> Option<Function> {
    Image::function_at(code.functions(), rva).filter(|f| f.begin == rva)
}

/// Every instruction of `f`, in address order, with its RVA.
fn walk(code: &impl Code, f: Function) -> std::result::Result<Vec<(u32, Insn)>, String> {
    let bytes = code
        .bytes(f.begin, (f.end - f.begin) as usize)
        .ok_or_else(|| format!("0x{:08X} is not file-backed", f.begin))?;
    let mut out = Vec::new();
    let mut off = 0usize;
    while off < bytes.len() {
        let insn = x64::decode(&bytes[off..]).ok_or_else(|| {
            format!(
                "0x{:08X}..0x{:08X} does not decode at 0x{:08X}",
                f.begin,
                f.end,
                f.begin + off as u32
            )
        })?;
        out.push((f.begin + off as u32, insn));
        off += insn.len;
    }
    Ok(out)
}

/// Where a direct branch at `rva` of length `len` lands.
fn target(rva: u32, insn: &Insn, rel: i32) -> u32 {
    (rva as i64 + insn.len as i64 + rel as i64) as u32
}

/// `target`, or where the single `jmp rel32` at `target` leads when `target` is a
/// thunk rather than a function. Returns `(function, thunk)`.
fn through_thunk(code: &impl Code, at: u32) -> Option<(Function, Option<u32>)> {
    if let Some(f) = function_at_start(code, at) {
        return Some((f, None));
    }
    let insn = x64::decode(code.bytes(at, 5)?)?;
    match insn.flow {
        Flow::Jmp(Some(rel)) if insn.len == 5 => {
            let to = target(at, &insn, rel);
            function_at_start(code, to).map(|f| (f, Some(at)))
        }
        _ => None,
    }
}

/// Whether `at` is an argument accessor: exactly `lea rax, [rip+disp32]; ret`.
fn is_accessor(code: &impl Code, at: u32) -> bool {
    matches!(code.bytes(at, 8), Some([0x48, 0x8D, 0x05, _, _, _, _, 0xC3]))
}

/// A `call` in `f` that has `main`'s shape: `(call site, callee)`.
fn main_calls(code: &impl Code, insns: &[(u32, Insn)]) -> Vec<(u32, u32)> {
    const ARGS: u32 = (1 << x64::RCX) | (1 << x64::RDX) | (1 << x64::R8);
    let mut found = Vec::new();
    let mut written = 0u32;
    let mut previous: Vec<Option<u32>> = Vec::new();
    for (rva, insn) in insns {
        match insn.flow {
            Flow::Call(rel) => {
                let callee = rel.map(|rel| target(*rva, insn, rel));
                if let Some(callee) = callee {
                    let mut accessors: Vec<u32> = previous
                        .iter()
                        .rev()
                        .take(3)
                        .flatten()
                        .copied()
                        .filter(|&t| is_accessor(code, t))
                        .collect();
                    accessors.sort_unstable();
                    accessors.dedup();
                    if accessors.len() >= 2 && written & ARGS == ARGS {
                        found.push((*rva, callee));
                    }
                }
                previous.push(callee);
                // Volatile registers are dead across a call.
                written = 0;
            }
            _ => {
                if let Some(r) = insn.writes {
                    written |= 1 << r;
                }
            }
        }
    }
    found
}

/// The direct `call` and `jmp` targets of `insns`, deduplicated, in order.
fn direct_targets(insns: &[(u32, Insn)]) -> Vec<u32> {
    let mut out: Vec<u32> = Vec::new();
    for (rva, insn) in insns {
        if let Flow::Call(Some(rel)) | Flow::Jmp(Some(rel)) = insn.flow {
            let t = target(*rva, insn, rel);
            if !out.contains(&t) {
                out.push(t);
            }
        }
    }
    out
}

/// Functions examined, and why some could not be, for the error message.
struct Trail {
    examined: Vec<String>,
}

/// See the module docs.
pub fn find_main_in(code: &impl Code, entry: u32) -> Result<MainSite> {
    let Some(entry_fn) = function_at_start(code, entry) else {
        bail!(
            "the entry point 0x{entry:08X} is not the start of any .pdata function, so it \
             is not an MSVC CRT mainCRTStartup"
        );
    };
    let entry_insns = match walk(code, entry_fn) {
        Ok(i) => i,
        Err(why) => bail!("the entry point function {why}"),
    };

    let mut trail = Trail { examined: Vec::new() };
    let mut seen = vec![entry_fn.begin];
    let mut frontier = direct_targets(&entry_insns);
    // Depth 1 is __scrt_common_main_seh's; depth 2 covers a CRT that calls it
    // through a non-inlined __scrt_common_main.
    for depth in 1..=2 {
        let mut hits: Vec<(Function, u32, u32)> = Vec::new();
        let mut next = Vec::new();
        for &t in &frontier {
            let Some(f) = function_at_start(code, t).filter(|_| code.is_code(t)) else {
                trail.examined.push(format!("0x{t:08X} (not a .pdata function start)"));
                continue;
            };
            if seen.contains(&f.begin) {
                continue;
            }
            seen.push(f.begin);
            let insns = match walk(code, f) {
                Ok(i) => i,
                Err(why) => {
                    trail.examined.push(why);
                    continue;
                }
            };
            let calls = main_calls(code, &insns);
            trail.examined.push(format!(
                "0x{:08X}..0x{:08X} ({} main-shaped call(s))",
                f.begin,
                f.end,
                calls.len()
            ));
            hits.extend(calls.into_iter().map(|(site, callee)| (f, site, callee)));
            next.extend(direct_targets(&insns));
        }

        match hits.as_slice() {
            [] => {}
            [(startup, site, callee)] => {
                let Some((main, thunk)) = through_thunk(code, *callee) else {
                    bail!(
                        "the main-shaped call at 0x{site:08X} targets 0x{callee:08X}, which is \
                         neither a .pdata function nor a jump to one"
                    );
                };
                return Ok(MainSite {
                    entry,
                    startup: *startup,
                    call_site: *site,
                    thunk,
                    main,
                });
            }
            many => {
                let list: Vec<String> = many
                    .iter()
                    .map(|(f, site, callee)| {
                        format!("call 0x{callee:08X} at 0x{site:08X} in 0x{:08X}", f.begin)
                    })
                    .collect();
                bail!(
                    "{} calls shaped like main(argc, argv, envp) at depth {depth} from the entry \
                     point 0x{entry:08X}, where exactly one was required: {}",
                    many.len(),
                    list.join("; ")
                );
            }
        }
        frontier = next;
        if frontier.len() > 256 {
            frontier.truncate(256);
        }
    }

    bail!(
        "no call shaped like main(argc, argv, envp) within two calls of the entry point \
         0x{entry:08X}: none is preceded by calls to two `lea rax,[rip+x]; ret` accessors \
         (__p___argc, __p___argv) with rcx, rdx and r8 set up after them. Is this an \
         executable linked with the MSVC C runtime? Examined: {}",
        trail.examined.join(", ")
    )
}

/// The static UCRT's `exit`, found from the call that hands it `main`'s result.
///
/// The bootstrap hooks it at its entry so a warm worker can survive a job that calls
/// it (the bootstrap's `exits`). `__scrt_common_main_seh` ends, after `call main`,
/// in (`exe_common.inl`):
///
/// ```text
///   call main
///   mov  ebx, eax                    ; int const main_result = invoke_main();
///   call __scrt_is_managed_app
///   test al, al
///   je   L
///   ...                              ; _cexit(); return main_result;
/// L:mov  ecx, ebx
///   call exit                        ; exit(main_result);
///   ...                              ; and in the __except handler:
///   mov  ecx, ebx
///   call _exit                       ; _exit(main_result);
/// ```
///
/// and `exit` and `_exit` are the UCRT's one-line wrappers around the same
/// `common_exit(code, cleanup_mode, return_mode)` (`exit.cpp`), each a two- or
/// three-instruction stub ending in a `jmp`:
///
/// ```text
/// exit:   xor r8d, r8d ; xor edx, edx         ; jmp common_exit   (full cleanup)
/// _exit:  xor r8d, r8d ; lea edx, [r8+2]      ; jmp common_exit   (no cleanup)
/// ```
///
/// So: the register `main`'s result is saved in; the direct calls made with exactly
/// that register in `ecx`; among their targets exactly one `exit`-shaped and one
/// `_exit`-shaped stub, jumping to the same function; and that function reaching the
/// `ExitProcess` import within two direct calls. Anything else is an error naming
/// what was not as required, and the worker then does without the hook: a job that
/// calls `exit` retires it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExitSite {
    /// `exit`.
    pub exit: u32,
    /// Its first [`EXIT_STUB_LEN`] bytes, which the worker checks before patching.
    pub stub: Vec<u8>,
    /// `_exit`, the sibling that confirmed the shape.
    pub underscore_exit: u32,
    /// `common_exit`.
    pub common: u32,
}

/// How many bytes of `exit` the worker compares and the patch displaces from.
pub const EXIT_STUB_LEN: usize = 10;

/// `mov r32, r32` (`8B /r` or `89 /r`, register form, no `REX.W`): `(dst, src)`.
fn mov_r32(b: &[u8]) -> Option<(u8, u8)> {
    let (rex, rest) = match b.first()? {
        r @ 0x40..=0x47 => (*r, &b[1..]),
        _ => (0, b),
    };
    let (op, m) = (*rest.first()?, *rest.get(1)?);
    if m >> 6 != 3 {
        return None;
    }
    let reg = ((m >> 3) & 7) | if rex & 4 != 0 { 8 } else { 0 };
    let rm = (m & 7) | if rex & 1 != 0 { 8 } else { 0 };
    match op {
        0x8B => Some((reg, rm)),
        0x89 => Some((rm, reg)),
        _ => None,
    }
}

/// `call qword ptr [rip+disp32]`, optionally `REX.W`-prefixed: the slot it reads.
fn call_through(rva: u32, insn: &Insn, b: &[u8]) -> Option<u32> {
    let at = match b {
        [0xFF, 0x15, ..] => 0,
        [0x48, 0xFF, 0x15, ..] => 1,
        _ => return None,
    };
    let disp = i32::from_le_bytes(b.get(at + 2..at + 6)?.try_into().ok()?);
    Some((rva as i64 + insn.len as i64 + disp as i64) as u32)
}

/// `exit`'s stub: `common_exit`, if `b` is `xor r8d,r8d; xor edx,edx; jmp rel32`.
fn exit_stub(at: u32, b: &[u8]) -> Option<u32> {
    match b {
        [0x45, 0x33, 0xC0, 0x33, 0xD2, 0xE9, r @ ..] if r.len() >= 4 => {
            let rel = i32::from_le_bytes(r[..4].try_into().ok()?);
            Some((at as i64 + 10 + rel as i64) as u32)
        }
        _ => None,
    }
}

/// `_exit`'s stub: `common_exit`, if `b` is `xor r8d,r8d; lea edx,[r8+2]; jmp rel32`.
fn underscore_exit_stub(at: u32, b: &[u8]) -> Option<u32> {
    match b {
        [0x45, 0x33, 0xC0, 0x41, 0x8D, 0x50, 0x02, 0xE9, r @ ..] if r.len() >= 4 => {
            let rel = i32::from_le_bytes(r[..4].try_into().ok()?);
            Some((at as i64 + 12 + rel as i64) as u32)
        }
        _ => None,
    }
}

/// Find `exit` in `img`, given where `main` is called. See [`ExitSite`].
pub fn find_exit(img: &Image, site: &MainSite) -> Result<ExitSite> {
    let code = ImageCode { img, funcs: img.functions()? };
    let slots = img.iat_slots("ExitProcess")?;
    find_exit_in(&code, site, &slots)
}

/// [`find_exit`] over any [`Code`], with the `ExitProcess` slots given.
pub fn find_exit_in(code: &impl Code, site: &MainSite, exit_process: &[u32]) -> Result<ExitSite> {
    if exit_process.is_empty() {
        bail!("the image does not import ExitProcess");
    }
    let insns = match walk(code, site.startup) {
        Ok(i) => i,
        Err(why) => bail!("the startup function {why}"),
    };
    let Some(at) = insns.iter().position(|(rva, _)| *rva == site.call_site) else {
        bail!("the call to main at 0x{:08X} is not an instruction boundary", site.call_site);
    };
    // `mov R, eax` right after the call: where main's result is kept.
    let after = insns.get(at + 1).map(|(rva, insn)| (*rva, *insn));
    let result_reg = after.and_then(|(rva, insn)| {
        let b = code.bytes(rva, insn.len)?;
        mov_r32(b).filter(|&(dst, src)| src == 0 && dst != 0 && dst != x64::RCX)
    });
    let Some((r, _)) = result_reg else {
        bail!("the instruction after the call to main at 0x{:08X} does not save eax in a register", site.call_site);
    };

    // Direct calls after `call main` whose rcx was last written by `mov ecx, R`.
    let mut callees: Vec<u32> = Vec::new();
    let mut ecx_is_result = false;
    for (rva, insn) in &insns[at + 1..] {
        match insn.flow {
            Flow::Call(rel) => {
                if let (Some(rel), true) = (rel, ecx_is_result) {
                    let t = target(*rva, insn, rel);
                    if !callees.contains(&t) {
                        callees.push(t);
                    }
                }
                ecx_is_result = false;
            }
            _ => {
                let mov = code.bytes(*rva, insn.len).and_then(mov_r32);
                if mov == Some((x64::RCX, r)) {
                    ecx_is_result = true;
                } else if insn.writes == Some(x64::RCX) || mov.is_some_and(|(d, _)| d == x64::RCX) {
                    ecx_is_result = false;
                }
            }
        }
    }
    if callees.is_empty() {
        bail!("no call after main's takes its result (register {r}) as the first argument");
    }

    let mut exits = Vec::new();
    let mut underscore = Vec::new();
    for &c in &callees {
        let Some(b) = code.bytes(c, 12) else { continue };
        if !code.is_code(c) {
            continue;
        }
        if let Some(common) = exit_stub(c, b) {
            exits.push((c, common));
        }
        if let Some(common) = underscore_exit_stub(c, b) {
            underscore.push((c, common));
        }
    }
    let list = || callees.iter().map(|c| format!("0x{c:08X}")).collect::<Vec<_>>().join(", ");
    let (exit, common) = match exits.as_slice() {
        [one] => *one,
        [] => bail!("none of the calls taking main's result ({}) is the UCRT's exit stub", list()),
        _ => bail!("more than one call taking main's result ({}) looks like exit", list()),
    };
    let underscore_exit = match underscore.as_slice() {
        [(u, c)] if *c == common => *u,
        [(_, c)] => bail!("exit at 0x{exit:08X} and _exit jump to different functions (0x{common:08X}, 0x{c:08X})"),
        [] => bail!("exit-shaped stub at 0x{exit:08X}, but no _exit stub among the calls taking main's result ({})", list()),
        _ => bail!("more than one call taking main's result ({}) looks like _exit", list()),
    };
    if function_at_start(code, common).is_none() {
        bail!("exit at 0x{exit:08X} jumps to 0x{common:08X}, which is not a .pdata function start");
    }

    // common_exit -> (exit_or_terminate_process ->) call [ExitProcess].
    let mut frontier = vec![common];
    let mut seen: Vec<u32> = Vec::new();
    let mut reached = false;
    'depth: for _depth in 0..=2 {
        let mut next = Vec::new();
        for &f in &frontier {
            let Some(func) = function_at_start(code, f) else { continue };
            if seen.contains(&func.begin) {
                continue;
            }
            seen.push(func.begin);
            let Ok(body) = walk(code, func) else { continue };
            for (rva, insn) in &body {
                if let Flow::Call(None) = insn.flow {
                    let slot = code.bytes(*rva, insn.len).and_then(|b| call_through(*rva, insn, b));
                    if slot.is_some_and(|s| exit_process.contains(&s)) {
                        reached = true;
                        break 'depth;
                    }
                }
                if let Flow::Call(Some(rel)) = insn.flow {
                    next.push(target(*rva, insn, rel));
                }
            }
        }
        frontier = next;
        if frontier.len() > 64 {
            frontier.truncate(64);
        }
    }
    if !reached {
        bail!("exit at 0x{exit:08X} leads to 0x{common:08X}, which does not call ExitProcess within two calls");
    }
    let stub = code.bytes(exit, EXIT_STUB_LEN).map(<[u8]>::to_vec).unwrap_or_default();
    Ok(ExitSite { exit, stub, underscore_exit, common })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A flat code buffer starting at RVA 0x1000, with hand-placed functions.
    struct Synthetic {
        bytes: Vec<u8>,
        funcs: Vec<Function>,
    }

    const BASE: u32 = 0x1000;

    impl Code for Synthetic {
        fn functions(&self) -> &[Function] {
            &self.funcs
        }
        fn bytes(&self, rva: u32, len: usize) -> Option<&[u8]> {
            let off = rva.checked_sub(BASE)? as usize;
            self.bytes.get(off..off + len)
        }
        fn is_code(&self, rva: u32) -> bool {
            rva >= BASE && ((rva - BASE) as usize) < self.bytes.len()
        }
    }

    impl Synthetic {
        fn new() -> Self {
            Synthetic { bytes: vec![0xCC; 0x1000], funcs: Vec::new() }
        }
        /// Place `code` at `rva` as one function.
        fn func(&mut self, rva: u32, code: &[u8]) {
            let off = (rva - BASE) as usize;
            self.bytes[off..off + code.len()].copy_from_slice(code);
            self.funcs.push(Function { begin: rva, end: rva + code.len() as u32 });
            self.funcs.sort_by_key(|f| f.begin);
        }
        /// Place `code` at `rva` without a `.pdata` entry: a thunk, or a leaf.
        fn raw(&mut self, rva: u32, code: &[u8]) {
            let off = (rva - BASE) as usize;
            self.bytes[off..off + code.len()].copy_from_slice(code);
        }
    }

    /// An assembler for the handful of instructions the tests need.
    struct Asm {
        at: u32,
        out: Vec<u8>,
    }

    impl Asm {
        fn at(rva: u32) -> Self {
            Asm { at: rva, out: Vec::new() }
        }
        fn bytes(mut self, b: &[u8]) -> Self {
            self.out.extend_from_slice(b);
            self
        }
        fn rel32(mut self, op: u8, to: u32) -> Self {
            let next = self.at + self.out.len() as u32 + 5;
            self.out.push(op);
            self.out.extend_from_slice(&(to.wrapping_sub(next) as i32).to_le_bytes());
            self
        }
        fn call(self, to: u32) -> Self {
            self.rel32(0xE8, to)
        }
        fn jmp(self, to: u32) -> Self {
            self.rel32(0xE9, to)
        }
    }

    const MAIN: u32 = 0x1000;
    const ARGC: u32 = 0x1100;
    const ARGV: u32 = 0x1110;
    const ENVP: u32 = 0x1120;
    const STARTUP: u32 = 0x1200;
    const ENTRY: u32 = 0x1300;
    const COOKIE: u32 = 0x1400;

    const MOV_RDI_RAX: &[u8] = &[0x48, 0x8B, 0xF8];
    const MOV_RBX_PRAX: &[u8] = &[0x48, 0x8B, 0x18];
    const MOV_R8_RDI: &[u8] = &[0x4C, 0x8B, 0xC7];
    const MOV_RDX_RBX: &[u8] = &[0x48, 0x8B, 0xD3];
    const MOV_ECX_PRAX: &[u8] = &[0x8B, 0x08];

    /// The image every test starts from: the CRT shape, as in the module docs.
    fn crt() -> Synthetic {
        let mut s = Synthetic::new();
        s.func(MAIN, &[0x48, 0x83, 0xEC, 0x28, 0x33, 0xC0, 0x48, 0x83, 0xC4, 0x28, 0xC3, 0x90, 0x90, 0x90, 0x90, 0xC3]);
        s.raw(ARGC, &[0x48, 0x8D, 0x05, 0x00, 0x01, 0x00, 0x00, 0xC3]);
        s.raw(ARGV, &[0x48, 0x8D, 0x05, 0x08, 0x01, 0x00, 0x00, 0xC3]);
        s.func(ENVP, &[0x48, 0x83, 0xEC, 0x28, 0x48, 0x8B, 0x05, 0, 0, 0, 0, 0x48, 0x83, 0xC4, 0x28, 0xC3]);
        s.func(COOKIE, &[0x48, 0x83, 0xEC, 0x28, 0x48, 0x83, 0xC4, 0x28, 0xC3]);
        s.func(STARTUP, &startup(MAIN).out);
        s.func(ENTRY, &entry().out);
        s
    }

    fn startup(main: u32) -> Asm {
        Asm::at(STARTUP)
            .bytes(&[0x48, 0x89, 0x5C, 0x24, 0x08, 0x57, 0x48, 0x83, 0xEC, 0x30])
            .bytes(&[0xB9, 0x01, 0x00, 0x00, 0x00]) // mov ecx, 1
            .call(COOKIE)
            .call(ENVP)
            .bytes(MOV_RDI_RAX)
            .call(ARGV)
            .bytes(MOV_RBX_PRAX)
            .call(ARGC)
            .bytes(MOV_R8_RDI)
            .bytes(MOV_RDX_RBX)
            .bytes(MOV_ECX_PRAX)
            .call(main)
            .bytes(&[0x8B, 0xD8, 0x48, 0x83, 0xC4, 0x30, 0x5F, 0xC3])
    }

    fn entry() -> Asm {
        Asm::at(ENTRY)
            .bytes(&[0x48, 0x83, 0xEC, 0x28])
            .call(COOKIE)
            .bytes(&[0x48, 0x83, 0xC4, 0x28])
            .jmp(STARTUP)
    }

    #[test]
    fn the_crt_shape_leads_to_main() {
        let site = find_main_in(&crt(), ENTRY).unwrap();
        assert_eq!(site.main.begin, MAIN);
        assert_eq!(site.startup.begin, STARTUP);
        assert_eq!(site.thunk, None);
        // The call instruction, not the one before it.
        assert_eq!(site.call_site, STARTUP + startup(MAIN).out.len() as u32 - 8 - 5);
    }

    #[test]
    fn main_is_followed_through_a_jump_thunk() {
        let mut s = crt();
        const THUNK: u32 = 0x1500;
        s.raw(THUNK, &Asm::at(THUNK).jmp(MAIN).out);
        s.funcs.retain(|f| f.begin != STARTUP);
        s.func(STARTUP, &startup(THUNK).out);
        let site = find_main_in(&s, ENTRY).unwrap();
        assert_eq!((site.main.begin, site.thunk), (MAIN, Some(THUNK)));
    }

    #[test]
    fn a_call_without_three_arguments_set_up_is_not_main() {
        // Drop `mov r8, rdi`: what is left is a two-argument call.
        let mut s = crt();
        let body = Asm::at(STARTUP)
            .call(ENVP)
            .bytes(MOV_RDI_RAX)
            .call(ARGV)
            .bytes(MOV_RBX_PRAX)
            .call(ARGC)
            .bytes(MOV_RDX_RBX)
            .bytes(MOV_ECX_PRAX)
            .call(MAIN)
            .bytes(&[0xC3]);
        s.funcs.retain(|f| f.begin != STARTUP);
        s.func(STARTUP, &body.out);
        let err = find_main_in(&s, ENTRY).unwrap_err().to_string();
        assert!(err.contains("no call shaped like main"), "{err}");
    }

    #[test]
    fn arguments_set_up_before_the_accessor_calls_do_not_count() {
        // r8 written, then a call: the call clobbers it, so it is not an argument.
        let mut s = crt();
        let body = Asm::at(STARTUP)
            .call(ENVP)
            .bytes(MOV_R8_RDI)
            .call(ARGV)
            .bytes(MOV_RBX_PRAX)
            .call(ARGC)
            .bytes(MOV_RDX_RBX)
            .bytes(MOV_ECX_PRAX)
            .call(MAIN)
            .bytes(&[0xC3]);
        s.funcs.retain(|f| f.begin != STARTUP);
        s.func(STARTUP, &body.out);
        assert!(find_main_in(&s, ENTRY).is_err());
    }

    #[test]
    fn a_function_that_is_not_an_accessor_does_not_stand_in_for_one() {
        // ENVP is a real function, not `lea rax, [rip+x]; ret`.
        let mut s = crt();
        let body = Asm::at(STARTUP)
            .call(ENVP)
            .call(ENVP)
            .call(ARGC)
            .bytes(MOV_R8_RDI)
            .bytes(MOV_RDX_RBX)
            .bytes(MOV_ECX_PRAX)
            .call(MAIN)
            .bytes(&[0xC3]);
        s.funcs.retain(|f| f.begin != STARTUP);
        s.func(STARTUP, &body.out);
        assert!(find_main_in(&s, ENTRY).is_err(), "one accessor is not two");
    }

    #[test]
    fn two_candidates_fail_and_name_both() {
        let mut s = crt();
        const OTHER: u32 = 0x1600;
        s.func(OTHER, &[0x48, 0x83, 0xEC, 0x28, 0x48, 0x83, 0xC4, 0x28, 0xC3]);
        let mut body = startup(MAIN).out;
        body.pop(); // drop the ret, and do it all again
        let tail = Asm::at(STARTUP + body.len() as u32)
            .call(ENVP)
            .bytes(MOV_RDI_RAX)
            .call(ARGV)
            .bytes(MOV_RBX_PRAX)
            .call(ARGC)
            .bytes(MOV_R8_RDI)
            .bytes(MOV_RDX_RBX)
            .bytes(MOV_ECX_PRAX)
            .call(OTHER)
            .bytes(&[0xC3]);
        body.extend(tail.out);
        s.funcs.retain(|f| f.begin != STARTUP);
        s.func(STARTUP, &body);
        let err = find_main_in(&s, ENTRY).unwrap_err().to_string();
        assert!(err.contains("2 calls shaped like main"), "{err}");
        assert!(err.contains(&format!("0x{MAIN:08X}")) && err.contains(&format!("0x{OTHER:08X}")), "{err}");
    }

    #[test]
    fn an_entry_point_that_is_not_a_function_start_is_refused() {
        let err = find_main_in(&crt(), ENTRY + 4).unwrap_err().to_string();
        assert!(err.contains("not the start of any .pdata function"), "{err}");
    }

    #[test]
    fn an_e8_inside_an_immediate_is_not_a_call() {
        // `mov ecx, imm32` whose bytes are `E8` + a rel32 to MAIN would be a perfect
        // call to a byte scanner. Here the real call target is a non-function, so a
        // scanner would answer MAIN and the decoder must answer nothing.
        let mut s = crt();
        let mut body = Asm::at(STARTUP)
            .call(ENVP)
            .bytes(MOV_RDI_RAX)
            .call(ARGV)
            .bytes(MOV_RBX_PRAX)
            .call(ARGC)
            .bytes(MOV_R8_RDI)
            .bytes(MOV_RDX_RBX)
            .bytes(MOV_ECX_PRAX)
            .out;
        // `B9 E8 r0 r1 r2` is `mov ecx, imm32`; the `r3` after it, 0xFF because
        // MAIN lies below, decodes with the final `C3` as `inc ebx`. A scanner sees
        // `E8 r0 r1 r2 r3`: a call to MAIN, with all three arguments set up.
        let at = STARTUP + body.len() as u32 + 1;
        let r = ((MAIN as i64 - (at as i64 + 5)) as i32).to_le_bytes();
        assert_eq!(r[3], 0xFF, "the layout puts MAIN below STARTUP");
        body.extend_from_slice(&[0xB9, 0xE8, r[0], r[1], r[2], r[3], 0xC3]);
        s.funcs.retain(|f| f.begin != STARTUP);
        s.func(STARTUP, &body);
        let err = find_main_in(&s, ENTRY).unwrap_err().to_string();
        assert!(err.contains("no call shaped like main"), "{err}");
    }

    const EXIT: u32 = 0x1800;
    const UEXIT: u32 = 0x180C;
    const COMMON_EXIT: u32 = 0x1900;
    const EXIT_OR_TERMINATE: u32 = 0x1A00;
    const EXIT_PROCESS_SLOT: u32 = 0x3000;
    const MOV_EBX_EAX: &[u8] = &[0x8B, 0xD8];
    const MOV_ECX_EBX: &[u8] = &[0x8B, 0xCB];

    /// `crt()` with the UCRT's exit machinery, and a startup whose tail is `tail`.
    fn crt_with_exit(tail: impl FnOnce(Asm) -> Asm) -> (Synthetic, MainSite) {
        let mut s = crt();
        let head = Asm::at(STARTUP)
            .bytes(&[0x48, 0x83, 0xEC, 0x28])
            .call(ENVP)
            .bytes(MOV_RDI_RAX)
            .call(ARGV)
            .bytes(MOV_RBX_PRAX)
            .call(ARGC)
            .bytes(MOV_R8_RDI)
            .bytes(MOV_RDX_RBX)
            .bytes(MOV_ECX_PRAX)
            .call(MAIN)
            .bytes(MOV_EBX_EAX);
        s.funcs.retain(|f| f.begin != STARTUP);
        s.func(STARTUP, &tail(head).out);
        s.raw(EXIT, &Asm::at(EXIT).bytes(&[0x45, 0x33, 0xC0, 0x33, 0xD2]).jmp(COMMON_EXIT).bytes(&[0xCC, 0xCC]).out);
        s.raw(UEXIT, &Asm::at(UEXIT).bytes(&[0x45, 0x33, 0xC0, 0x41, 0x8D, 0x50, 0x02]).jmp(COMMON_EXIT).out);
        s.func(COMMON_EXIT, &Asm::at(COMMON_EXIT).bytes(&[0x48, 0x83, 0xEC, 0x28]).call(EXIT_OR_TERMINATE).bytes(&[0xCC]).out);
        let disp = (EXIT_PROCESS_SLOT as i64 - (EXIT_OR_TERMINATE as i64 + 4 + 6)) as i32;
        let mut etp = vec![0x48, 0x83, 0xEC, 0x28, 0xFF, 0x15];
        etp.extend_from_slice(&disp.to_le_bytes());
        etp.push(0xCC);
        s.func(EXIT_OR_TERMINATE, &etp);
        let site = find_main_in(&s, ENTRY).unwrap();
        (s, site)
    }

    fn ucrt_tail(a: Asm) -> Asm {
        a.bytes(&[0x33, 0xC9]) // xor ecx, ecx: not main's result
            .call(COOKIE)
            .bytes(MOV_ECX_EBX)
            .call(EXIT)
            .bytes(MOV_ECX_EBX)
            .call(UEXIT)
            .bytes(&[0xC3])
    }

    #[test]
    fn exit_is_the_call_that_takes_mains_result_and_reaches_exit_process() {
        let (s, site) = crt_with_exit(ucrt_tail);
        let e = find_exit_in(&s, &site, &[EXIT_PROCESS_SLOT]).unwrap();
        assert_eq!((e.exit, e.underscore_exit, e.common), (EXIT, UEXIT, COMMON_EXIT));
        assert_eq!(e.stub, s.bytes(EXIT, EXIT_STUB_LEN).unwrap());
        assert_eq!(&e.stub[..6], &[0x45, 0x33, 0xC0, 0x33, 0xD2, 0xE9]);
    }

    #[test]
    fn exit_is_refused_when_it_does_not_reach_exit_process() {
        let (s, site) = crt_with_exit(ucrt_tail);
        let err = find_exit_in(&s, &site, &[EXIT_PROCESS_SLOT + 8]).unwrap_err().to_string();
        assert!(err.contains("does not call ExitProcess"), "{err}");
        assert!(find_exit_in(&s, &site, &[]).is_err());
    }

    #[test]
    fn exit_is_refused_when_main_s_result_is_not_its_argument() {
        let (s, site) = crt_with_exit(|a| {
            a.bytes(&[0xB9, 0x01, 0x00, 0x00, 0x00]).call(EXIT).bytes(MOV_ECX_EBX).call(UEXIT).bytes(&[0xC3])
        });
        let err = find_exit_in(&s, &site, &[EXIT_PROCESS_SLOT]).unwrap_err().to_string();
        assert!(err.contains("none of the calls"), "{err}");
    }

    #[test]
    fn exit_is_refused_without_its_underscore_sibling() {
        let (s, site) = crt_with_exit(|a| a.bytes(MOV_ECX_EBX).call(EXIT).bytes(&[0xC3]));
        let err = find_exit_in(&s, &site, &[EXIT_PROCESS_SLOT]).unwrap_err().to_string();
        assert!(err.contains("no _exit stub"), "{err}");
    }

    #[test]
    fn a_stub_with_other_arguments_is_not_exit() {
        // quick_exit's shape: edx = 1.
        let (mut s, site) = crt_with_exit(ucrt_tail);
        s.raw(EXIT, &[0x45, 0x33, 0xC0, 0x41, 0x8D, 0x50, 0x01]);
        assert!(find_exit_in(&s, &site, &[EXIT_PROCESS_SLOT]).is_err());
    }

    #[test]
    fn register_moves_decode_both_ways() {
        assert_eq!(mov_r32(&[0x8B, 0xD8]), Some((3, 0))); // mov ebx, eax
        assert_eq!(mov_r32(&[0x89, 0xC3]), Some((3, 0))); // the same, other opcode
        assert_eq!(mov_r32(&[0x44, 0x8B, 0xF0]), Some((14, 0))); // mov r14d, eax
        assert_eq!(mov_r32(&[0x41, 0x8B, 0xCE]), Some((1, 14))); // mov ecx, r14d
        assert_eq!(mov_r32(&[0x8B, 0x08]), None); // mov ecx, [rax]
        assert_eq!(mov_r32(&[0x48, 0x8B, 0xD8]), None); // 64-bit
    }

    #[test]
    fn a_non_inlined_common_main_is_one_level_deeper() {
        // mainCRTStartup -> __scrt_common_main -> __scrt_common_main_seh.
        let mut s = crt();
        const COMMON: u32 = 0x1700;
        s.func(COMMON, &Asm::at(COMMON).bytes(&[0x48, 0x83, 0xEC, 0x28]).call(STARTUP).bytes(&[0x48, 0x83, 0xC4, 0x28, 0xC3]).out);
        s.funcs.retain(|f| f.begin != ENTRY);
        s.func(ENTRY, &Asm::at(ENTRY).bytes(&[0x48, 0x83, 0xEC, 0x28]).call(COOKIE).bytes(&[0x48, 0x83, 0xC4, 0x28]).jmp(COMMON).out);
        assert_eq!(find_main_in(&s, ENTRY).unwrap().main.begin, MAIN);
    }
}
