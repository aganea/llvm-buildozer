//! Three `cmake -E` commands, done without starting cmake.exe: `copy`,
//! `copy_if_different` and `cmake_transform_depfile Ninja gccdepfile`, in the argument
//! forms CMake writes into build.ninja for LLVM. `buildozer ninja` runs them for the
//! `cmd.exe /C` lines it interprets.
//!
//! The result must be what cmake.exe makes, so every function here either does
//! exactly that or refuses before it writes anything, with a reason: the caller then
//! runs the real cmake.exe. What cmake.exe makes was observed of CMake 4.4.4:
//!
//! * `copy SRC DST` and `copy_if_different SRC DST`: when DST is a directory, the
//!   target is DST/name-of-SRC. `copy` always writes the target; `copy_if_different`
//!   leaves a target with the same bytes alone (its time and attributes too). A
//!   target that is written is a new file (a hard link to the old one keeps the old
//!   bytes) with the current time, read-only exactly when SRC is, read-only or not
//!   before; its parent directories are created. Nothing is printed and the exit
//!   code is 0.
//! * `cmake_transform_depfile Ninja gccdepfile HOME_SRC START_SRC HOME_BIN START_BIN
//!   IN OUT`: see [`transform_depfile`].

use std::fs;
use std::io::{self, Read, Write};
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};

const FILE_ATTRIBUTE_READONLY: u32 = 0x1;
const FILE_ATTRIBUTE_ARCHIVE: u32 = 0x20;
const FILE_ATTRIBUTE_NORMAL: u32 = 0x80;
const FILE_ATTRIBUTE_NOT_CONTENT_INDEXED: u32 = 0x2000;

/// A `cmake -E` command this module can do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Op {
    Copy { src: String, dst: String, if_different: bool },
    Depfile { home_src: String, start_src: String, home_bin: String, start_bin: String, input: String, output: String },
}

/// The command of `argv` (cmake.exe's own, `argv[0]` included), or `None` when it is
/// not one of the three in a form done here.
pub fn parse(argv: &[String]) -> Option<Op> {
    let a: Vec<&str> = argv.iter().map(String::as_str).collect();
    let plain = |s: &str| !s.is_empty() && !s.starts_with('-');
    match a.as_slice() {
        [_, "-E", op @ ("copy" | "copy_if_different"), src, dst] if plain(src) && plain(dst) => {
            Some(Op::Copy { src: src.to_string(), dst: dst.to_string(), if_different: *op == "copy_if_different" })
        }
        [_, "-E", "cmake_transform_depfile", "Ninja", "gccdepfile", hs, ss, hb, sb, input, output] => Some(Op::Depfile {
            home_src: hs.to_string(),
            start_src: ss.to_string(),
            home_bin: hb.to_string(),
            start_bin: sb.to_string(),
            input: input.to_string(),
            output: output.to_string(),
        }),
        _ => None,
    }
}

/// Do `op` with `cwd` as the directory relative paths are read from. `Ok` means it is
/// done and cmake.exe would have exited 0 with nothing printed; `Err` means nothing
/// was written (or only what cmake.exe would also write first, see [`copy`]) and the
/// real cmake.exe has to run.
pub fn run(op: &Op, cwd: &Path) -> Result<(), String> {
    match op {
        Op::Copy { src, dst, if_different } => copy(&cwd.join(src), &cwd.join(dst), *if_different),
        Op::Depfile { home_src, home_bin, start_bin, input, output, .. } => {
            let input = cwd.join(input);
            let meta = fs::metadata(&input).map_err(|e| format!("{}: {e}", input.display()))?;
            if !meta.is_file() || meta.len() > 64 << 20 {
                return Err(format!("{}: not a depfile this reads", input.display()));
            }
            let text = fs::read(&input).map_err(|e| format!("{}: {e}", input.display()))?;
            let out = transform_depfile(&text, home_src, home_bin, start_bin)?;
            write_new_contents(&cwd.join(output), &out)
        }
    }
}

/// The target a copy writes, and the checks before it.
fn copy_target(src: &Path, dst: &Path) -> Result<PathBuf, String> {
    let s = fs::symlink_metadata(src).map_err(|e| format!("{}: {e}", src.display()))?;
    if !s.is_file() {
        return Err(format!("{}: not a plain file", src.display()));
    }
    let target = match fs::symlink_metadata(dst) {
        Ok(m) if m.is_dir() => {
            let name = src.file_name().ok_or("a source without a file name")?;
            dst.join(name)
        }
        _ => dst.to_path_buf(),
    };
    match fs::symlink_metadata(&target) {
        Ok(m) => {
            if !m.is_file() {
                return Err(format!("{}: the target is not a plain file", target.display()));
            }
            let odd = m.file_attributes()
                & !(FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_ARCHIVE | FILE_ATTRIBUTE_NORMAL | FILE_ATTRIBUTE_NOT_CONTENT_INDEXED);
            if odd != 0 {
                return Err(format!("{}: the target has attributes {odd:#x}", target.display()));
            }
            if same_file(src, &target)? {
                return Err("the source is the target".into());
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("{}: {e}", target.display())),
    }
    Ok(target)
}

/// `cmake -E copy` or `copy_if_different` of one file.
pub fn copy(src: &Path, dst: &Path, if_different: bool) -> Result<(), String> {
    let target = copy_target(src, dst)?;
    if if_different && target.exists() && !files_differ(src, &target)? {
        return Ok(());
    }
    let readonly = fs::metadata(src).map_err(|e| format!("{}: {e}", src.display()))?.file_attributes() & FILE_ATTRIBUTE_READONLY != 0;
    let mut input = fs::File::open(src).map_err(|e| format!("{}: {e}", src.display()))?;
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
    }
    replace_with(&target, |out| io::copy(&mut input, out).map(|_| ()))?;
    if readonly {
        let mut p = fs::metadata(&target).map_err(|e| e.to_string())?.permissions();
        p.set_readonly(true);
        fs::set_permissions(&target, p).map_err(|e| format!("{}: {e}", target.display()))?;
    }
    Ok(())
}

/// Remove `target` if it is there (read-only or not), then create it new with what
/// `fill` writes. From the first change on, an error is still returned, and the real
/// cmake.exe then does the same from the start.
fn replace_with(target: &Path, fill: impl FnOnce(&mut fs::File) -> io::Result<()>) -> Result<(), String> {
    let at = |e: io::Error| format!("{}: {e}", target.display());
    match fs::symlink_metadata(target) {
        Ok(m) => {
            if m.permissions().readonly() {
                let mut p = m.permissions();
                #[allow(clippy::permissions_set_readonly_false)]
                p.set_readonly(false);
                fs::set_permissions(target, p).map_err(at)?;
            }
            fs::remove_file(target).map_err(at)?;
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(at(e)),
    }
    let mut out = fs::OpenOptions::new().write(true).create_new(true).open(target).map_err(at)?;
    fill(&mut out).map_err(at)?;
    out.flush().map_err(at)
}

/// Write `bytes` to `path` as a stream cmake.exe opens: created or truncated, parent
/// directories made. A read-only or odd existing file is refused.
fn write_new_contents(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let at = |e: io::Error| format!("{}: {e}", path.display());
    match fs::symlink_metadata(path) {
        Ok(m) if !m.is_file() || m.permissions().readonly() => {
            return Err(format!("{}: read-only or not a plain file", path.display()))
        }
        _ => {}
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(at)?;
    }
    let mut f = fs::File::create(path).map_err(at)?;
    f.write_all(bytes).map_err(at)?;
    f.flush().map_err(at)
}

fn same_file(a: &Path, b: &Path) -> Result<bool, String> {
    // Both exist: compare the canonical paths, which name the file itself.
    let ca = fs::canonicalize(a).map_err(|e| format!("{}: {e}", a.display()))?;
    let cb = fs::canonicalize(b).map_err(|e| format!("{}: {e}", b.display()))?;
    Ok(ca.as_os_str().eq_ignore_ascii_case(cb.as_os_str()))
}

/// Whether the two files' sizes or bytes differ.
fn files_differ(a: &Path, b: &Path) -> Result<bool, String> {
    let open = |p: &Path| fs::File::open(p).map_err(|e| format!("{}: {e}", p.display()));
    let (mut fa, mut fb) = (open(a)?, open(b)?);
    let la = fa.metadata().map_err(|e| e.to_string())?.len();
    let lb = fb.metadata().map_err(|e| e.to_string())?.len();
    if la != lb {
        return Ok(true);
    }
    let mut ba = vec![0u8; 1 << 16];
    let mut bb = vec![0u8; 1 << 16];
    loop {
        let n = read_full(&mut fa, &mut ba).map_err(|e| format!("{}: {e}", a.display()))?;
        let m = read_full(&mut fb, &mut bb).map_err(|e| format!("{}: {e}", b.display()))?;
        if n != m || ba[..n] != bb[..m] {
            return Ok(true);
        }
        if n == 0 {
            return Ok(false);
        }
    }
}

fn read_full(f: &mut fs::File, buf: &mut [u8]) -> io::Result<usize> {
    let mut n = 0;
    while n < buf.len() {
        match f.read(&mut buf[n..])? {
            0 => break,
            k => n += k,
        }
    }
    Ok(n)
}

// ---------------------------------------------------------------------------
// The depfile
// ---------------------------------------------------------------------------

/// What `cmake -E cmake_transform_depfile Ninja gccdepfile HOME_SRC START_SRC
/// HOME_BIN START_BIN IN OUT` writes to OUT for the depfile `text` (IN's bytes), or
/// why this does not know.
///
/// Observed of CMake 4.4.4:
/// * IN is a GCC-style depfile: entries `RULE...: PATH...`, one per line, a
///   backslash before a line end continuing the line, LF or CRLF.
/// * In each entry the paths are sorted and their duplicates removed *as written*
///   (bytes, backslashes and all), before anything else.
/// * Then every rule and path that is not absolute is put under START_BIN, and all
///   are made absolute with forward slashes, `.` and `..` resolved. Two paths that
///   only now became equal both stay.
/// * Then each one equal to HOME_BIN becomes `.`, and each one under it, compared
///   without regard to case, becomes relative to it; the rest stay absolute.
/// * OUT: per entry, the rules joined by ` \` CRLF and two spaces, then `:`, then
///   ` \` CRLF, two spaces and the path, for each path, then CRLF. An IN with no
///   entries gives an empty OUT.
///
/// Refused, so that the real cmake.exe runs: any character other than letters,
/// digits and `\/._-+=,@()[]{}:`, escapes (a backslash before a space, a backslash, a
/// colon or the end), `:` other than after a drive letter or at the end of the last
/// rule, a line without rules, a lone CR, `~` (short names, which CMake expands), a
/// path that does not start with a drive letter yet is not relative, empty path
/// components, a HOME_BIN inside HOME_SRC or the reverse (CMake would then make some
/// source paths relative too).
pub fn transform_depfile(text: &[u8], home_src: &str, home_bin: &str, start_bin: &str) -> Result<Vec<u8>, String> {
    for d in [home_src, home_bin, start_bin] {
        if !is_plain_dir(d) {
            return Err(format!("{d}: not a directory argument this reads"));
        }
    }
    if under_or_equal(home_bin, home_src) || under_or_equal(home_src, home_bin) {
        return Err("the build tree and the source tree are inside one another".into());
    }
    let entries = read_depfile(text)?;
    let mut out = Vec::new();
    for (rules, mut paths) in entries {
        paths.sort();
        paths.dedup();
        let fix = |p: &str| -> Result<String, String> {
            let abs = if is_absolute(p) {
                p.to_string()
            } else if p.starts_with(['\\', '/']) {
                return Err(format!("{p}: a path from the root of no drive"));
            } else {
                format!("{start_bin}/{p}")
            };
            Ok(relative_to(&collapse(&abs)?, home_bin))
        };
        let rules = rules.iter().map(|r| fix(r)).collect::<Result<Vec<_>, _>>()?;
        out.extend_from_slice(rules.join(" \\\r\n  ").as_bytes());
        out.push(b':');
        for p in &paths {
            out.extend_from_slice(b" \\\r\n  ");
            out.extend_from_slice(fix(p)?.as_bytes());
        }
        out.extend_from_slice(b"\r\n");
    }
    Ok(out)
}

/// The entries of a depfile: (rules, paths), as written.
fn read_depfile(text: &[u8]) -> Result<Vec<(Vec<String>, Vec<String>)>, String> {
    let allowed = |c: u8| c.is_ascii_alphanumeric() || b"\\/._-+=,@()[]{}: \t\r\n".contains(&c);
    if let Some(&c) = text.iter().find(|&&c| !allowed(c)) {
        return Err(format!("a character {:?} this does not read", c as char));
    }
    // Lines, with continuations joined.
    let mut lines: Vec<Vec<u8>> = vec![Vec::new()];
    let mut i = 0;
    while i < text.len() {
        let c = text[i];
        match c {
            b'\\' => match text.get(i + 1) {
                Some(b'\n') => {
                    lines.last_mut().unwrap().push(b' ');
                    i += 2;
                    continue;
                }
                Some(b'\r') if text.get(i + 2) == Some(&b'\n') => {
                    lines.last_mut().unwrap().push(b' ');
                    i += 3;
                    continue;
                }
                Some(b' ' | b'\t' | b'\\' | b':' | b'\r') | None => return Err("an escape in the depfile".into()),
                Some(_) => lines.last_mut().unwrap().push(c),
            },
            b'\r' if text.get(i + 1) == Some(&b'\n') => {}
            b'\r' => return Err("a lone CR in the depfile".into()),
            b'\n' => lines.push(Vec::new()),
            _ => lines.last_mut().unwrap().push(c),
        }
        i += 1;
    }
    let mut entries = Vec::new();
    for line in lines {
        // Only allowed (ASCII) bytes are left.
        let line = String::from_utf8(line).map_err(|_| "not ASCII")?;
        let tokens: Vec<&str> = line.split([' ', '\t']).filter(|t| !t.is_empty()).collect();
        if tokens.is_empty() {
            continue;
        }
        let end = tokens.iter().position(|t| t.ends_with(':')).ok_or("a depfile line without a rule")?;
        let mut rules: Vec<String> = Vec::new();
        for (k, t) in tokens[..=end].iter().enumerate() {
            let t = if k == end { &t[..t.len() - 1] } else { t };
            if t.is_empty() || !colons_ok(t) {
                return Err(format!("{t}: a rule this does not read"));
            }
            rules.push(t.to_string());
        }
        let mut paths = Vec::new();
        for t in &tokens[end + 1..] {
            if !colons_ok(t) {
                return Err(format!("{t}: a path this does not read"));
            }
            paths.push(t.to_string());
        }
        entries.push((rules, paths));
    }
    Ok(entries)
}

/// A colon only after a drive letter at the start, followed by a separator.
fn colons_ok(t: &str) -> bool {
    let b = t.as_bytes();
    match t.matches(':').count() {
        0 => true,
        1 => b.len() > 2 && b[1] == b':' && b[0].is_ascii_alphabetic() && (b[2] == b'\\' || b[2] == b'/'),
        _ => false,
    }
}

fn is_absolute(p: &str) -> bool {
    let b = p.as_bytes();
    b.len() > 2 && b[0].is_ascii_alphabetic() && b[1] == b':' && (b[2] == b'\\' || b[2] == b'/')
}

/// An absolute directory with forward slashes, no `.` or `..` or empty components,
/// no trailing slash, of the characters a depfile path may have here.
fn is_plain_dir(d: &str) -> bool {
    is_absolute(d)
        && !d.contains('\\')
        && d.bytes().all(|c| c.is_ascii_alphanumeric() || b"/._-+=,@()[]{}:".contains(&c))
        && colons_ok(d)
        && d[3..].split('/').all(|c| !c.is_empty() && c != "." && c != "..")
}

/// `p` with forward slashes, `.` and `..` resolved.
fn collapse(p: &str) -> Result<String, String> {
    let p = p.replace('\\', "/");
    let (drive, rest) = p.split_at(2);
    let mut parts: Vec<&str> = Vec::new();
    for c in rest[1..].split('/') {
        match c {
            "" => return Err(format!("{p}: an empty path component")),
            "." => {}
            ".." => {
                parts.pop().ok_or_else(|| format!("{p}: .. above the root"))?;
            }
            c => parts.push(c),
        }
    }
    Ok(format!("{drive}/{}", parts.join("/")))
}

/// `p` relative to `base` when it is `base` or under it (ASCII case ignored).
fn relative_to(p: &str, base: &str) -> String {
    if p.eq_ignore_ascii_case(base) {
        return ".".into();
    }
    if p.len() > base.len() + 1 && p.as_bytes()[base.len()] == b'/' && p[..base.len()].eq_ignore_ascii_case(base) {
        return p[base.len() + 1..].to_string();
    }
    p.to_string()
}

fn under_or_equal(p: &str, base: &str) -> bool {
    relative_to(p, base) != p
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(text: &str) -> Result<String, String> {
        transform_depfile(text.as_bytes(), "C:/s/llvm", "C:/b", "C:/b/include/IR").map(|v| String::from_utf8(v).unwrap())
    }

    #[test]
    fn a_tablegen_depfile_is_sorted_made_absolute_and_relative_to_the_build_tree() {
        assert_eq!(
            t("Attributes.inc: C:\\s\\llvm\\include\\IR\\Attributes.td C:\\s\\llvm\\include\\Target.td\n").unwrap(),
            "include/IR/Attributes.inc: \\\r\n  C:/s/llvm/include/IR/Attributes.td \\\r\n  C:/s/llvm/include/Target.td\r\n"
        );
        assert_eq!(t("Defs.0.cpp:\n").unwrap(), "include/IR/Defs.0.cpp:\r\n");
        assert_eq!(t("").unwrap(), "");
    }

    #[test]
    fn the_sort_is_of_the_paths_as_written() {
        // Observed of cmake.exe: `/` sorts before `\`, and `G` before `\`, so the order
        // is not that of the paths it writes.
        assert_eq!(
            t("a.inc: C:\\x\\X86\\a.td C:\\x\\X86Gen.td C:/x/X86/b.td C:/x/X86Gen/c.td\n").unwrap(),
            "include/IR/a.inc: \\\r\n  C:/x/X86/b.td \\\r\n  C:/x/X86Gen/c.td \\\r\n  C:/x/X86Gen.td \\\r\n  C:/x/X86/a.td\r\n"
        );
        // Relative paths as written, so `..\` before `C:` and plain names after; `C:\aaa`
        // before `C:\b`.
        assert_eq!(
            t("o.inc: C:\\s\\llvm\\b.td C:\\b\\gen\\z.td rel.td ..\\up.td C:\\s\\llvm\\a.td C:\\s\\llvm\\a.td C:\\zzz\\q.td C:\\aaa\\q.td\n")
                .unwrap(),
            "include/IR/o.inc: \\\r\n  include/up.td \\\r\n  C:/aaa/q.td \\\r\n  gen/z.td \\\r\n  C:/s/llvm/a.td \\\r\n  C:/s/llvm/b.td \\\r\n  C:/zzz/q.td \\\r\n  include/IR/rel.td\r\n"
        );
        // Duplicates are removed before the paths are made absolute.
        assert_eq!(t("a: x.td ./x.td\n").unwrap(), "include/IR/a: \\\r\n  include/IR/x.td \\\r\n  include/IR/x.td\r\n");
    }

    #[test]
    fn rules_continuations_line_ends_and_case() {
        assert_eq!(t("a.inc b.inc: x.td\n").unwrap(), "include/IR/a.inc \\\r\n  include/IR/b.inc: \\\r\n  include/IR/x.td\r\n");
        assert_eq!(t("a: x\nb: y\n").unwrap(), "include/IR/a: \\\r\n  include/IR/x\r\ninclude/IR/b: \\\r\n  include/IR/y\r\n");
        assert_eq!(t("a: x \\\r\n  y\r\n").unwrap(), "include/IR/a: \\\r\n  include/IR/x \\\r\n  include/IR/y\r\n");
        assert_eq!(t("a:\tx\t y").unwrap(), "include/IR/a: \\\r\n  include/IR/x \\\r\n  include/IR/y\r\n");
        assert_eq!(t("a: c:/B/q C:/b c:/lower/x\n").unwrap(), "include/IR/a: \\\r\n  . \\\r\n  q \\\r\n  c:/lower/x\r\n");
        assert_eq!(t("C:\\b\\include\\abs.inc: x\n").unwrap(), "include/abs.inc: \\\r\n  include/IR/x\r\n");
    }

    #[test]
    fn what_cmake_might_read_differently_is_refused() {
        for bad in [
            "a: x\\ y\n", "a: x\\\\y\n", "a: C\\:/x\n", "a: x$$y\n", "a: x#y\n", "a: x~1\n", "a: x\ry\n", "x y\n", "a : x\n",
            "a: x:y\n", "a: /root\n", "a: C:/x//y\n", "a: ../../../../x\n", "a: x\\", "a: \"x\"\n", "a: x%y\n", "a: é\n",
        ] {
            assert!(t(bad).is_err(), "{bad:?} was accepted: {:?}", t(bad));
        }
        assert!(transform_depfile(b"a: x\n", "C:/s", "C:/s/build", "C:/s/build").is_err(), "a build tree in the sources");
        assert!(transform_depfile(b"a: x\n", "C:/s/", "C:/b", "C:/b").is_err());
        assert!(transform_depfile(b"a: x\n", "C:/s", "C:\\b", "C:/b").is_err());
        assert!(transform_depfile(b"a: x\n", "C:/s", "C:/b/../c", "C:/b").is_err());
    }

    #[test]
    fn the_three_commands_are_read_in_their_forms_only() {
        let v = |s: &str| s.split(' ').map(String::from).collect::<Vec<_>>();
        assert_eq!(
            parse(&v("cmake.exe -E copy_if_different C:/a/x.inc C:/b/x.h")),
            Some(Op::Copy { src: "C:/a/x.inc".into(), dst: "C:/b/x.h".into(), if_different: true })
        );
        assert_eq!(parse(&v("cmake.exe -E copy C:/a/x C:/b/./y")), Some(Op::Copy { src: "C:/a/x".into(), dst: "C:/b/./y".into(), if_different: false }));
        assert!(matches!(parse(&v("cmake.exe -E cmake_transform_depfile Ninja gccdepfile a b c d e f")), Some(Op::Depfile { .. })));
        for other in [
            "cmake.exe -E copy a b c",
            "cmake.exe -E copy -t dir a",
            "cmake.exe -E copy_directory a b",
            "cmake.exe -E cmake_transform_depfile Ninja msbuild a b c d e f",
            "cmake.exe -E cmake_transform_depfile Xcode gccdepfile a b c d e f",
            "cmake.exe -E vs_link_exe --intdir=x -- link.exe",
            "cmake.exe -P x.cmake",
        ] {
            assert_eq!(parse(&v(other)), None, "{other}");
        }
    }

    /// A folder of its own under the system's temporary folder, removed at the end.
    struct Scratch(PathBuf);
    impl Scratch {
        fn new(name: &str) -> Scratch {
            let p = std::env::temp_dir().join(format!("bz-cmake-test-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&p);
            fs::create_dir_all(&p).unwrap();
            Scratch(p)
        }
        fn write(&self, name: &str, bytes: &[u8]) -> PathBuf {
            let p = self.0.join(name);
            fs::write(&p, bytes).unwrap();
            p
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) {
            for e in walk(&self.0) {
                set_readonly(&e, false);
            }
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    fn walk(d: &Path) -> Vec<PathBuf> {
        let mut v = Vec::new();
        for e in fs::read_dir(d).into_iter().flatten().flatten() {
            let p = e.path();
            if p.is_dir() {
                v.extend(walk(&p));
            } else {
                v.push(p);
            }
        }
        v
    }
    fn set_readonly(p: &Path, ro: bool) {
        let mut perm = fs::metadata(p).unwrap().permissions();
        #[allow(clippy::permissions_set_readonly_false)]
        perm.set_readonly(ro);
        fs::set_permissions(p, perm).unwrap();
    }
    fn readonly(p: &Path) -> bool {
        fs::metadata(p).unwrap().permissions().readonly()
    }
    fn mtime(p: &Path) -> std::time::SystemTime {
        fs::metadata(p).unwrap().modified().unwrap()
    }
    fn old(p: &Path) {
        let f = fs::OpenOptions::new().write(true).open(p).unwrap();
        f.set_modified(std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_000_000_000)).unwrap();
    }

    #[test]
    fn copy_if_different_leaves_the_same_bytes_alone_and_replaces_others() {
        let s = Scratch::new("cid");
        let src = s.write("s", b"A");
        let dst = s.write("d", b"A");
        old(&dst);
        let before = mtime(&dst);
        copy(&src, &dst, true).unwrap();
        assert_eq!(mtime(&dst), before, "unchanged");
        // The same bytes, read-only: left read-only.
        set_readonly(&dst, true);
        copy(&src, &dst, true).unwrap();
        assert!(readonly(&dst) && mtime(&dst) == before);
        // Different bytes, read-only target: replaced, no longer read-only, new time.
        fs::write(&src, b"B").unwrap();
        copy(&src, &dst, true).unwrap();
        assert_eq!(fs::read(&dst).unwrap(), b"B");
        assert!(!readonly(&dst) && mtime(&dst) > before);
        // Into a directory, which gets the source's name.
        let dir = s.0.join("dir");
        fs::create_dir(&dir).unwrap();
        copy(&src, &dir, true).unwrap();
        assert_eq!(fs::read(dir.join("s")).unwrap(), b"B");
        // Missing parents are made.
        copy(&src, &s.0.join("n/e/w"), true).unwrap();
        assert_eq!(fs::read(s.0.join("n/e/w")).unwrap(), b"B");
    }

    #[test]
    fn copy_always_writes_a_new_file_read_only_as_the_source() {
        let s = Scratch::new("copy");
        let src = s.write("s", b"A");
        let dst = s.write("d", b"A");
        let link = s.0.join("h");
        fs::hard_link(&dst, &link).unwrap();
        old(&dst);
        let before = mtime(&dst);
        fs::write(&src, b"NEW").unwrap();
        set_readonly(&src, true);
        copy(&src, &dst, false).unwrap();
        assert_eq!(fs::read(&dst).unwrap(), b"NEW");
        assert_eq!(fs::read(&link).unwrap(), b"A", "a new file, as cmake.exe makes");
        assert!(readonly(&dst), "read-only as the source");
        assert!(mtime(&dst) > before);
        // The same bytes are written again.
        set_readonly(&dst, false);
        old(&dst);
        copy(&src, &dst, false).unwrap();
        assert!(mtime(&dst) > before);
        // A path with /./ in it.
        let dotted = format!("{}/./e", s.0.display()).replace('\\', "/");
        copy(&src, Path::new(&dotted), false).unwrap();
        assert_eq!(fs::read(s.0.join("e")).unwrap(), b"NEW");
    }

    #[test]
    fn a_copy_that_is_not_plain_is_refused_before_writing() {
        let s = Scratch::new("odd");
        let src = s.write("s", b"A");
        assert!(copy(&s.0.join("missing"), &s.0.join("d"), false).is_err());
        assert!(!s.0.join("d").exists());
        assert!(copy(&src, &src, false).is_err(), "onto itself");
        let dir = s.0.join("dir");
        fs::create_dir_all(dir.join("s")).unwrap();
        assert!(copy(&src, &dir, true).is_err(), "the target in the directory is a directory");
        assert!(copy(&dir, &s.0.join("d"), false).is_err(), "a directory as the source");
    }

    /// For a comparison with the real cmake.exe, driven from outside:
    /// `BUILDOZER_TEST_CMAKE_OPS=<in.json>;<out.json>`, where in.json is a list of
    /// `{"argv": [...], "cwd": "..."}` (cmake.exe's argv). Each is run with [`run`]
    /// in order; out.json gets `"ok"`, `"not done here"` or the reason, per entry.
    #[test]
    fn run_the_commands_of_a_file_when_asked() {
        let Ok(spec) = std::env::var("BUILDOZER_TEST_CMAKE_OPS") else { return };
        let (input, output) = spec.split_once(';').expect("<in.json>;<out.json>");
        #[derive(serde::Deserialize)]
        struct Entry {
            argv: Vec<String>,
            cwd: String,
        }
        let entries: Vec<Entry> = serde_json::from_slice(&fs::read(input).unwrap()).unwrap();
        let results: Vec<String> = entries
            .iter()
            .map(|e| match parse(&e.argv) {
                None => "not done here".to_string(),
                Some(op) => match run(&op, Path::new(&e.cwd)) {
                    Ok(()) => "ok".to_string(),
                    Err(why) => why,
                },
            })
            .collect();
        fs::write(output, serde_json::to_vec(&results).unwrap()).unwrap();
    }

    #[test]
    fn the_depfile_command_writes_its_output_and_refuses_a_missing_input() {
        let s = Scratch::new("dep");
        let b = s.0.to_string_lossy().replace('\\', "/");
        let input = s.write("in.d", b"x.inc: C:\\elsewhere\\x.td\n");
        let op = |input: &Path| Op::Depfile {
            home_src: "C:/elsewhere".into(),
            start_src: "C:/elsewhere".into(),
            home_bin: b.clone(),
            start_bin: format!("{b}/sub"),
            input: input.to_string_lossy().into_owned(),
            output: format!("{b}/out/d/x.d"),
        };
        run(&op(&input), &s.0).unwrap();
        assert_eq!(fs::read(s.0.join("out/d/x.d")).unwrap(), b"sub/x.inc: \\\r\n  C:/elsewhere/x.td\r\n");
        assert!(run(&op(&s.0.join("nope.d")), &s.0).is_err());
    }
}
