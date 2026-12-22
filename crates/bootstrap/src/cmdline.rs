//! Answering "what was I launched with?" per job, for a driver whose `main` asks.
//!
//! The worker calls the image's `main` once per job — see [`crate`]. Calling
//! `main(argc, argv)` per job is not enough on its own, because on Windows
//! `InitLLVM` **ignores the argv it is given**: it re-reads the process command line
//! with `GetCommandLineW`, tokenizes it, and replaces `Argv`
//! ([`Process.inc`], `windows::GetCommandLineArguments`). Left alone, every job would
//! run the worker's launch line, and answer `unknown argument ignored:
//! '--buildozer-serve'` and `no input files`.
//!
//! `GetCommandLineW` is a real KERNEL32 import of the image, so it can be answered
//! per job like `GetModuleFileNameW` is in [`crate::identity`]. Between jobs the
//! worker tells the truth.
//!
//! # The line is built the way the cold process's was
//!
//! A job that comes without the client's own command line is usually from
//! `buildozer run`, whose cold run is launched with `std::process::Command`, and the
//! warm job must read the line that cold run would have read. So [`build`] is Rust's
//! own quoting rule, restated: the program name always quoted and never escaped, an
//! argument quoted only when it is empty or holds a space or a tab, `2n+1` backslashes
//! before an embedded quote and `2n` before a closing one. Anything else LLVM does to
//! a command line — wildcard expansion, rewriting `argv[0]` to the image's own
//! filename — then happens to this line exactly as it would have cold, because it is
//! the same code reading the same text.
//!
//! [`Process.inc`]: ../../llvm-project/llvm/lib/Support/Windows/Process.inc

use core::ffi::c_void;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

type GetCommandLineWFn = unsafe extern "system" fn() -> *const u16;

static REAL: AtomicUsize = AtomicUsize::new(0);

/// Whether to answer with [`LINE`] rather than the truth.
static ACTIVE: AtomicBool = AtomicBool::new(false);

/// The current job's command line, NUL-terminated UTF-16.
///
/// Written only between jobs, by the serve thread, while no tool code is running;
/// read during a job from whatever thread asks. Same discipline as
/// [`crate::identity`]'s path, and the same reason no lock is needed to read it.
struct Slot(core::cell::UnsafeCell<Vec<u16>>);
unsafe impl Sync for Slot {}
static LINE: Slot = Slot(core::cell::UnsafeCell::new(Vec::new()));

/// Redirect the image's `GetCommandLineW`. Returns whether the hook is in place.
///
/// Unlike most hooks here this one is not optional: without it
/// every job runs the launch line, so the caller treats `false` as fatal.
pub fn install() -> bool {
    match unsafe { crate::iat::hook(b"GetCommandLineW", get_command_line_hook as *const c_void) } {
        Some(real) => {
            REAL.store(real as usize, Ordering::SeqCst);
            true
        }
        None => false,
    }
}

/// Answer as though the process had been launched with `argv`, until [`clear`].
pub fn set(argv: &[String]) {
    let line = build(argv);
    // SAFETY: the serve thread is the only writer and calls this between jobs, so no
    // reader can be running. See [`Slot`].
    unsafe { *LINE.0.get() = line };
    ACTIVE.store(true, Ordering::SeqCst);
}

/// Answer with `line` exactly as given, until [`clear`]: the command line the client
/// would have passed to `CreateProcess`, which LLVM then tokenizes as it would cold.
pub fn set_raw(line: &str) {
    let mut wide: Vec<u16> = line.encode_utf16().collect();
    wide.push(0);
    // SAFETY: as for [`set`].
    unsafe { *LINE.0.get() = wide };
    ACTIVE.store(true, Ordering::SeqCst);
}

/// Go back to telling the truth. Called after every job.
pub fn clear() {
    ACTIVE.store(false, Ordering::SeqCst);
}

/// `argv` as one NUL-terminated command line, quoted as `std::process::Command`
/// quotes it — see the module docs for why that rule and no other.
pub fn build(argv: &[String]) -> Vec<u16> {
    let mut line: Vec<u16> = Vec::new();
    for (i, arg) in argv.iter().enumerate() {
        if i == 0 {
            // Always quoted, never escaped: a path cannot contain a quote, and a
            // command name is tokenized without backslash escaping.
            line.push(b'"' as u16);
            line.extend(arg.encode_utf16());
            line.push(b'"' as u16);
        } else {
            line.push(b' ' as u16);
            append_arg(&mut line, arg);
        }
    }
    line.push(0);
    line
}

fn append_arg(line: &mut Vec<u16>, arg: &str) {
    let quote = arg.is_empty() || arg.bytes().any(|c| c == b' ' || c == b'\t');
    if quote {
        line.push(b'"' as u16);
    }
    let mut backslashes = 0usize;
    for unit in arg.encode_utf16() {
        if unit == b'\\' as u16 {
            backslashes += 1;
        } else {
            if unit == b'"' as u16 {
                // n more, for 2n+1 in all: the quote is a character, not a delimiter.
                line.extend(core::iter::repeat_n(b'\\' as u16, backslashes + 1));
            }
            backslashes = 0;
        }
        line.push(unit);
    }
    if quote {
        // n more, for 2n in all: the closing quote must stay a delimiter.
        line.extend(core::iter::repeat_n(b'\\' as u16, backslashes));
        line.push(b'"' as u16);
    }
}

/// Stand-in for the image's `GetCommandLineW`.
///
/// # Safety
///
/// Installed by [`install`] in place of `GetCommandLineW`, with its exact signature.
unsafe extern "system" fn get_command_line_hook() -> *const u16 {
    if ACTIVE.load(Ordering::Relaxed) {
        // SAFETY: written only between jobs; this runs during one. See [`Slot`].
        return unsafe { (*LINE.0.get()).as_ptr() };
    }
    let real = REAL.load(Ordering::Relaxed);
    if real == 0 {
        return core::ptr::null();
    }
    let f: GetCommandLineWFn = unsafe { core::mem::transmute(real) };
    unsafe { f() }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn line(argv: &[&str]) -> String {
        let argv: Vec<String> = argv.iter().map(|s| s.to_string()).collect();
        let units = build(&argv);
        assert_eq!(units.last(), Some(&0), "the API returns a NUL-terminated string");
        String::from_utf16(&units[..units.len() - 1]).unwrap()
    }

    #[test]
    fn the_program_is_always_quoted_and_plain_arguments_are_not() {
        assert_eq!(
            line(&[r"C:\t\bin\clang-cl.exe", "/c", r"a\b.cpp", r"/Fo..\out\"]),
            r#""C:\t\bin\clang-cl.exe" /c a\b.cpp /Fo..\out\"#
        );
    }

    #[test]
    fn an_argument_is_quoted_only_for_a_space_a_tab_or_being_empty() {
        assert_eq!(line(&["x", "a b", "", "c\td"]), "\"x\" \"a b\" \"\" \"c\td\"");
    }

    #[test]
    fn backslashes_double_only_where_a_quote_would_otherwise_swallow_them() {
        // An embedded quote: 2n+1 backslashes, quoted or not.
        assert_eq!(line(&["x", r#"/DA="b""#]), r#""x" /DA=\"b\""#);
        assert_eq!(line(&["x", r#"a\"b"#]), r#""x" a\\\"b"#);
        // A closing quote: 2n, or the path's last separator would escape it.
        assert_eq!(line(&["x", r"C:\my dir\"]), r#""x" "C:\my dir\\""#);
        // And nowhere else.
        assert_eq!(line(&["x", r"C:\my dir\f"]), r#""x" "C:\my dir\f""#);
    }
}
