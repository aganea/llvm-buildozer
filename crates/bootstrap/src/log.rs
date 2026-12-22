//! Diagnostics for code that runs before the host process is fully alive.
//!
//! The bootstrap's first work happens in `DllMain`, under the loader lock, in a
//! process whose own statically linked CRT has **not** run its initializers yet.
//! So this deliberately avoids everything convenient: no allocation, no
//! `core::fmt`, no `std::io`. A fixed stack buffer is filled by hand and handed to
//! one `WriteFile` on the inherited stderr handle, which `CreateProcess` sets up
//! before the first instruction of the image executes.
//!
//! Every line is prefixed so it is separable from the tool's own diagnostics on a
//! shared stderr, and each `Line` is written in a single call so concurrent
//! writers cannot interleave mid-message.

use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::Storage::FileSystem::WriteFile;

const PREFIX: &str = "[buildozer] ";
const CAP: usize = 4096;

/// A single log line, built in place and written on `Drop`.
///
/// Overflow truncates rather than panicking: a diagnostic that aborts the process
/// it is diagnosing is worse than a clipped one.
pub struct Line {
    buf: [u8; CAP],
    len: usize,
}

impl Line {
    pub fn new() -> Self {
        let mut l = Line { buf: [0; CAP], len: 0 };
        l.str(PREFIX);
        l
    }

    pub fn str(&mut self, s: &str) -> &mut Self {
        self.bytes(s.as_bytes())
    }

    /// Raw bytes, with anything unprintable rendered as `.`.
    ///
    /// Tool arguments are `char*` of unknown encoding, and a stray control byte in
    /// the log would corrupt the surrounding terminal rather than inform anyone.
    ///
    /// Note this applies to *message* text too, so keep literals in this crate
    /// ASCII: a UTF-8 em-dash arrives here as three bytes and prints as `...`.
    pub fn bytes(&mut self, b: &[u8]) -> &mut Self {
        for &c in b {
            if self.len >= CAP {
                break;
            }
            self.buf[self.len] = match c {
                0x20..=0x7E => c,
                _ => b'.',
            };
            self.len += 1;
        }
        self
    }

    /// A NUL-terminated C string, as the tool's `argv` holds them.
    ///
    /// `max` bounds how far this will walk: the pointer comes from the target
    /// process and a missing terminator must not become an unbounded read.
    pub unsafe fn cstr(&mut self, p: *const u8, max: usize) -> &mut Self {
        if p.is_null() {
            return self.str("(null)");
        }
        let mut n = 0;
        while n < max && unsafe { *p.add(n) } != 0 {
            n += 1;
        }
        self.bytes(unsafe { core::slice::from_raw_parts(p, n) })
    }

    /// One byte as exactly two uppercase hex digits, no prefix.
    ///
    /// Byte runs are printed this way so a dump here is directly comparable with the
    /// contiguous hex the host prints for the same bytes — `0x4` vs `04` in a
    /// fourteen-byte comparison is the difference between spotting the mismatch and
    /// counting on your fingers.
    pub fn byte(&mut self, v: u8) -> &mut Self {
        let d = b"0123456789ABCDEF";
        self.bytes(&[d[(v >> 4) as usize], d[(v & 0xF) as usize]])
    }

    pub fn hex(&mut self, mut v: u64) -> &mut Self {
        self.str("0x");
        let mut digits = [0u8; 16];
        let mut n = 0;
        loop {
            digits[n] = b"0123456789ABCDEF"[(v & 0xF) as usize];
            v >>= 4;
            n += 1;
            if v == 0 {
                break;
            }
        }
        while n > 0 {
            n -= 1;
            self.bytes(&[digits[n]]);
        }
        self
    }

    pub fn dec(&mut self, v: i64) -> &mut Self {
        if v < 0 {
            self.str("-");
        }
        let mut m = v.unsigned_abs();
        let mut digits = [0u8; 20];
        let mut n = 0;
        loop {
            digits[n] = b'0' + (m % 10) as u8;
            m /= 10;
            n += 1;
            if m == 0 {
                break;
            }
        }
        while n > 0 {
            n -= 1;
            self.bytes(&[digits[n]]);
        }
        self
    }

    /// Write the line out. Called by `Drop`, so this is only for an early flush.
    pub fn end(&mut self) {
        if self.len == 0 {
            return;
        }
        // Directly, not via `bytes`, which would sanitize these into dots.
        for &c in b"\r\n" {
            if self.len < CAP {
                self.buf[self.len] = c;
                self.len += 1;
            }
        }
        unsafe {
            // The worker's own stderr, not whatever a streamed job has made the PEB say:
            // a line logged during a job must not land in that job's output.
            let h: HANDLE = crate::stdio::log_handle();
            let mut written = 0u32;
            // A worker with no stderr (INVALID_HANDLE_VALUE / null) simply loses the
            // line; WriteFile fails and there is nothing useful to do about it here.
            WriteFile(h, self.buf.as_ptr(), self.len as u32, &mut written, core::ptr::null_mut());
        }
        self.len = 0;
    }
}

impl Drop for Line {
    fn drop(&mut self) {
        self.end();
    }
}

/// `log!(s "text", hex addr, dec count)` — one line, one write.
///
/// A macro only so the call sites read like the message they emit; it expands to
/// plain method calls on a stack buffer. Reached crate-wide via `#[macro_use]`, so
/// no import is needed at the call site; build a [`Line`] by hand instead when a
/// message needs a loop.
macro_rules! log {
    ($($kind:ident $arg:expr),+ $(,)?) => {{
        let mut l = $crate::log::Line::new();
        $( log_one!(l, $kind $arg); )+
        drop(l);
    }};
}

macro_rules! log_one {
    ($l:ident, s $arg:expr)   => { $l.str($arg); };
    ($l:ident, hex $arg:expr) => { $l.hex($arg as u64); };
    ($l:ident, dec $arg:expr) => { $l.dec($arg as i64); };
}
