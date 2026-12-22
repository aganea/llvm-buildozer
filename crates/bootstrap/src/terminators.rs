//! The destructors a job registered with `atexit`, run when `main` returns, as
//! `exit` would have run them.
//!
//! **`llvm-readobj` shows why.** Without this module, a warm `llvm-readobj` loses the
//! tail of its output — all 376 bytes of a small dump, the last 9715 bytes of a 13 MB
//! one — while every other `outs()` user matches cold byte for byte. It writes
//! through `fouts()`, a function-local `formatted_raw_ostream` with a buffer of its
//! own in front of `outs()`. `~InitLLVM` flushes `outs()` and `errs()`, not that;
//! what flushes it cold is its destructor, which the C++ runtime registered with
//! `atexit` the first time `fouts()` ran — during the job — and which `exit` runs
//! after `main` returns. A warm `main` returns to the serve loop instead of to
//! `exit`, and the reset then puts the CRT's table back as it was before the job,
//! so the destructor would never run and the buffer would be thrown away.
//!
//! So after `main` returns, the entries the job added to the static UCRT's
//! `__acrt_atexit_table` are run here, newest first, as `_execute_onexit_table`
//! runs them (and re-reading the table each time, for a destructor that registers
//! another). Entries registered before the snapshot — the worker's own static
//! objects — are left alone: they belong to the worker, not to any job.
//!
//! # Finding the table
//!
//! It is `{_first, _last, _end}`, three pointers each encoded with the image's
//! `__security_cookie` (`__crt_fast_encode_pointer`, vcruntime
//! `internal_shared.h`: rotate left by `cookie % 64`, then xor the cookie). The
//! cookie's address is in the load-config directory. The table is the one triple in
//! the image's writable sections that decodes to `first <= last <= end` over
//! readable memory in which every entry decodes to an address in the image's own
//! code — before `main`, it already holds the destructors of the image's global
//! objects, so it is not empty and the signature is unambiguous. (An EXE with the
//! static UCRT registers with this table: vcruntime's `_onexit` hands off to
//! `_crt_atexit` whenever its module-local table is the `-1` sentinel, which is how
//! `__scrt_initialize_onexit_tables` leaves it for an EXE.)

use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use crate::image;

/// `IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG`, and the offset of `SecurityCookie` (a VA) in
/// `IMAGE_LOAD_CONFIG_DIRECTORY64`.
const DIR_LOAD_CONFIG: usize = 10;
const LOAD_CONFIG_SECURITY_COOKIE: usize = 0x58;
const SCN_MEM_EXECUTE: u32 = 0x2000_0000;

/// Address of `__acrt_atexit_table`, 0 when not found.
static TABLE: AtomicUsize = AtomicUsize::new(0);
static COOKIE: AtomicU64 = AtomicU64::new(0);
/// Entries in the table when the job started.
static START: AtomicUsize = AtomicUsize::new(0);

fn decode(v: u64, cookie: u64) -> u64 {
    (v ^ cookie).rotate_right((cookie % 64) as u32)
}

fn encode(v: u64, cookie: u64) -> u64 {
    v.rotate_left((cookie % 64) as u32) ^ cookie
}

/// Find the table. Called once, before the snapshot.
pub fn install() -> Result<(), String> {
    let base = image::base();
    let nt = unsafe { image::nt_headers(base) }.ok_or("the image headers could not be read")?;
    let (rva, size) = unsafe { image::data_directory(nt, DIR_LOAD_CONFIG) };
    if rva == 0 || (size as usize) < LOAD_CONFIG_SECURITY_COOKIE + 8 {
        return Err("the image has no load-config directory with a security cookie".into());
    }
    let cookie_va = unsafe { image::read_u64(base.add(rva as usize + LOAD_CONFIG_SECURITY_COOKIE)) } as usize;
    if cookie_va == 0 || !crate::mainargs::readable(cookie_va, 8) {
        return Err("the security cookie's address is not readable".into());
    }
    let cookie = unsafe { image::read_u64(cookie_va as *const u8) };

    let mut code: Vec<(u64, u64)> = Vec::new();
    unsafe {
        image::for_each_section(base, nt, |s| {
            if s.characteristics & SCN_MEM_EXECUTE != 0 {
                code.push((s.addr as u64, s.addr as u64 + s.size as u64));
            }
        })
    };
    let writable = crate::stdio::writable_ranges();
    let in_code = |p: u64| code.iter().any(|&(a, b)| p >= a && p < b);
    let null = encode(0, cookie);

    let mut found = Vec::new();
    for (start, end) in writable {
        let mut a = (start + 7) & !7;
        while a + 24 <= end {
            let q = |i: usize| unsafe { image::read_u64((a + i * 8) as *const u8) };
            let (first, last, cap) = (decode(q(0), cookie), decode(q(1), cookie), decode(q(2), cookie));
            let plausible = first != 0
                && first % 8 == 0
                && first < last
                && last <= cap
                && (cap - first) / 8 <= 1 << 20
                && crate::mainargs::readable(first as usize, (last - first) as usize);
            if plausible {
                let entries = (last - first) / 8;
                let all_code = (0..entries).all(|i| {
                    let e = unsafe { image::read_u64((first + i * 8) as *const u8) };
                    e == null || in_code(decode(e, cookie))
                });
                if all_code {
                    found.push(a);
                }
            }
            a += 8;
        }
    }
    match found.len() {
        1 => {
            TABLE.store(found[0], Ordering::SeqCst);
            COOKIE.store(cookie, Ordering::SeqCst);
            Ok(())
        }
        0 => Err("the CRT's atexit table was not found".into()),
        n => Err(format!("{n} candidates for the CRT's atexit table")),
    }
}

/// `(first, last)` of the table, decoded.
fn bounds() -> Option<(u64, u64)> {
    let t = TABLE.load(Ordering::SeqCst);
    if t == 0 {
        return None;
    }
    let cookie = COOKIE.load(Ordering::SeqCst);
    let q = |i: usize| unsafe { image::read_u64((t + i * 8) as *const u8) };
    Some((decode(q(0), cookie), decode(q(1), cookie)))
}

/// Remember how many entries there are before the job.
pub fn begin() {
    if let Some((first, last)) = bounds() {
        START.store(((last - first) / 8) as usize, Ordering::SeqCst);
    }
}

/// Run the entries the job added, newest first. Returns how many ran.
pub fn run() -> u32 {
    let cookie = COOKIE.load(Ordering::SeqCst);
    let null = encode(0, cookie);
    let start = START.load(Ordering::SeqCst) as u64;
    let mut ran = 0;
    loop {
        let Some((first, last)) = bounds() else { return ran };
        if first == 0 || last < first {
            return ran;
        }
        let count = (last - first) / 8;
        // The newest entry the job added that has not run yet.
        let mut next = None;
        let mut i = count;
        while i > start {
            i -= 1;
            let slot = (first + i * 8) as *mut u64;
            if unsafe { *slot } != null {
                next = Some(slot);
                break;
            }
        }
        let Some(slot) = next else { return ran };
        let f = decode(unsafe { *slot }, cookie);
        unsafe { *slot = null };
        let f: unsafe extern "C" fn() = unsafe { core::mem::transmute(f as usize) };
        unsafe { f() };
        ran += 1;
    }
}

/// Whether the table was found.
pub fn found() -> bool {
    TABLE.load(Ordering::SeqCst) != 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encoding_round_trips_and_matches_the_crt_formula() {
        for cookie in [0x2B99_2DDF_A232u64, 0xFFFF_FFFF_FFFF_FFC0, 7, 63, 64] {
            for p in [0u64, 0x7FF6_1234_5678, u64::MAX] {
                assert_eq!(decode(encode(p, cookie), cookie), p);
            }
            // vcruntime: decode = rotr(p ^ cookie, cookie % 64).
            let e = 0x1234_5678_9ABC_DEF0u64;
            assert_eq!(decode(e, cookie), (e ^ cookie).rotate_right((cookie % 64) as u32));
        }
    }
}
