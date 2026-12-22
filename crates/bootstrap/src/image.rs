//! Reading the *mapped* main image's own PE headers.
//!
//! Two consumers need the same few fields and must not disagree about them:
//! [`crate::iat`] wants the import directory, and [`crate::snapshot`] wants the
//! section table and the TLS directory. The reading itself lives in
//! `buildozer_common::image`, shared with the hook `buildozer ninja` loads into
//! `ninja.exe`; this module adds the bootstrap's log line when the headers cannot be
//! trusted.
//!
//! Everything here is allocation-free and formatting-free, because
//! [`crate::iat::hook`] is called from `DllMain` under the loader lock. See the
//! crate docs for why that constraint is about *when*, not *what*.

pub use buildozer_common::image::{base, data_directory, for_each_section, read_u32, read_u64, DIR_TLS};

/// Validate enough of the headers to trust the offsets that follow; logs why not.
///
/// # Safety
///
/// `base` must be a mapped PE image's base address.
pub unsafe fn nt_headers(base: *const u8) -> Option<*const u8> {
    match unsafe { buildozer_common::image::nt_headers(base) } {
        Ok(nt) => Some(nt),
        Err(why) => {
            log!(s why);
            None
        }
    }
}
