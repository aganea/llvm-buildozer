//! Locate `main` in a shipped image, using only what the image already contains —
//! no PDB, no export table — so that a warm worker can patch it.
//!
//! The walk starts at the PE entry point and follows the MSVC C runtime's startup
//! code to its one call of `main(argc, argv, envp)` — see [`crate::image::entry`]. It needs
//! nothing but `.pdata` and the runtime's own fixed code, so it works on any x64
//! executable linked with that runtime, the llvm-driver or a plain tool alike, and
//! takes well under a second. The same walk then finds the runtime's `exit`, which a
//! worker hooks to survive a job that calls it.
//!
//! The result is cached beside the image, or in the temporary folder when the image's
//! folder cannot be written, keyed and validated by the image's hash ([`resolve`]).

use crate::image::pe::Image;
use anyhow::{bail, Context, Result};
use std::path::{Path, PathBuf};

/// What [`Dispatch::method`] says for an entry this analysis produced. An entry
/// that says anything else, or nothing, was produced some other way and is not
/// served.
const METHOD: &str = "entry";

/// A resolved `main`, cacheable per image.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct Dispatch {
    /// BLAKE3 of the image the RVA was resolved from. A cached entry is only
    /// valid for the exact bytes it came from.
    pub image_hash: String,
    /// Which analysis produced this entry; only [`METHOD`] is served.
    #[serde(default)]
    pub method: Option<String>,
    /// Preferred load address from the headers. Only for reporting — ASLR moves the
    /// real mapping, so a worker must add its *observed* base to `rva`.
    pub preferred_base: u64,
    /// RVA of `main`.
    pub rva: u32,
    /// Extent of that function, for sanity checks at injection time.
    pub end_rva: u32,
    /// The walk that found `main` — the entry point, the CRT
    /// function holding the call, and the call instruction — for reporting.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub chain: Vec<u32>,
    /// The first bytes of the function as they appear in the *file*.
    ///
    /// The worker compares these against the same bytes in the mapped image
    /// before patching. That is the one check available to it: it cannot redo the
    /// analysis, and patching the wrong address would fail in an arbitrarily
    /// confusing place. Sound because x64 code is position-independent —
    /// rip-relative operands need no base relocation — so a function prologue reads
    /// identically on disk and in memory.
    #[serde(default)]
    pub prologue: Vec<u8>,
    /// The C runtime's `exit`, which a worker hooks to survive a job that calls it
    /// ([`crate::image::entry::find_exit`]), or why it was not found. Not cached: found
    /// again on every [`resolve`], from the image already read for its hash.
    #[serde(skip)]
    pub exit: Option<crate::image::entry::ExitSite>,
    #[serde(skip)]
    pub exit_why: Option<String>,
}

/// Bytes the worker must be able to replace with a jump. See [`PATCH`] in the
/// bootstrap: `jmp qword [rip+0]` plus an absolute 8-byte target.
pub const PATCH_LEN: usize = 14;

/// Where a resolved `main` is remembered, for a given image.
///
/// The cache sits **beside the image** — `<dir>/<stem>.rvacache.json` — so it is
/// found no matter which directory the build runs from, and so one cache serves
/// every consumer of that toolchain. The alternative, a path relative to the
/// current directory, misses whenever the cwd changes even though the image is
/// byte-identical, and litters build trees with copies.
///
/// A read-only or otherwise unwritable toolchain directory is tolerated: the cache is
/// then kept in the temporary folder instead ([`fallback_cache_path`]), and only when
/// that fails too does the write warn and resolution happen again next time (see
/// [`resolve`]). Add `*.rvacache.json` to the toolchain's ignore rules so the sidecar
/// is not mistaken for a shipped artifact.
fn default_cache_path(image: &Path) -> PathBuf {
    let stem = image
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "image".to_string());
    let name = format!("{stem}.rvacache.json");
    match image.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir.join(name),
        // A bare filename like `llvm.exe` has no directory to sit beside.
        _ => PathBuf::from(name),
    }
}

/// Where the cache goes when the image's own directory cannot be written:
/// `<temp>/llvm-buildozer/rvacache/<stem>-<image hash>.rvacache.json`. The hash is in
/// the name so that tools of the same name in different folders, or the same tool in
/// two versions, do not share a file; the content is validated against the hash all the
/// same ([`load_cached`]). Old files are not pruned.
fn fallback_cache_path(temp: &Path, image: &Path, hash: &str) -> PathBuf {
    let stem = image
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "image".to_string());
    temp.join("llvm-buildozer").join("rvacache").join(format!("{stem}-{hash}.rvacache.json"))
}

/// Resolve `main`, reusing a cached result when it belongs to these exact image
/// bytes.
///
/// The cache is keyed by BLAKE3 of the image and *validated* against it, not
/// merely named after it: a toolchain that is rebuilt in place keeps its path and
/// would otherwise hand the worker an RVA into different code.
///
/// The cache beside the image is read first, then the one in the temporary folder, and
/// written the same way round ([`load_cached_either`], [`store_cached_either`]). This is
/// the one place either is used, for `detect` and the server alike.
///
/// A cache that cannot be read or written is a performance problem, not a
/// correctness one, so those failures warn and fall through to resolution.
pub fn resolve(image: &Path) -> Result<Dispatch> {
    let img = Image::open(image)?;
    let hash = blake3::hash(&img.bytes).to_hex().to_string();
    let beside = default_cache_path(image);
    let fallback = fallback_cache_path(&std::env::temp_dir(), image, &hash);

    match load_cached_either(&beside, &fallback, &hash) {
        Ok(Some(mut d)) => {
            locate_exit(&img, &mut d);
            return Ok(d);
        }
        Ok(None) => {}
        Err(e) => eprintln!("warning: ignoring dispatch cache: {e:#}"),
    }

    let mut d = resolve_uncached(image, &img)?;

    if let Err(e) = store_cached_either(&beside, &fallback, &d) {
        eprintln!("warning: could not write dispatch cache: {e:#}");
    }
    locate_exit(&img, &mut d);
    Ok(d)
}

/// Fill [`Dispatch::exit`]. The walk starts from the call to `main` that
/// [`crate::image::entry::find_main`] found, and it has to be the call to the `main` that
/// was resolved.
fn locate_exit(img: &Image, d: &mut Dispatch) {
    let found = crate::image::entry::find_main(img).and_then(|site| {
        if site.main.begin != d.rva {
            anyhow::bail!("main was found at 0x{:08X} now, not 0x{:08X}", site.main.begin, d.rva);
        }
        crate::image::entry::find_exit(img, &site)
    });
    match found {
        Ok(e) => (d.exit, d.exit_why) = (Some(e), None),
        Err(e) => (d.exit, d.exit_why) = (None, Some(format!("{e:#}"))),
    }
}

fn resolve_uncached(image: &Path, img: &Image) -> Result<Dispatch> {
    find_main_in(img).with_context(|| format!("finding main from the entry point of {}", image.display()))
}

/// What `<stem>.rvacache.json` holds.
#[derive(Debug, Default, serde::Serialize, serde::Deserialize)]
struct CacheFile {
    entries: Vec<Dispatch>,
}

/// The entry for `hash` from the cache beside the image, else from the fallback. A
/// file that cannot be used is skipped for the other; its error is reported only when
/// the other has no entry either.
fn load_cached_either(beside: &Path, fallback: &Path, hash: &str) -> Result<Option<Dispatch>> {
    let first = load_cached(beside, hash);
    if let Ok(Some(d)) = first {
        return Ok(Some(d));
    }
    match (load_cached(fallback, hash), first) {
        (Ok(Some(d)), _) => Ok(Some(d)),
        (Err(e), _) | (Ok(None), Err(e)) => Err(e),
        (Ok(None), Ok(None)) => Ok(None),
        (Ok(None), Ok(Some(_))) => unreachable!(),
    }
}

/// Write `d` beside the image; if that fails, to the fallback, without a word. Only
/// when both fail is there an error, naming both files.
fn store_cached_either(beside: &Path, fallback: &Path, d: &Dispatch) -> Result<()> {
    let Err(first) = store_cached(beside, d) else { return Ok(()) };
    let second = match fallback.parent() {
        Some(dir) => std::fs::create_dir_all(dir)
            .with_context(|| format!("creating {}", dir.display()))
            .and_then(|()| store_cached(fallback, d)),
        None => store_cached(fallback, d),
    };
    match second {
        Ok(()) => Ok(()),
        Err(second) => bail!(
            "{}: {first:#}; {}: {second:#}",
            beside.display(),
            fallback.display()
        ),
    }
}

/// `Ok(None)` means "no usable entry" — absent file, or one describing other bytes
/// or produced by another analysis.
fn load_cached(cache: &Path, hash: &str) -> Result<Option<Dispatch>> {
    let text = match std::fs::read(cache) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("reading {}", cache.display())),
    };
    Ok(usable(parse_cache(&text).with_context(|| format!("in {}", cache.display()))?, hash))
}

/// The cache file's entries. A file holding one bare entry rather than a list parses
/// to nothing: it does not say which analysis produced it.
fn parse_cache(text: &[u8]) -> Result<Vec<Dispatch>> {
    if let Ok(f) = serde_json::from_slice::<CacheFile>(text) {
        return Ok(f.entries);
    }
    serde_json::from_slice::<Dispatch>(text).context("parsing cache")?;
    Ok(Vec::new())
}

fn usable(entries: Vec<Dispatch>, hash: &str) -> Option<Dispatch> {
    entries.into_iter().find(|d| {
        d.image_hash == hash // else stale: the image changed under a stable path
            && d.method.as_deref() == Some(METHOD)
            // Too short to check the patch site against.
            && d.prologue.len() >= PATCH_LEN
    })
}

/// Write `d` as the cache's only entry.
///
/// Written to a temporary file beside the cache, unique to this process and call,
/// and renamed over it, so a process reading the cache while another resolves never
/// sees a half-written file. Two processes resolving the same image at once write
/// the same entry, and whichever rename comes last stays.
fn store_cached(cache: &Path, d: &Dispatch) -> Result<()> {
    static CALLS: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let bytes = serde_json::to_vec_pretty(&CacheFile { entries: vec![d.clone()] })?;

    let mut tmp = cache.as_os_str().to_owned();
    tmp.push(format!(
        ".{}-{}.tmp",
        std::process::id(),
        CALLS.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    let tmp = PathBuf::from(tmp);
    let written = std::fs::write(&tmp, bytes)
        .with_context(|| format!("writing {}", tmp.display()))
        .and_then(|()| std::fs::rename(&tmp, cache).context("replacing the cache"));
    if written.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    written
}

/// Resolve `main` in `image`, ignoring and not touching the cache.
pub fn find_dispatch(image: &Path) -> Result<Dispatch> {
    let img = Image::open(image)?;
    resolve_uncached(image, &img)
}

/// `main`, found from the entry point.
pub fn find_main_in(img: &Image) -> Result<Dispatch> {
    let site = crate::image::entry::find_main(img)?;
    let main = site.main;
    let prologue = img
        .bytes_at_rva(main.begin, PATCH_LEN)
        .with_context(|| {
            format!("main at RVA 0x{:08X} has no {PATCH_LEN} readable bytes in the file", main.begin)
        })?
        .to_vec();
    if ((main.end - main.begin) as usize) < PATCH_LEN {
        bail!(
            "main at RVA 0x{:08X} is only {} bytes — too short to patch",
            main.begin,
            main.end - main.begin
        );
    }
    let mut chain = vec![site.entry, site.startup.begin, site.call_site];
    chain.extend(site.thunk);
    Ok(Dispatch {
        image_hash: blake3::hash(&img.bytes).to_hex().to_string(),
        method: Some(METHOD.to_string()),
        preferred_base: img.image_base,
        rva: main.begin,
        end_rva: main.end,
        chain,
        prologue,
        exit: None,
        exit_why: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(hash: &str, method: Option<&str>, rva: u32) -> Dispatch {
        Dispatch {
            image_hash: hash.into(),
            method: method.map(String::from),
            preferred_base: 0x1_4000_0000,
            rva,
            end_rva: rva + 0x100,
            chain: Vec::new(),
            prologue: vec![0x90; PATCH_LEN],
            exit: None,
            exit_why: None,
        }
    }

    #[test]
    fn a_cached_entry_is_served_only_for_its_own_analysis_and_bytes() {
        let both = vec![entry("h", Some("strings"), 0x9AF0B0), entry("h", Some(METHOD), 0x48EB40)];
        assert_eq!(usable(both.clone(), "h").map(|d| d.rva), Some(0x48EB40));
        assert!(usable(both, "other bytes").is_none());
        // Produced some other way, or not saying how: not known to be `main`.
        assert!(usable(vec![entry("h", Some("strings"), 0x9AF0B0)], "h").is_none());
        assert!(usable(vec![entry("h", None, 0x9AF0B0)], "h").is_none());
        // Too short a prologue to check the patch site against.
        let mut short = entry("h", Some(METHOD), 0x1000);
        short.prologue.truncate(4);
        assert!(usable(vec![short], "h").is_none());
    }

    #[test]
    fn a_cache_holding_one_bare_entry_parses_to_nothing() {
        let bare = serde_json::to_vec(&entry("h", None, 0x9AF0B0)).unwrap();
        assert!(parse_cache(&bare).unwrap().is_empty());
        let listed = serde_json::to_vec(&CacheFile { entries: vec![entry("h", Some(METHOD), 1)] }).unwrap();
        assert_eq!(parse_cache(&listed).unwrap().len(), 1);
        assert!(parse_cache(b"not json").is_err());
    }

    #[test]
    fn the_cache_is_replaced_whole_and_a_failed_write_leaves_nothing_behind() {
        let dir = std::env::temp_dir().join(format!("buildozer-cache-tmp-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let cache = dir.join("llvm.rvacache.json");
        store_cached(&cache, &entry("h", Some(METHOD), 0x1000)).unwrap();
        assert_eq!(load_cached(&cache, "h").unwrap().map(|d| d.rva), Some(0x1000));
        // A rebuilt image replaces the entry for the old bytes.
        store_cached(&cache, &entry("h2", Some(METHOD), 0x2000)).unwrap();
        assert!(load_cached(&cache, "h").unwrap().is_none());
        assert_eq!(load_cached(&cache, "h2").unwrap().map(|d| d.rva), Some(0x2000));
        let files: Vec<_> = std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert_eq!(files, vec![std::ffi::OsString::from("llvm.rvacache.json")], "no temporary left");

        // The rename fails when the cache's name is taken by a directory: an error for
        // `resolve` to warn about, and the temporary removed.
        let blocked = dir.join("blocked.rvacache.json");
        std::fs::create_dir_all(blocked.join("inside")).unwrap();
        assert!(store_cached(&blocked, &entry("h", Some(METHOD), 0x1000)).is_err());
        let mut files: Vec<_> = std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().file_name()).collect();
        files.sort();
        assert_eq!(files, vec![std::ffi::OsString::from("blocked.rvacache.json"), "llvm.rvacache.json".into()]);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn the_fallback_is_named_after_the_image_hash_in_the_temporary_folder() {
        let p = fallback_cache_path(Path::new("T"), Path::new(r"C:\x\bin\clang-cl.exe"), "abc");
        assert_eq!(p, Path::new("T").join("llvm-buildozer").join("rvacache").join("clang-cl-abc.rvacache.json"));
    }

    #[test]
    fn the_cache_beside_the_image_is_read_first_then_the_fallback() {
        let dir = std::env::temp_dir().join(format!("buildozer-cache-either-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (beside, fallback) = (dir.join("a.rvacache.json"), dir.join("b.rvacache.json"));
        assert!(load_cached_either(&beside, &fallback, "h").unwrap().is_none());

        store_cached(&fallback, &entry("h", Some(METHOD), 0x2000)).unwrap();
        assert_eq!(load_cached_either(&beside, &fallback, "h").unwrap().map(|d| d.rva), Some(0x2000));
        store_cached(&beside, &entry("h", Some(METHOD), 0x1000)).unwrap();
        assert_eq!(load_cached_either(&beside, &fallback, "h").unwrap().map(|d| d.rva), Some(0x1000));

        // Beside the image describes other bytes: the fallback is used. Never trust a name alone.
        store_cached(&beside, &entry("old", Some(METHOD), 0x1000)).unwrap();
        assert_eq!(load_cached_either(&beside, &fallback, "h").unwrap().map(|d| d.rva), Some(0x2000));
        assert!(load_cached_either(&beside, &fallback, "other").unwrap().is_none());

        // A corrupt file is skipped for the other, and reported only when nothing else serves.
        std::fs::write(&beside, b"not json").unwrap();
        assert_eq!(load_cached_either(&beside, &fallback, "h").unwrap().map(|d| d.rva), Some(0x2000));
        assert!(load_cached_either(&beside, &fallback, "other").is_err());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_failed_write_beside_the_image_goes_to_the_fallback_and_both_failing_is_an_error() {
        let dir = std::env::temp_dir().join(format!("buildozer-cache-store-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        // A directory that cannot be made: its name is taken by a file.
        let file = dir.join("file");
        std::fs::write(&file, b"").unwrap();
        let beside = file.join("a.rvacache.json");
        let fallback = dir.join("fallback").join("deeper").join("b.rvacache.json");

        store_cached_either(&beside, &fallback, &entry("h", Some(METHOD), 0x1000)).unwrap();
        assert_eq!(load_cached(&fallback, "h").unwrap().map(|d| d.rva), Some(0x1000));

        // A writable folder beside the image: the fallback is left alone.
        let ok = dir.join("ok.rvacache.json");
        let unused = dir.join("unused").join("c.rvacache.json");
        store_cached_either(&ok, &unused, &entry("h", Some(METHOD), 0x1000)).unwrap();
        assert!(ok.is_file() && !dir.join("unused").exists());

        let err = store_cached_either(&beside, &file.join("c.rvacache.json"), &entry("h", Some(METHOD), 1))
            .unwrap_err()
            .to_string();
        assert!(err.contains("a.rvacache.json") && err.contains("c.rvacache.json"), "{err}");
        std::fs::remove_dir_all(&dir).ok();
    }
}
