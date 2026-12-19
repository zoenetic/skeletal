//! Navigation (SPEC-005 section 3): go to definition on a `(ref)`, and
//! find references to an item, across the open files, your home vault
//! files and the workspace folders' Skeletal files. Read-only: names and
//! places, never values.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use lsp_types::{Location, Uri};
use skel_core::format::{FileKind, RefPath};

use crate::analysis::{self, Analysis, BIG_FILE, Claim, Outline};
use crate::lines::{Encoding, LineIndex};

/// Most files read from disk for one request.
const MAX_FILES: usize = 256;

/// A file to look in: an open document's text, or one read from disk.
pub struct Source {
    pub uri: String,
    pub text: Arc<str>,
}

/// What a request is about: an item, or one of its fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub vault: String,
    pub item: String,
    pub field: Option<String>,
}

/// Skeletal's home folder: `$SKELETAL_HOME`, else `~/.skeletal` (as
/// skeletald finds it). Home vault files are `<name>.skel.kdl` in it.
pub fn home() -> Option<PathBuf> {
    home_from(|k| std::env::var_os(k))
}

/// [`home`] with the variables read through `var`, so a test can check it
/// against skeletald's rule.
pub fn home_from(var: impl Fn(&str) -> Option<std::ffi::OsString>) -> Option<PathBuf> {
    if let Some(h) = var("SKELETAL_HOME").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(h));
    }
    var("HOME")
        .filter(|v| !v.is_empty())
        .map(|h| PathBuf::from(h).join(".skeletal"))
}

/// `file:///…` for a path, percent-encoding all but plain path bytes.
pub fn file_uri(path: &Path) -> Option<String> {
    let s = path.to_str()?;
    if !s.starts_with('/') {
        return None;
    }
    let mut out = String::from("file://");
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"/-._~".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    Some(out)
}

/// The path of a `file://` URI.
pub fn uri_path(uri: &str) -> Option<PathBuf> {
    let rest = uri.strip_prefix("file://")?;
    let rest = rest.split(['?', '#']).next()?;
    let b = rest.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let hex = rest.get(i + 1..i + 3)?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    let p = PathBuf::from(String::from_utf8(out).ok()?);
    p.is_absolute().then_some(p)
}

/// What identifies one version of a file: if all of these match, the
/// text read last time is still the file's text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Stamp {
    dev: u64,
    ino: u64,
    len: u64,
    mtime: (i64, i64),
    ctime: (i64, i64),
}

/// Texts read from disk, kept by path while the file is unchanged, so a
/// navigation request opens and checks each file but only reads the ones
/// that changed. A file changed in the last [`RACY`] is always reread: a
/// same-length rewrite within one timestamp tick keeps its stamp (git's
/// "racily clean" rule). The texts stay in memory, not zeroised, while
/// the server runs; vault files hold only sealed values.
#[derive(Debug)]
pub struct DiskCache {
    files: HashMap<PathBuf, (Stamp, Arc<str>)>,
    /// [`RACY`], except in tests.
    racy: Duration,
}

impl Default for DiskCache {
    fn default() -> Self {
        DiskCache {
            files: HashMap::new(),
            racy: RACY,
        }
    }
}

/// How recent a change is too recent to trust the stamp.
const RACY: Duration = Duration::from_secs(2);

/// Skeletal files on disk that aren't open: `*.skel.kdl` in the home
/// folder, and `*.skel.kdl` and `skeletal.kdl` at the top of each
/// workspace folder. Not recursive: committed config sits at the root.
/// Regular files only: a symlink (a clone could ship one pointing
/// anywhere) is skipped. `open` holds the paths of open documents.
pub fn disk_sources(
    home: Option<&Path>,
    roots: &[PathBuf],
    open: &HashSet<PathBuf>,
    cache: &mut DiskCache,
) -> Vec<Source> {
    let mut out = Vec::new();
    let mut fresh = HashMap::new();
    let mut seen = HashSet::new();
    let dirs = home
        .into_iter()
        .map(Path::to_path_buf)
        .chain(roots.iter().cloned());
    for dir in dirs {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        let mut paths: Vec<PathBuf> = entries
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.ends_with(".skel.kdl") || n == "skeletal.kdl")
            })
            .collect();
        paths.sort();
        for p in paths {
            if out.len() >= MAX_FILES {
                break;
            }
            let Some(uri) = file_uri(&p) else { continue };
            if open.contains(&p) || !seen.insert(uri.clone()) {
                continue;
            }
            if let Some((stamp, text)) = read_regular(&p, cache.files.remove(&p), cache.racy) {
                out.push(Source {
                    uri,
                    text: Arc::clone(&text),
                });
                fresh.insert(p, (stamp, text));
            }
        }
    }
    // Files gone or no longer listed drop out.
    cache.files = fresh;
    out
}

/// A small regular file's text. Opened without following a symlink and
/// without blocking (a FIFO), then checked on the open handle, so a file
/// swapped for a link between listing and reading is never read. The text
/// in `cached` is used if the file is unchanged since it was read.
fn read_regular(
    p: &Path,
    cached: Option<(Stamp, Arc<str>)>,
    racy: Duration,
) -> Option<(Stamp, Arc<str>)> {
    use rustix::fs::{Mode, OFlags};
    use std::io::Read as _;
    use std::os::unix::fs::MetadataExt as _;
    let fd = rustix::fs::open(
        p,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .ok()?;
    let file = std::fs::File::from(fd);
    let meta = file.metadata().ok()?;
    if !meta.file_type().is_file() || meta.len() > BIG_FILE as u64 {
        return None;
    }
    let stamp = Stamp {
        dev: meta.dev(),
        ino: meta.ino(),
        len: meta.len(),
        mtime: (meta.mtime(), meta.mtime_nsec()),
        ctime: (meta.ctime(), meta.ctime_nsec()),
    };
    // Age from the later of mtime and ctime: `touch -r` or `cp -p` can
    // put an old mtime on new text, but not an old ctime.
    let changed = [stamp.mtime, stamp.ctime]
        .into_iter()
        .max()
        .and_then(|(s, ns)| {
            let s = u64::try_from(s).ok()?;
            let ns = u32::try_from(ns).ok()?;
            SystemTime::UNIX_EPOCH.checked_add(Duration::new(s, ns))
        });
    let settled = changed
        .and_then(|c| SystemTime::now().duration_since(c).ok())
        .is_some_and(|age| age >= racy);
    if let Some((s, text)) = cached
        && s == stamp
        && settled
    {
        return Some((stamp, text));
    }
    let mut text = String::new();
    file.take(BIG_FILE as u64 + 1)
        .read_to_string(&mut text)
        .ok()?;
    (text.len() <= BIG_FILE).then(|| (stamp, Arc::from(text)))
}

/// The item's name string, after its type word.
fn item_name_range(text: &str, o: &Outline) -> (usize, usize) {
    let start = analysis::skip_blank(text, o.name_end);
    let end = analysis::word_or_string(text, start).max(start);
    if end > start {
        (start, end)
    } else {
        (o.name_start, o.name_end)
    }
}

/// The item whose name string is under the cursor, in a vault file, and
/// that string's range (quotes included).
pub fn item_name_at(a: &Analysis, text: &str, at: usize) -> Option<(String, usize, usize)> {
    if a.kind != Some(FileKind::Vault) {
        return None;
    }
    a.outline.iter().skip(1).find_map(|o| {
        let (start, end) = item_name_range(text, o);
        (o.detail.is_some() && start <= at && at <= end && end > o.name_end)
            .then(|| (o.name.clone(), start, end))
    })
}

/// The item (or field) under the cursor: a `(ref)` there, or the item or
/// field node it sits in, in a vault file.
pub fn target_at(a: &Analysis, at: usize) -> Option<Target> {
    if let Some(r) = a.refs.iter().find(|r| r.start <= at && at <= r.end) {
        let p = RefPath::parse(&r.path).ok()?;
        return Some(Target {
            vault: p.vault,
            item: p.item,
            field: p.field,
        });
    }
    if a.kind != Some(FileKind::Vault) {
        return None;
    }
    let vault = a.vault_name.clone()?;
    let item = a
        .outline
        .iter()
        .skip(1)
        .find(|o| o.detail.is_some() && o.start <= at && at < o.end)?;
    let field = item
        .children
        .iter()
        .find(|f| f.start <= at && at < f.end)
        .map(|f| f.name.clone());
    Some(Target {
        vault,
        item: item.name.clone(),
        field,
    })
}

fn location(uri: &str, text: &str, start: usize, end: usize, enc: Encoding) -> Option<Location> {
    Some(Location {
        uri: uri.parse::<Uri>().ok()?,
        range: LineIndex::new(text).range(text, start, end, enc),
    })
}

/// Where `t` is defined: its item's name, or its field's name.
pub fn definition(t: &Target, sources: &[Source], enc: Encoding) -> Option<Location> {
    for s in sources {
        let a = Analysis::new(Claim::SkelKdl, &s.text, false);
        if a.kind != Some(FileKind::Vault) || a.vault_name.as_deref() != Some(t.vault.as_str()) {
            continue;
        }
        let Some(item) = a
            .outline
            .iter()
            .skip(1)
            .find(|o| o.detail.is_some() && o.name == t.item)
        else {
            continue;
        };
        let field = t
            .field
            .as_ref()
            .and_then(|f| item.children.iter().find(|c| &c.name == f));
        let (start, end) = match field {
            Some(f) => (f.name_start, f.name_end),
            None => item_name_range(&s.text, item),
        };
        return location(&s.uri, &s.text, start, end, enc);
    }
    None
}

/// Every `(ref)` to `t`'s item (to its field, when `t` names one), and
/// the definition too when asked.
pub fn references(
    t: &Target,
    sources: &[Source],
    enc: Encoding,
    declaration: bool,
) -> Vec<Location> {
    let mut out = Vec::new();
    if declaration && let Some(d) = definition(t, sources, enc) {
        out.push(d);
    }
    for s in sources {
        let claim = Claim::of_path(&s.uri).unwrap_or(Claim::SkelKdl);
        let a = Analysis::new(claim, &s.text, false);
        for r in &a.refs {
            let Ok(p) = RefPath::parse(&r.path) else {
                continue;
            };
            let hit =
                p.vault == t.vault && p.item == t.item && (t.field.is_none() || p.field == t.field);
            if hit && let Some(l) = location(&s.uri, &s.text, r.start, r.end, enc) {
                out.push(l);
            }
        }
    }
    out
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::fs::File;

    /// A fresh, private (0700) folder: never one someone else made.
    pub(crate) fn private_dir(tag: &str) -> PathBuf {
        use std::os::unix::fs::DirBuilderExt as _;
        let nanos = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!("{tag}-{}-{nanos}", std::process::id()));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&dir)
            .expect("new private dir");
        dir
    }

    fn texts(dir: &Path, cache: &mut DiskCache) -> Vec<String> {
        disk_sources(None, &[dir.to_path_buf()], &HashSet::new(), cache)
            .into_iter()
            .map(|s| s.text.to_string())
            .collect()
    }

    fn write_at(p: &Path, text: &str, secs_ago: u64) {
        std::fs::write(p, text).expect("write");
        let at = SystemTime::now() - Duration::from_secs(secs_ago);
        File::options()
            .write(true)
            .open(p)
            .and_then(|f| f.set_modified(at))
            .expect("set mtime");
    }

    #[test]
    fn disk_texts_are_reread_only_when_the_file_changes() {
        let dir = private_dir("skel-lsp-nav");
        let f = dir.join("a.skel.kdl");
        // ctime can't be set, so the window is zero here, and the
        // default window is checked below.
        let mut cache = DiskCache {
            racy: Duration::ZERO,
            ..DiskCache::default()
        };
        write_at(&f, "vault \"a\"\n", 100);
        assert_eq!(texts(&dir, &mut cache), ["vault \"a\"\n"]);
        let first = Arc::clone(&cache.files[&f].1);
        // Unchanged and settled: the same text, not read again.
        texts(&dir, &mut cache);
        assert!(Arc::ptr_eq(&first, &cache.files[&f].1));
        // Same length, new text and mtime: read again.
        write_at(&f, "vault \"b\"\n", 50);
        assert_eq!(texts(&dir, &mut cache), ["vault \"b\"\n"]);
        // Changed just now (ctime is now): always read, even if the
        // stamp matched, despite an old mtime (as `touch -r` leaves it).
        cache.racy = RACY;
        write_at(&f, "vault \"c\"\n", 100);
        texts(&dir, &mut cache);
        let recent = Arc::clone(&cache.files[&f].1);
        texts(&dir, &mut cache);
        assert!(!Arc::ptr_eq(&recent, &cache.files[&f].1));
        // Swapped for a symlink: skipped, and out of the cache.
        std::fs::remove_file(&f).expect("rm");
        let other = dir.join("elsewhere");
        std::fs::write(&other, "vault \"d\"\n").expect("write");
        std::os::unix::fs::symlink(&other, &f).expect("symlink");
        assert!(texts(&dir, &mut cache).is_empty());
        assert!(cache.files.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
