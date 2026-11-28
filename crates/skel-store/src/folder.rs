//! A plain folder as a store: a NAS, a USB stick or a synced folder
//! (SPEC-002 section 4). No compare-and-swap, so writers leave candidate
//! pointers and readers merge them (S4).
//!
//! ```text
//! <root>/objects/b3/ab/cdef…   sealed objects
//! <root>/pointers/<dev>-<seq>  candidate pointers
//! ```
//!
//! Writes go to a temporary file in the same folder, are flushed to disk and
//! renamed into place, so a crash leaves either the old file or the new one.

use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::{
    Backend, Candidate, Caps, Hash, MAX_OBJECT, StoreError, from_hex, hash, hex, safe_device,
};

#[derive(Debug, Clone)]
pub struct FolderStore {
    root: PathBuf,
}

impl FolderStore {
    /// Opens (and creates if needed) a store at `root`.
    pub fn open(root: impl Into<PathBuf>) -> Result<FolderStore, StoreError> {
        let root = root.into();
        make_dir(&root.join("objects").join("b3"))?;
        make_dir(&root.join("pointers"))?;
        Ok(FolderStore { root })
    }

    fn object_path(&self, name: &Hash) -> PathBuf {
        let h = hex(name);
        self.root
            .join("objects")
            .join("b3")
            .join(&h[..2])
            .join(&h[2..])
    }
}

/// Creates a folder (and parents) readable only by this user.
pub fn make_dir(p: &Path) -> std::io::Result<()> {
    let mut b = fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
    b.create(p)
}

/// Writes `bytes` to `path` atomically, mode 0600.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let dir = path
        .parent()
        .ok_or_else(|| std::io::Error::from(ErrorKind::InvalidInput))?;
    make_dir(dir)?;
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp = dir.join(format!(".tmp-{}-{n}", std::process::id()));
    let mut o = fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    let result = (|| {
        let mut f = o.open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        fs::rename(&tmp, path)?;
        // Make the rename itself durable.
        fs::File::open(dir)?.sync_all()
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

/// Reads at most `limit` bytes; anything bigger is refused, not truncated.
pub fn read_limited(path: &Path, limit: usize) -> Result<Option<Vec<u8>>, StoreError> {
    let f = match fs::File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let mut out = Vec::new();
    f.take(limit as u64 + 1).read_to_end(&mut out)?;
    if out.len() > limit {
        return Err(StoreError::TooLarge);
    }
    Ok(Some(out))
}

impl Backend for FolderStore {
    fn caps(&self) -> Caps {
        Caps {
            cas: false,
            delete: true,
            versioning: false,
        }
    }

    fn put(&self, bytes: &[u8]) -> Result<Hash, StoreError> {
        if bytes.len() > MAX_OBJECT {
            return Err(StoreError::TooLarge);
        }
        let name = hash(bytes);
        let path = self.object_path(&name);
        // Same name means same bytes, unless the stored copy is damaged.
        if let Ok(Some(old)) = read_limited(&path, MAX_OBJECT)
            && hash(&old) == name
        {
            return Ok(name);
        }
        write_atomic(&path, bytes)?;
        Ok(name)
    }

    fn get(&self, name: &Hash) -> Result<Option<Vec<u8>>, StoreError> {
        match read_limited(&self.object_path(name), MAX_OBJECT)? {
            None => Ok(None),
            Some(b) if hash(&b) == *name => Ok(Some(b)),
            Some(_) => Err(StoreError::HashMismatch),
        }
    }

    fn list(&self) -> Result<Vec<Hash>, StoreError> {
        let mut out = Vec::new();
        for d in fs::read_dir(self.root.join("objects").join("b3"))? {
            let d = d?;
            let prefix = d.file_name().to_string_lossy().into_owned();
            if prefix.len() != 2 || !d.file_type()?.is_dir() {
                continue;
            }
            for f in fs::read_dir(d.path())? {
                let rest = f?.file_name().to_string_lossy().into_owned();
                if let Some(h) = from_hex(&format!("{prefix}{rest}")) {
                    out.push(h);
                }
            }
        }
        out.sort_unstable();
        Ok(out)
    }

    fn delete(&self, name: &Hash) -> Result<(), StoreError> {
        match fs::remove_file(self.object_path(name)) {
            Err(e) if e.kind() != ErrorKind::NotFound => Err(e.into()),
            _ => Ok(()),
        }
    }

    fn read_pointer(&self) -> Result<Option<Vec<u8>>, StoreError> {
        Err(StoreError::Unsupported)
    }

    fn cas_pointer(&self, _old: Option<&[u8]>, _new: &[u8]) -> Result<(), StoreError> {
        Err(StoreError::Unsupported)
    }

    fn put_candidate(&self, c: &Candidate) -> Result<(), StoreError> {
        if !safe_device(&c.device) {
            return Err(StoreError::Unsupported);
        }
        if c.bytes.len() > 64 * 1024 {
            return Err(StoreError::TooLarge);
        }
        write_atomic(
            &self
                .root
                .join("pointers")
                .join(format!("{}-{}", c.device, c.seq)),
            &c.bytes,
        )?;
        Ok(())
    }

    fn candidates(&self) -> Result<Vec<Candidate>, StoreError> {
        let mut out = Vec::new();
        for f in fs::read_dir(self.root.join("pointers"))? {
            let f = f?;
            let name = f.file_name().to_string_lossy().into_owned();
            let Some((device, seq)) = name.rsplit_once('-') else {
                continue;
            };
            let (Ok(seq), true) = (seq.parse::<u64>(), safe_device(device)) else {
                continue;
            };
            // A candidate the store can't hand back intact is skipped; the
            // key holder would refuse it anyway.
            if let Ok(Some(bytes)) = read_limited(&f.path(), 64 * 1024) {
                out.push(Candidate {
                    device: device.to_owned(),
                    seq,
                    bytes,
                });
            }
        }
        out.sort_by(|a, b| (a.seq, &a.device).cmp(&(b.seq, &b.device)));
        Ok(out)
    }

    fn prune_candidates(&self, seq: u64) -> Result<(), StoreError> {
        for c in self.candidates()? {
            if c.seq <= seq {
                match fs::remove_file(
                    self.root
                        .join("pointers")
                        .join(format!("{}-{}", c.device, c.seq)),
                ) {
                    Err(e) if e.kind() != ErrorKind::NotFound => return Err(e.into()),
                    _ => {}
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A fresh folder under the system temp dir, removed on drop.
    pub(crate) struct TempDir(pub PathBuf);

    impl TempDir {
        pub(crate) fn new(tag: &str) -> TempDir {
            static N: AtomicU64 = AtomicU64::new(0);
            let p = std::env::temp_dir().join(format!(
                "skel-store-{tag}-{}-{}",
                std::process::id(),
                N.fetch_add(1, Ordering::Relaxed)
            ));
            let _ = fs::remove_dir_all(&p);
            TempDir(p)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn objects() {
        let t = TempDir::new("obj");
        let s = FolderStore::open(&t.0).unwrap();
        let a = s.put(b"sealed a").unwrap();
        assert_eq!(s.put(b"sealed a").unwrap(), a);
        let b = s.put(b"sealed b").unwrap();
        assert_eq!(s.get(&a).unwrap().unwrap(), b"sealed a");
        let mut both = vec![a, b];
        both.sort_unstable();
        assert_eq!(s.list().unwrap(), both);
        // A swapped object is caught.
        fs::write(s.object_path(&a), b"evil").unwrap();
        assert!(matches!(s.get(&a), Err(StoreError::HashMismatch)));
        // And put repairs it.
        s.put(b"sealed a").unwrap();
        assert_eq!(s.get(&a).unwrap().unwrap(), b"sealed a");
        s.delete(&a).unwrap();
        s.delete(&a).unwrap();
        assert_eq!(s.get(&a).unwrap(), None);
        assert!(matches!(
            s.cas_pointer(None, b""),
            Err(StoreError::Unsupported)
        ));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let m = fs::metadata(s.object_path(&b))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(m & 0o777, 0o600);
        }
    }

    #[test]
    fn candidates() {
        let t = TempDir::new("cand");
        let s = FolderStore::open(&t.0).unwrap();
        for (d, q) in [("dev_b", 2), ("dev_a", 2), ("dev_a", 1)] {
            s.put_candidate(&Candidate {
                device: d.into(),
                seq: q,
                bytes: vec![q as u8],
            })
            .unwrap();
        }
        let bad = Candidate {
            device: "../../x".into(),
            seq: 9,
            bytes: vec![],
        };
        assert!(s.put_candidate(&bad).is_err());
        fs::write(t.0.join("pointers").join("junk"), b"x").unwrap();
        let got: Vec<_> = s
            .candidates()
            .unwrap()
            .into_iter()
            .map(|c| (c.device, c.seq))
            .collect();
        assert_eq!(
            got,
            [
                ("dev_a".into(), 1),
                ("dev_a".into(), 2),
                ("dev_b".into(), 2)
            ]
        );
        s.prune_candidates(1).unwrap();
        assert_eq!(s.candidates().unwrap().len(), 2);
    }
}
