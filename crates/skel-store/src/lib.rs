//! Skeletal's store: sealed objects named by hash and one signed pointer
//! (SPEC-002). Only ever handles sealed bytes: nothing here can decrypt, and
//! nothing here decides what to trust. The key holder checks every byte that
//! comes back (T2).
#![forbid(unsafe_code)]
#![cfg_attr(test, allow(clippy::unwrap_used))]

pub mod backups;
pub mod folder;
pub mod mem;

pub use backups::Backups;
pub use folder::FolderStore;
pub use mem::MemStore;

/// Largest object a store accepts (SPEC-002 section 4).
pub const MAX_OBJECT: usize = 16 * 1024 * 1024;

/// An object's name: BLAKE3 of its sealed bytes.
pub type Hash = [u8; 32];

pub fn hash(bytes: &[u8]) -> Hash {
    *blake3::hash(bytes).as_bytes()
}

pub fn hex(h: &Hash) -> String {
    let mut s = String::with_capacity(64);
    for b in h {
        s.push(char::from(b"0123456789abcdef"[usize::from(b >> 4)]));
        s.push(char::from(b"0123456789abcdef"[usize::from(b & 15)]));
    }
    s
}

pub fn from_hex(s: &str) -> Option<Hash> {
    let b = s.as_bytes();
    if b.len() != 64 {
        return None;
    }
    let nib = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = (nib(b[2 * i])? << 4) | nib(b[2 * i + 1])?;
    }
    Some(out)
}

/// What a backend can do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Caps {
    /// Atomic compare-and-swap of the pointer. Without it, writers leave
    /// candidate pointers and readers merge them (S4).
    pub cas: bool,
    /// Objects can really be deleted (needed for purge to mean anything).
    pub delete: bool,
    /// The backend keeps old versions or a trash, so deletes may not be
    /// final (L4). `skel status` says so.
    pub versioning: bool,
}

#[derive(Debug)]
pub enum StoreError {
    /// The object's bytes don't hash to its name: damaged or swapped.
    HashMismatch,
    TooLarge,
    /// CAS lost: someone else moved the pointer first.
    Conflict,
    /// The backend can't do this (e.g. CAS on a plain folder).
    Unsupported,
    Io(std::io::Error),
}

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StoreError::HashMismatch => {
                f.write_str("a stored object is damaged (its contents don't match its name)")
            }
            StoreError::TooLarge => f.write_str("object is larger than 16 MiB"),
            StoreError::Conflict => {
                f.write_str("another device updated the vault at the same time")
            }
            StoreError::Unsupported => f.write_str("this store doesn't support that"),
            StoreError::Io(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for StoreError {}

impl From<std::io::Error> for StoreError {
    fn from(e: std::io::Error) -> Self {
        StoreError::Io(e)
    }
}

/// A candidate pointer left by one device (no-CAS backends).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    pub device: String,
    pub seq: u64,
    pub bytes: Vec<u8>,
}

/// One vault's store. Every method moves sealed or signed bytes only.
pub trait Backend {
    fn caps(&self) -> Caps;

    /// Stores `bytes` under their hash and returns it. Storing the same
    /// object twice is fine.
    fn put(&self, bytes: &[u8]) -> Result<Hash, StoreError>;

    /// Reads an object and checks it hashes to `name`. `None` if missing.
    fn get(&self, name: &Hash) -> Result<Option<Vec<u8>>, StoreError>;

    fn list(&self) -> Result<Vec<Hash>, StoreError>;

    fn delete(&self, name: &Hash) -> Result<(), StoreError>;

    /// The CAS pointer, if the backend has one.
    fn read_pointer(&self) -> Result<Option<Vec<u8>>, StoreError>;

    /// Replaces the pointer only if it still equals `old`.
    fn cas_pointer(&self, old: Option<&[u8]>, new: &[u8]) -> Result<(), StoreError>;

    /// Leaves a candidate pointer (no-CAS backends).
    fn put_candidate(&self, c: &Candidate) -> Result<(), StoreError>;

    fn candidates(&self) -> Result<Vec<Candidate>, StoreError>;

    /// Removes candidates at or below `seq` once a newer head covers them.
    fn prune_candidates(&self, seq: u64) -> Result<(), StoreError>;
}

/// Device ids are the only names that reach file paths; keep them to the
/// id alphabet so a hostile id can't walk out of the store.
pub(crate) fn safe_device(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_round_trip() {
        let h = hash(b"x");
        assert_eq!(from_hex(&hex(&h)), Some(h));
        assert_eq!(from_hex("zz"), None);
        assert_eq!(from_hex(&"G".repeat(64)), None);
        assert!(safe_device("dev_abc234"));
        assert!(!safe_device("../x"));
        assert!(!safe_device(""));
    }
}
