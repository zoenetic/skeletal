//! The manifest (SPEC-002 section 1): the root a pointer names. It lists
//! the sealed snapshot, history and log objects for one vault state, plus
//! file objects. Sealed with the vault key as a `manifest` object, so the
//! store learns nothing from it.
//!
//! A backup is the same three parts in one sealed object, so restoring one
//! needs no store at all.

use crate::wire::{Reader, Writer};

const MAGIC: &[u8; 4] = b"SKMF";
const BACKUP_MAGIC: &[u8; 4] = b"SKBK";
const FORMAT: u8 = 1;
const MAX_FILES: u32 = 100_000;

pub type Hash = [u8; 32];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    pub vault_id: String,
    /// Hash of the last log entry; must match the verified log.
    pub log_head: Hash,
    pub snapshot: Hash,
    pub history: Hash,
    pub log: Hash,
    /// File item objects (SPEC-001 5.3), sorted.
    pub files: Vec<Hash>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Malformed;

impl Manifest {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.raw(MAGIC).u8(FORMAT).str(&self.vault_id);
        w.raw(&self.log_head)
            .raw(&self.snapshot)
            .raw(&self.history)
            .raw(&self.log);
        let mut files = self.files.clone();
        files.sort_unstable();
        files.dedup();
        w.u32(files.len() as u32);
        for f in &files {
            w.raw(f);
        }
        w.finish()
    }

    pub fn parse(b: &[u8]) -> Result<Manifest, Malformed> {
        let m = |_| Malformed;
        let mut r = Reader::new(b);
        if r.raw(4).map_err(m)? != MAGIC || r.u8().map_err(m)? != FORMAT {
            return Err(Malformed);
        }
        let vault_id = r.str().map_err(m)?.to_owned();
        if !crate::format::is_vault_id(&vault_id) {
            return Err(Malformed);
        }
        let (log_head, snapshot, history, log) = (
            r.array().map_err(m)?,
            r.array().map_err(m)?,
            r.array().map_err(m)?,
            r.array().map_err(m)?,
        );
        let n = r.u32().map_err(m)?;
        if n > MAX_FILES {
            return Err(Malformed);
        }
        let mut files: Vec<Hash> = Vec::with_capacity(n as usize);
        for _ in 0..n {
            let f: Hash = r.array().map_err(m)?;
            if files.last().is_some_and(|l| *l >= f) {
                return Err(Malformed);
            }
            files.push(f);
        }
        r.end().map_err(m)?;
        Ok(Manifest {
            vault_id,
            log_head,
            snapshot,
            history,
            log,
            files,
        })
    }
}

/// One day's backup: the vault file, its history and its log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Backup {
    pub vault_id: String,
    pub time: i64,
    pub file: String,
    pub history: Vec<u8>,
    pub log: Vec<u8>,
}

impl Backup {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.raw(BACKUP_MAGIC)
            .u8(FORMAT)
            .str(&self.vault_id)
            .i64(self.time);
        w.str(&self.file).bytes(&self.history).bytes(&self.log);
        w.finish()
    }

    pub fn parse(b: &[u8]) -> Result<Backup, Malformed> {
        let m = |_| Malformed;
        let mut r = Reader::new(b);
        if r.raw(4).map_err(m)? != BACKUP_MAGIC || r.u8().map_err(m)? != FORMAT {
            return Err(Malformed);
        }
        let b = Backup {
            vault_id: r.str().map_err(m)?.to_owned(),
            time: r.i64().map_err(m)?,
            file: r.str().map_err(m)?.to_owned(),
            history: r.bytes().map_err(m)?.to_vec(),
            log: r.bytes().map_err(m)?.to_vec(),
        };
        r.end().map_err(m)?;
        if !crate::format::is_vault_id(&b.vault_id) {
            return Err(Malformed);
        }
        Ok(b)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips() {
        let mf = Manifest {
            vault_id: "vlt_aaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
            log_head: [1; 32],
            snapshot: [2; 32],
            history: [3; 32],
            log: [4; 32],
            files: vec![[9; 32], [5; 32], [9; 32]],
        };
        let p = Manifest::parse(&mf.to_bytes()).unwrap();
        assert_eq!(p.files, [[5; 32], [9; 32]]);
        assert_eq!(Manifest::parse(&p.to_bytes()).unwrap(), p);
        assert_eq!(Manifest::parse(&mf.to_bytes()[..50]), Err(Malformed));

        let b = Backup {
            vault_id: mf.vault_id.clone(),
            time: 7,
            file: "vault \"x\"".into(),
            history: vec![1],
            log: vec![2, 3],
        };
        assert_eq!(Backup::parse(&b.to_bytes()).unwrap(), b);
        assert_eq!(Backup::parse(&mf.to_bytes()), Err(Malformed));
    }
}
