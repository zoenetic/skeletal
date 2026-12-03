//! The signed, hash-chained vault log (ADR-001 D34, CORE-12, plan I4).
//!
//! Every change to a vault is an entry signed by the device that made it
//! (A2). Each entry names the hash of the one before, so entries can't be
//! dropped, reordered or replayed. Hashes cover the signed content, never
//! the signature bytes (ADR-001 Q5c).
//!
//! Rules checked by [`Log::verify`]:
//! - the first entry is a genesis entry naming the vault, its first device
//!   and the recovery key;
//! - every entry is signed by a member (a device in the log, or recovery);
//! - `seq` counts up by one and `prev` is the previous entry's hash;
//! - no field's version ever goes backwards;
//! - the format never goes down (F6);
//! - key epochs start at 1 (genesis: the first device plus recovery) and
//!   count up by one, each sealed only to members. Adding devices is a
//!   later milestone, so for now only genesis adds members.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use crate::crypto::{CryptoError, ns, sign};
use crate::wire::{Reader, Writer};

const MAGIC: &[u8; 4] = b"SKLG";
const VERSION: u8 = 1;

/// Who signed an entry.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Signer {
    Device(String),
    Recovery,
}

/// What an entry records. Values never appear; only hashes of sealed text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Body {
    Genesis {
        vault_id: String,
        name: String,
        format: u32,
        device: String,
        device_key: [u8; 32],
        recovery_key: [u8; 32],
    },
    /// A new vault key epoch sealed to these recipients.
    Epoch {
        epoch: u32,
        recipients: Vec<String>,
    },
    /// A field got a new value (`path` is `item#field`).
    Write {
        path: String,
        version: u32,
        sealed_hash: [u8; 32],
    },
    /// Plain fields or item metadata changed; covers the item's MAC.
    Meta {
        item: String,
        mac: [u8; 32],
    },
    Delete {
        item: String,
    },
    /// Old versions of `path` (or a whole item) were destroyed everywhere.
    Purge {
        path: String,
        through_version: u32,
    },
    /// The vault was restored from a backup, written forward (Y6).
    Restore {
        backup: [u8; 32],
    },
    Format {
        format: u32,
    },
}

impl Body {
    fn tag(&self) -> u8 {
        match self {
            Body::Genesis { .. } => 1,
            Body::Epoch { .. } => 2,
            Body::Write { .. } => 3,
            Body::Meta { .. } => 4,
            Body::Delete { .. } => 5,
            Body::Purge { .. } => 6,
            Body::Restore { .. } => 7,
            Body::Format { .. } => 8,
        }
    }

    fn encode(&self, w: &mut Writer) {
        w.u8(self.tag());
        match self {
            Body::Genesis {
                vault_id,
                name,
                format,
                device,
                device_key,
                recovery_key,
            } => {
                w.str(vault_id)
                    .str(name)
                    .u32(*format)
                    .str(device)
                    .raw(device_key)
                    .raw(recovery_key);
            }
            Body::Epoch { epoch, recipients } => {
                w.u32(*epoch).u32(recipients.len() as u32);
                for r in recipients {
                    w.str(r);
                }
            }
            Body::Write {
                path,
                version,
                sealed_hash,
            } => {
                w.str(path).u32(*version).raw(sealed_hash);
            }
            Body::Meta { item, mac } => {
                w.str(item).raw(mac);
            }
            Body::Delete { item } => {
                w.str(item);
            }
            Body::Purge {
                path,
                through_version,
            } => {
                w.str(path).u32(*through_version);
            }
            Body::Restore { backup } => {
                w.raw(backup);
            }
            Body::Format { format } => {
                w.u32(*format);
            }
        }
    }

    fn decode(r: &mut Reader<'_>) -> crate::wire::Result<Body> {
        use crate::wire::WireError;
        Ok(match r.u8()? {
            1 => Body::Genesis {
                vault_id: r.str()?.to_owned(),
                name: r.str()?.to_owned(),
                format: r.u32()?,
                device: r.str()?.to_owned(),
                device_key: r.array()?,
                recovery_key: r.array()?,
            },
            2 => {
                let epoch = r.u32()?;
                let n = r.u32()?;
                let mut recipients = Vec::new();
                for _ in 0..n.min(10_000) {
                    recipients.push(r.str()?.to_owned());
                }
                Body::Epoch { epoch, recipients }
            }
            3 => Body::Write {
                path: r.str()?.to_owned(),
                version: r.u32()?,
                sealed_hash: r.array()?,
            },
            4 => Body::Meta {
                item: r.str()?.to_owned(),
                mac: r.array()?,
            },
            5 => Body::Delete {
                item: r.str()?.to_owned(),
            },
            6 => Body::Purge {
                path: r.str()?.to_owned(),
                through_version: r.u32()?,
            },
            7 => Body::Restore { backup: r.array()? },
            8 => Body::Format { format: r.u32()? },
            _ => return Err(WireError),
        })
    }
}

/// One log entry, before signing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub seq: u64,
    pub prev: [u8; 32],
    /// Unix seconds, as the signer's clock said. Informational only.
    pub time: i64,
    pub signer: Signer,
    pub body: Body,
}

impl Entry {
    /// The exact bytes that are signed and hashed.
    pub fn signed_content(&self, vault_id: &str) -> Vec<u8> {
        let mut w = Writer::new();
        w.str(vault_id).u64(self.seq).raw(&self.prev).i64(self.time);
        match &self.signer {
            Signer::Device(id) => w.u8(1).str(id),
            Signer::Recovery => w.u8(2),
        };
        self.body.encode(&mut w);
        w.finish()
    }

    pub fn hash(&self, vault_id: &str) -> [u8; 32] {
        *blake3::hash(&self.signed_content(vault_id)).as_bytes()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedEntry {
    pub entry: Entry,
    pub sig: [u8; 64],
}

/// Why a log was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LogError {
    Malformed,
    NoGenesis,
    /// Entry `seq` breaks the chain (wrong seq or prev hash).
    Chain(u64),
    /// Entry `seq` isn't signed by a member, or the signature is bad.
    Signature(u64),
    /// Entry `seq` lowers a version or the format.
    Backwards(u64),
    /// Entry `seq` skips a key epoch or seals one to a non-member.
    Epoch(u64),
}

impl std::fmt::Display for LogError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LogError::Malformed => f.write_str("the vault log is damaged"),
            LogError::NoGenesis => f.write_str("the vault log doesn't start with its creation"),
            LogError::Chain(s) => write!(f, "vault log entry {s} doesn't follow the one before"),
            LogError::Signature(s) => {
                write!(f, "vault log entry {s} isn't signed by one of your devices")
            }
            LogError::Backwards(s) => {
                write!(f, "vault log entry {s} would roll a value or format back")
            }
            LogError::Epoch(s) => {
                write!(f, "vault log entry {s} starts a key epoch out of order")
            }
        }
    }
}

impl std::error::Error for LogError {}

/// A vault's whole log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Log {
    pub vault_id: String,
    pub entries: Vec<SignedEntry>,
}

/// What a verified log says about the vault.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogState {
    pub head: [u8; 32],
    pub seq: u64,
    pub format: u32,
    pub epoch: u32,
    /// Who each key epoch is sealed to, as signed in the log.
    pub epochs: BTreeMap<u32, BTreeSet<String>>,
    /// Highest version written per `item#field`.
    pub versions: HashMap<String, u32>,
    /// Latest MAC per item from `Meta` entries.
    pub macs: HashMap<String, [u8; 32]>,
    pub members: HashMap<Signer, sign::VerifyingKey>,
}

impl Log {
    /// Starts a log with its genesis entry, signed by the first device.
    pub fn genesis(
        vault_id: &str,
        name: &str,
        device: &str,
        device_key: &sign::SigningKey,
        recovery_key: &sign::VerifyingKey,
        time: i64,
    ) -> Log {
        let entry = Entry {
            seq: 0,
            prev: [0; 32],
            time,
            signer: Signer::Device(device.to_owned()),
            body: Body::Genesis {
                vault_id: vault_id.to_owned(),
                name: name.to_owned(),
                format: crate::format::FORMAT,
                device: device.to_owned(),
                device_key: *device_key.verifying_key().as_bytes(),
                recovery_key: *recovery_key.as_bytes(),
            },
        };
        let sig = device_key.sign(ns::LOG_ENTRY, &entry.signed_content(vault_id));
        Log {
            vault_id: vault_id.to_owned(),
            entries: vec![SignedEntry { entry, sig }],
        }
    }

    /// Appends an entry signed by `key`. Verify before appending in real use;
    /// this checks the result so a bad append never persists.
    pub fn append(
        &mut self,
        signer: Signer,
        key: &sign::SigningKey,
        time: i64,
        body: Body,
    ) -> Result<&SignedEntry, LogError> {
        let state = self.verify()?;
        let entry = Entry {
            seq: state.seq + 1,
            prev: state.head,
            time,
            signer,
            body,
        };
        let sig = key.sign(ns::LOG_ENTRY, &entry.signed_content(&self.vault_id));
        self.entries.push(SignedEntry { entry, sig });
        if let Err(e) = self.verify() {
            self.entries.pop();
            return Err(e);
        }
        Ok(&self.entries[self.entries.len() - 1])
    }

    /// Checks every rule and returns the vault's state.
    pub fn verify(&self) -> Result<LogState, LogError> {
        let first = self.entries.first().ok_or(LogError::NoGenesis)?;
        let Body::Genesis {
            vault_id,
            format,
            device,
            device_key,
            recovery_key,
            ..
        } = &first.entry.body
        else {
            return Err(LogError::NoGenesis);
        };
        if *vault_id != self.vault_id || first.entry.seq != 0 || first.entry.prev != [0; 32] {
            return Err(LogError::NoGenesis);
        }
        let mut members = HashMap::new();
        let dk = sign::VerifyingKey::from_bytes(device_key).map_err(|_| LogError::Signature(0))?;
        let rk =
            sign::VerifyingKey::from_bytes(recovery_key).map_err(|_| LogError::Signature(0))?;
        members.insert(Signer::Device(device.clone()), dk);
        members.insert(Signer::Recovery, rk);
        let mut state = LogState {
            head: [0; 32],
            seq: 0,
            format: *format,
            epoch: 1,
            epochs: BTreeMap::from([(
                1,
                BTreeSet::from([device.clone(), super::RECOVERY.to_owned()]),
            )]),
            versions: HashMap::new(),
            macs: HashMap::new(),
            members,
        };
        for (i, se) in self.entries.iter().enumerate() {
            let e = &se.entry;
            if i > 0 && (e.seq != state.seq + 1 || e.prev != state.head) {
                return Err(LogError::Chain(e.seq));
            }
            if i > 0 && matches!(e.body, Body::Genesis { .. }) {
                return Err(LogError::Chain(e.seq));
            }
            let key = state
                .members
                .get(&e.signer)
                .ok_or(LogError::Signature(e.seq))?;
            key.verify(ns::LOG_ENTRY, &e.signed_content(&self.vault_id), &se.sig)
                .map_err(|_: CryptoError| LogError::Signature(e.seq))?;
            match &e.body {
                Body::Write { path, version, .. } => {
                    let cur = state.versions.get(path).copied().unwrap_or(0);
                    if *version <= cur {
                        return Err(LogError::Backwards(e.seq));
                    }
                    state.versions.insert(path.clone(), *version);
                }
                Body::Format { format } => {
                    if *format < state.format {
                        return Err(LogError::Backwards(e.seq));
                    }
                    state.format = *format;
                }
                Body::Epoch { epoch, recipients } => {
                    if *epoch <= state.epoch {
                        return Err(LogError::Backwards(e.seq));
                    }
                    let set: BTreeSet<String> = recipients.iter().cloned().collect();
                    let member = |id: &String| {
                        id == super::RECOVERY
                            || state.members.contains_key(&Signer::Device(id.clone()))
                    };
                    if Some(*epoch) != state.epoch.checked_add(1)
                        || set.len() != recipients.len()
                        || !set.iter().all(member)
                    {
                        return Err(LogError::Epoch(e.seq));
                    }
                    state.epoch = *epoch;
                    state.epochs.insert(*epoch, set);
                }
                Body::Meta { item, mac } => {
                    state.macs.insert(item.clone(), *mac);
                }
                Body::Delete { item } => {
                    state.macs.remove(item);
                }
                Body::Genesis { .. } | Body::Purge { .. } | Body::Restore { .. } => {}
            }
            state.seq = e.seq;
            state.head = e.hash(&self.vault_id);
        }
        Ok(state)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.raw(MAGIC)
            .u8(VERSION)
            .str(&self.vault_id)
            .u32(self.entries.len() as u32);
        for se in &self.entries {
            // Stored as signed content + signature, so parsing re-derives
            // exactly what was signed.
            w.bytes(&se.entry.signed_content(&self.vault_id))
                .raw(&se.sig);
        }
        w.finish()
    }

    pub fn parse(b: &[u8]) -> Result<Log, LogError> {
        let bad = |_| LogError::Malformed;
        let mut r = Reader::new(b);
        if r.raw(4).map_err(bad)? != MAGIC || r.u8().map_err(bad)? != VERSION {
            return Err(LogError::Malformed);
        }
        let vault_id = r.str().map_err(bad)?.to_owned();
        let n = r.u32().map_err(bad)?;
        let mut entries = Vec::new();
        for _ in 0..n {
            let content = r.bytes().map_err(bad)?;
            let sig = r.array().map_err(bad)?;
            let mut c = Reader::new(content);
            if c.str().map_err(bad)? != vault_id {
                return Err(LogError::Malformed);
            }
            let seq = c.u64().map_err(bad)?;
            let prev = c.array().map_err(bad)?;
            let time = c.i64().map_err(bad)?;
            let signer = match c.u8().map_err(bad)? {
                1 => Signer::Device(c.str().map_err(bad)?.to_owned()),
                2 => Signer::Recovery,
                _ => return Err(LogError::Malformed),
            };
            let body = Body::decode(&mut c).map_err(bad)?;
            c.end().map_err(bad)?;
            entries.push(SignedEntry {
                entry: Entry {
                    seq,
                    prev,
                    time,
                    signer,
                    body,
                },
                sig,
            });
        }
        r.end().map_err(bad)?;
        Ok(Log { vault_id, entries })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const VID: &str = "vlt_aaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn setup() -> (Log, sign::SigningKey, sign::SigningKey) {
        let dev = sign::SigningKey::generate().unwrap();
        let rec = sign::SigningKey::generate().unwrap();
        let log = Log::genesis(VID, "personal", "dev_a", &dev, &rec.verifying_key(), 1000);
        (log, dev, rec)
    }

    fn write(path: &str, v: u32) -> Body {
        Body::Write {
            path: path.into(),
            version: v,
            sealed_hash: [v as u8; 32],
        }
    }

    #[test]
    fn append_verify_round_trip() {
        let (mut log, dev, rec) = setup();
        let me = Signer::Device("dev_a".into());
        log.append(me.clone(), &dev, 1001, write("github#password", 1))
            .unwrap();
        log.append(me.clone(), &dev, 1002, write("github#password", 2))
            .unwrap();
        log.append(
            Signer::Recovery,
            &rec,
            1003,
            Body::Epoch {
                epoch: 2,
                recipients: vec!["dev_a".into()],
            },
        )
        .unwrap();
        let st = log.verify().unwrap();
        assert_eq!(st.seq, 3);
        assert_eq!(st.versions["github#password"], 2);
        assert_eq!(st.epoch, 2);
        let parsed = Log::parse(&log.to_bytes()).unwrap();
        assert_eq!(parsed, log);
        assert_eq!(parsed.verify().unwrap(), st);
    }

    #[test]
    fn versions_never_go_backwards() {
        let (mut log, dev, _) = setup();
        let me = Signer::Device("dev_a".into());
        log.append(me.clone(), &dev, 1, write("a#b", 3)).unwrap();
        assert_eq!(
            log.append(me.clone(), &dev, 2, write("a#b", 3))
                .unwrap_err(),
            LogError::Backwards(2)
        );
        assert_eq!(
            log.append(me.clone(), &dev, 2, write("a#b", 2))
                .unwrap_err(),
            LogError::Backwards(2)
        );
        assert_eq!(log.entries.len(), 2, "refused entries are not kept");
        assert!(log.append(me, &dev, 2, Body::Format { format: 0 }).is_err());
    }

    #[test]
    fn strangers_cannot_sign() {
        let (mut log, _, _) = setup();
        let mallory = sign::SigningKey::generate().unwrap();
        assert_eq!(
            log.append(Signer::Device("dev_a".into()), &mallory, 1, write("a#b", 1))
                .unwrap_err(),
            LogError::Signature(1)
        );
        assert_eq!(
            log.append(Signer::Device("dev_m".into()), &mallory, 1, write("a#b", 1))
                .unwrap_err(),
            LogError::Signature(1)
        );
    }

    #[test]
    fn dropped_reordered_or_edited_entries_are_caught() {
        let (mut log, dev, _) = setup();
        let me = Signer::Device("dev_a".into());
        for v in 1..=3 {
            log.append(me.clone(), &dev, v.into(), write("a#b", v))
                .unwrap();
        }
        let mut dropped = log.clone();
        dropped.entries.remove(2);
        assert_eq!(dropped.verify().unwrap_err(), LogError::Chain(3));
        let mut swapped = log.clone();
        swapped.entries.swap(1, 2);
        assert!(swapped.verify().is_err());
        let mut edited = log.clone();
        edited.entries[2].entry.time = 999;
        assert_eq!(edited.verify().unwrap_err(), LogError::Signature(2));
        let mut other_vault = log.clone();
        other_vault.vault_id = "vlt_bbbbbbbbbbbbbbbbbbbbbbbbbb".into();
        assert_eq!(other_vault.verify().unwrap_err(), LogError::NoGenesis);
        // Truncating the tail is not detectable from the log alone. The
        // signed pointer names the log's seq and head hash, and the
        // high-water mark refuses an older pointer (see pointer.rs).
        let mut truncated = log.clone();
        truncated.entries.pop();
        let short = truncated.verify().unwrap();
        let full = log.verify().unwrap();
        let p = super::super::Pointer {
            vault_id: VID.into(),
            seq: full.seq,
            log_head: full.head,
            epoch: full.epoch,
            parent: [0; 32],
            manifest: [0; 32],
            format: 1,
            device: "dev_a".into(),
        };
        assert!(p.matches_log(&full));
        assert!(!p.matches_log(&short));
    }

    #[test]
    fn parse_refuses_garbage() {
        let (log, _, _) = setup();
        let mut b = log.to_bytes();
        b.push(0);
        assert_eq!(Log::parse(&b).unwrap_err(), LogError::Malformed);
        assert_eq!(Log::parse(b"SKLG").unwrap_err(), LogError::Malformed);
        assert_eq!(Log::parse(&[]).unwrap_err(), LogError::Malformed);
    }

    #[test]
    fn epochs_count_up_by_one_and_go_to_members() {
        let (log, dev, rec) = setup();
        let st = log.verify().unwrap();
        assert_eq!(st.epoch, 1);
        assert_eq!(
            st.epochs[&1],
            BTreeSet::from(["dev_a".to_owned(), "recovery".to_owned()])
        );
        let epoch = |n: u32, to: &[&str]| Body::Epoch {
            epoch: n,
            recipients: to.iter().map(|s| (*s).to_owned()).collect(),
        };
        let me = Signer::Device("dev_a".into());
        let mut skip = log.clone();
        assert_eq!(
            skip.append(me.clone(), &dev, 2, epoch(5, &["dev_a"]))
                .unwrap_err(),
            LogError::Epoch(1)
        );
        let mut stranger = log.clone();
        assert_eq!(
            stranger
                .append(me.clone(), &dev, 2, epoch(2, &["dev_a", "dev_evil"]))
                .unwrap_err(),
            LogError::Epoch(1)
        );
        let mut twice = log.clone();
        assert_eq!(
            twice
                .append(me.clone(), &dev, 2, epoch(2, &["dev_a", "dev_a"]))
                .unwrap_err(),
            LogError::Epoch(1)
        );
        let mut ok = log.clone();
        ok.append(Signer::Recovery, &rec, 2, epoch(2, &["dev_a", "recovery"]))
            .unwrap();
        assert_eq!(ok.verify().unwrap().epoch, 2);
    }
}
