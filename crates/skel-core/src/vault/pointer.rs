//! The signed "latest" pointer and the high-water mark (SPEC-002 section 2,
//! S1, plan I4).
//!
//! A pointer binds vault id, sequence number, key epoch, parent pointer,
//! manifest and highest format, signed by a member device. Devices keep the
//! highest `seq` they've seen per vault and refuse anything lower, so a
//! store (or a synced folder) can't roll a vault back to an older state.

use crate::crypto::{CryptoError, ns, sign};
use crate::wire::{Reader, Writer};

const MAGIC: &[u8; 4] = b"SKPT";
const VERSION: u8 = 1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pointer {
    pub vault_id: String,
    /// The log's last sequence number.
    pub seq: u64,
    /// The log's head hash, so a store can't serve a truncated log.
    pub log_head: [u8; 32],
    pub epoch: u32,
    /// Hash of the previous pointer's signed content; zeros for the first.
    pub parent: [u8; 32],
    /// Hash of the manifest object.
    pub manifest: [u8; 32],
    pub format: u32,
    pub device: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedPointer {
    pub pointer: Pointer,
    pub sig: [u8; 64],
}

/// Why a pointer was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PointerError {
    Malformed,
    WrongVault,
    BadSignature,
    /// Older than what this device has already seen: a rollback.
    Rollback {
        seen: u64,
        got: u64,
    },
    /// Same `seq` as one already seen but different content: the store
    /// showed different versions to different devices.
    Fork {
        seq: u64,
    },
    /// The pointer doesn't name a point in the verified log.
    LogMismatch,
}

impl std::fmt::Display for PointerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PointerError::Malformed => f.write_str("the vault pointer is damaged"),
            PointerError::WrongVault => f.write_str("the pointer belongs to another vault"),
            PointerError::BadSignature => {
                f.write_str("the pointer isn't signed by one of your devices")
            }
            PointerError::Rollback { seen, got } => write!(
                f,
                "the store shows an older version of this vault ({got}) than this device has seen ({seen})"
            ),
            PointerError::Fork { seq } => write!(
                f,
                "the store showed different versions of this vault at step {seq}"
            ),
            PointerError::LogMismatch => f.write_str("the vault log and its pointer don't match"),
        }
    }
}

impl std::error::Error for PointerError {}

impl Pointer {
    pub fn signed_content(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.raw(MAGIC).u8(VERSION).str(&self.vault_id).u64(self.seq);
        w.raw(&self.log_head).u32(self.epoch);
        w.raw(&self.parent)
            .raw(&self.manifest)
            .u32(self.format)
            .str(&self.device);
        w.finish()
    }

    pub fn hash(&self) -> [u8; 32] {
        *blake3::hash(&self.signed_content()).as_bytes()
    }

    /// True when this pointer names exactly this verified log: same last
    /// entry, same head hash, same key epoch. A log cut short or swapped
    /// for another fails this even when every entry in it is signed.
    pub fn matches_log(&self, state: &super::LogState) -> bool {
        self.seq == state.seq && self.log_head == state.head && self.epoch == state.epoch
    }

    /// True when this pointer names `log` or a point inside it. The log may
    /// be ahead of its pointer when a write stopped after the log landed;
    /// every entry is signed, so a longer log is fine and a shorter one
    /// never is. `state` must come from `log.verify()`.
    pub fn within_log(&self, log: &super::Log, state: &super::LogState) -> bool {
        if self.matches_log(state) {
            return true;
        }
        self.seq < state.seq && self.epoch <= state.epoch && log_has(log, self.seq, &self.log_head)
    }
}

/// True when entry `seq` of `log` hashes to `head`.
fn log_has(log: &super::Log, seq: u64, head: &[u8; 32]) -> bool {
    usize::try_from(seq)
        .ok()
        .and_then(|i| log.entries.get(i))
        .is_some_and(|e| e.entry.seq == seq && e.entry.hash(&log.vault_id) == *head)
}

impl Pointer {
    pub fn sign(self, key: &sign::SigningKey) -> SignedPointer {
        let sig = key.sign(ns::POINTER, &self.signed_content());
        SignedPointer { pointer: self, sig }
    }
}

impl SignedPointer {
    pub fn verify(&self, vault_id: &str, key: &sign::VerifyingKey) -> Result<(), PointerError> {
        if self.pointer.vault_id != vault_id {
            return Err(PointerError::WrongVault);
        }
        key.verify(ns::POINTER, &self.pointer.signed_content(), &self.sig)
            .map_err(|_: CryptoError| PointerError::BadSignature)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.bytes(&self.pointer.signed_content()).raw(&self.sig);
        w.finish()
    }

    pub fn parse(b: &[u8]) -> Result<SignedPointer, PointerError> {
        let bad = |_| PointerError::Malformed;
        let mut outer = Reader::new(b);
        let content = outer.bytes().map_err(bad)?;
        let sig = outer.array().map_err(bad)?;
        outer.end().map_err(bad)?;
        let mut r = Reader::new(content);
        if r.raw(4).map_err(bad)? != MAGIC || r.u8().map_err(bad)? != VERSION {
            return Err(PointerError::Malformed);
        }
        let pointer = Pointer {
            vault_id: r.str().map_err(bad)?.to_owned(),
            seq: r.u64().map_err(bad)?,
            log_head: r.array().map_err(bad)?,
            epoch: r.u32().map_err(bad)?,
            parent: r.array().map_err(bad)?,
            manifest: r.array().map_err(bad)?,
            format: r.u32().map_err(bad)?,
            device: r.str().map_err(bad)?.to_owned(),
        };
        r.end().map_err(bad)?;
        Ok(SignedPointer { pointer, sig })
    }
}

/// The highest pointer a device has accepted for one vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HighWater {
    pub seq: u64,
    pub hash: [u8; 32],
    /// The log head that pointer named, so a later log must contain it.
    pub log_head: [u8; 32],
}

impl HighWater {
    /// The only way to move the mark. Accepts `sp` when:
    /// - it is signed by `signer` for `vault_id` (the vault the caller
    ///   opened, not the id the pointer claims);
    /// - it names `log` or a point in it (`state` from `log.verify()`), so
    ///   a truncated or swapped log can't pass;
    /// - it isn't below the mark, and an equal `seq` is the same pointer;
    /// - the pointer right after the mark names it as parent, and for any
    ///   jump the log still holds the entry the mark saw, so the history
    ///   this device accepted can't be forked away.
    pub fn accept(
        current: Option<HighWater>,
        sp: &SignedPointer,
        signer: &sign::VerifyingKey,
        vault_id: &str,
        log: &super::Log,
        state: &super::LogState,
    ) -> Result<HighWater, PointerError> {
        sp.verify(vault_id, signer)?;
        let p = &sp.pointer;
        if !p.within_log(log, state) {
            return Err(PointerError::LogMismatch);
        }
        let new = HighWater {
            seq: p.seq,
            hash: p.hash(),
            log_head: p.log_head,
        };
        match current {
            None => Ok(new),
            Some(hw) if p.seq < hw.seq => Err(PointerError::Rollback {
                seen: hw.seq,
                got: p.seq,
            }),
            Some(hw) if p.seq == hw.seq && hw.hash != new.hash => {
                Err(PointerError::Fork { seq: p.seq })
            }
            Some(hw) if Some(p.seq) == hw.seq.checked_add(1) && p.parent != hw.hash => {
                Err(PointerError::Fork { seq: p.seq })
            }
            Some(hw) if !log_has(log, hw.seq, &hw.log_head) => {
                Err(PointerError::Fork { seq: hw.seq })
            }
            Some(_) => Ok(new),
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.u64(self.seq).raw(&self.hash).raw(&self.log_head);
        w.finish()
    }

    pub fn parse(b: &[u8]) -> Option<HighWater> {
        let mut r = Reader::new(b);
        let hw = HighWater {
            seq: r.u64().ok()?,
            hash: r.array().ok()?,
            log_head: r.array().ok()?,
        };
        r.end().ok()?;
        Some(hw)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::{Body, Log, LogState, Signer};

    const VID: &str = "vlt_aaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn ptr(seq: u64, manifest: u8) -> Pointer {
        Pointer {
            vault_id: VID.into(),
            seq,
            log_head: [seq as u8; 32],
            epoch: 1,
            parent: [0; 32],
            manifest: [manifest; 32],
            format: 1,
            device: "dev_a".into(),
        }
    }

    #[test]
    fn sign_verify_round_trip() {
        let k = sign::SigningKey::generate().unwrap();
        let sp = ptr(4, 1).sign(&k);
        sp.verify(VID, &k.verifying_key()).unwrap();
        let parsed = SignedPointer::parse(&sp.to_bytes()).unwrap();
        assert_eq!(parsed, sp);
        assert_eq!(
            parsed.verify("vlt_bbbbbbbbbbbbbbbbbbbbbbbbbb", &k.verifying_key()),
            Err(PointerError::WrongVault)
        );
        let other = sign::SigningKey::generate().unwrap();
        assert_eq!(
            parsed.verify(VID, &other.verifying_key()),
            Err(PointerError::BadSignature)
        );
        let mut forged = parsed.clone();
        forged.pointer.seq = 99;
        assert_eq!(
            forged.verify(VID, &k.verifying_key()),
            Err(PointerError::BadSignature)
        );
    }

    /// A signed log of `n + 1` entries; `mark` changes every entry after
    /// genesis, so two logs with different marks fork at seq 1.
    fn log_of(key: &sign::SigningKey, n: u64, mark: u8) -> (Log, LogState) {
        let recovery = sign::SigningKey::generate().unwrap().verifying_key();
        let mut log = Log::genesis(VID, "v", "dev_a", key, &recovery, 0);
        for _ in 0..n {
            log.append(
                Signer::Device("dev_a".into()),
                key,
                0,
                Body::Meta {
                    item: "x".into(),
                    mac: [mark; 32],
                },
            )
            .unwrap();
        }
        let state = log.verify().unwrap();
        (log, state)
    }

    fn at(log: &Log, seq: u64, manifest: u8, parent: [u8; 32]) -> Pointer {
        Pointer {
            log_head: log.entries[seq as usize].entry.hash(VID),
            parent,
            ..ptr(seq, manifest)
        }
    }

    #[test]
    fn high_water_mark() {
        let key = sign::SigningKey::generate().unwrap();
        let vk = key.verifying_key();
        let (log, state) = log_of(&key, 9, 0xaa);
        let accept = |hw, p: Pointer| HighWater::accept(hw, &p.sign(&key), &vk, VID, &log, &state);
        let hw = accept(None, at(&log, 5, 1, [0; 32])).unwrap();
        assert_eq!(
            accept(Some(hw), at(&log, 4, 1, [0; 32])),
            Err(PointerError::Rollback { seen: 5, got: 4 })
        );
        assert_eq!(
            accept(Some(hw), at(&log, 5, 2, [0; 32])),
            Err(PointerError::Fork { seq: 5 })
        );
        assert_eq!(accept(Some(hw), at(&log, 5, 1, [0; 32])).unwrap(), hw);
        // The next pointer must name the mark as its parent.
        assert_eq!(
            accept(Some(hw), at(&log, 6, 9, [0; 32])),
            Err(PointerError::Fork { seq: 6 })
        );
        assert_eq!(accept(Some(hw), at(&log, 6, 9, hw.hash)).unwrap().seq, 6);
        // A bigger jump is fine while the log still holds what the mark saw.
        assert_eq!(accept(Some(hw), at(&log, 9, 9, [0; 32])).unwrap().seq, 9);
        assert_eq!(HighWater::parse(&hw.to_bytes()), Some(hw));
        assert_eq!(HighWater::parse(&[1, 2]), None);
    }

    #[test]
    fn high_water_refuses_bad_pointers() {
        let key = sign::SigningKey::generate().unwrap();
        let vk = key.verifying_key();
        let (log, state) = log_of(&key, 9, 0xaa);
        let hw = HighWater::accept(
            None,
            &at(&log, 5, 1, [0; 32]).sign(&key),
            &vk,
            VID,
            &log,
            &state,
        )
        .unwrap();

        // An unverified pointer with a huge seq can't raise the mark.
        let other = sign::SigningKey::generate().unwrap();
        let forged = at(&log, 9, 1, [0; 32]).sign(&other);
        assert_eq!(
            HighWater::accept(Some(hw), &forged, &vk, VID, &log, &state),
            Err(PointerError::BadSignature)
        );

        // Signed by the right key but for another vault: checked against
        // the vault the caller opened, not the id the pointer claims.
        let elsewhere = Pointer {
            vault_id: "vlt_bbbbbbbbbbbbbbbbbbbbbbbbbb".into(),
            ..at(&log, 9, 1, [0; 32])
        };
        assert_eq!(
            HighWater::accept(Some(hw), &elsewhere.sign(&key), &vk, VID, &log, &state),
            Err(PointerError::WrongVault)
        );

        // A pointer past the end of a truncated log, or naming a head the
        // log doesn't have, is refused.
        let (short, short_state) = log_of(&key, 3, 0xaa);
        assert_eq!(
            HighWater::accept(
                None,
                &at(&log, 5, 1, [0; 32]).sign(&key),
                &vk,
                VID,
                &short,
                &short_state
            ),
            Err(PointerError::LogMismatch)
        );
        let wrong_head = Pointer {
            log_head: [7; 32],
            ..at(&log, 9, 1, [0; 32])
        };
        assert_eq!(
            HighWater::accept(Some(hw), &wrong_head.sign(&key), &vk, VID, &log, &state),
            Err(PointerError::LogMismatch)
        );

        // A jump onto a log that forked below the mark is refused, even
        // though that log is fully signed and the pointer names it.
        let (forked, forked_state) = log_of(&key, 9, 0xbb);
        let jump = at(&forked, 8, 1, [0; 32]).sign(&key);
        assert_eq!(
            HighWater::accept(Some(hw), &jump, &vk, VID, &forked, &forked_state),
            Err(PointerError::Fork { seq: 5 })
        );
    }
}
