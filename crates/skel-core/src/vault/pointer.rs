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
}

impl HighWater {
    /// Accepts `sp` if its signature checks out under `signer` and it is
    /// at or above the mark; returns the new mark. Taking the signed
    /// pointer means an unverified one can never raise the mark and lock
    /// the vault out. Equal `seq` must be the identical pointer, and the
    /// pointer right after the mark must name it as its parent. (Checking
    /// ancestry across bigger jumps needs the pointer history, which comes
    /// with multi-device sync.)
    pub fn accept(
        current: Option<HighWater>,
        sp: &SignedPointer,
        signer: &sign::VerifyingKey,
    ) -> Result<HighWater, PointerError> {
        sp.verify(&sp.pointer.vault_id, signer)?;
        let p = &sp.pointer;
        let new = HighWater {
            seq: p.seq,
            hash: p.hash(),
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
            Some(_) => Ok(new),
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.u64(self.seq).raw(&self.hash);
        w.finish()
    }

    pub fn parse(b: &[u8]) -> Option<HighWater> {
        let mut r = Reader::new(b);
        let hw = HighWater {
            seq: r.u64().ok()?,
            hash: r.array().ok()?,
        };
        r.end().ok()?;
        Some(hw)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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

    #[test]
    fn high_water_mark() {
        let key = sign::SigningKey::generate().unwrap();
        let vk = key.verifying_key();
        let signed = |p: Pointer| p.sign(&key);
        let hw = HighWater::accept(None, &signed(ptr(5, 1)), &vk).unwrap();
        assert_eq!(
            HighWater::accept(Some(hw), &signed(ptr(4, 1)), &vk),
            Err(PointerError::Rollback { seen: 5, got: 4 })
        );
        assert_eq!(
            HighWater::accept(Some(hw), &signed(ptr(5, 2)), &vk),
            Err(PointerError::Fork { seq: 5 })
        );
        assert_eq!(
            HighWater::accept(Some(hw), &signed(ptr(5, 1)), &vk).unwrap(),
            hw
        );
        // The next pointer must name the mark as its parent.
        assert_eq!(
            HighWater::accept(Some(hw), &signed(ptr(6, 9)), &vk),
            Err(PointerError::Fork { seq: 6 })
        );
        let child = Pointer {
            parent: hw.hash,
            ..ptr(6, 9)
        };
        assert_eq!(
            HighWater::accept(Some(hw), &signed(child), &vk)
                .unwrap()
                .seq,
            6
        );
        assert_eq!(
            HighWater::accept(Some(hw), &signed(ptr(9, 9)), &vk)
                .unwrap()
                .seq,
            9
        );
        // An unverified pointer with a huge seq can't raise the mark.
        let other = sign::SigningKey::generate().unwrap();
        let forged = ptr(u64::MAX, 1).sign(&other);
        assert_eq!(
            HighWater::accept(Some(hw), &forged, &vk),
            Err(PointerError::BadSignature)
        );
        assert_eq!(HighWater::parse(&hw.to_bytes()), Some(hw));
        assert_eq!(HighWater::parse(&[1, 2]), None);
    }
}
