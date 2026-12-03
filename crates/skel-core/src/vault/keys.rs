//! Vault keys and epochs (ADR-001 Q2, D31, D32).
//!
//! Each epoch has one random 256-bit vault key. It is sealed to every current
//! device plus the recovery key. Keys chain backwards: the key of epoch N
//! also seals the key of epoch N-1, so any current device can read history.
//!
//! Record layout (`SKVK` v1): magic, version, vault id, then each epoch as
//! `epoch ‖ recipients ‖ previous key sealed under this one`.

use std::collections::{BTreeMap, BTreeSet};

use zeroize::Zeroizing;

use crate::crypto::{
    CryptoError, KEY_LEN, Key, NONCE_LEN, TAG_LEN, aead_open, aead_seal, fill_random, lp, xwing,
};
use crate::wire::{Reader, Writer};

const MAGIC: &[u8; 4] = b"SKVK";
const VERSION: u8 = 1;
const CHAIN_CTX: &str = "skeletal/key-chain/v1";
/// Recipient id of the recovery key in sealed epochs.
pub const RECOVERY: &str = "recovery";

/// Unsealed vault keys for every epoch this device can reach.
#[derive(Clone)]
pub struct VaultKeys {
    vault_id: String,
    keys: BTreeMap<u32, Key>,
}

impl std::fmt::Debug for VaultKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "VaultKeys({}, epochs {:?})",
            self.vault_id,
            self.keys.keys().collect::<Vec<_>>()
        )
    }
}

impl VaultKeys {
    /// A new vault at epoch 1.
    pub fn new(vault_id: &str) -> Result<VaultKeys, CryptoError> {
        let mut keys = BTreeMap::new();
        keys.insert(1, Key::random()?);
        Ok(VaultKeys {
            vault_id: vault_id.to_owned(),
            keys,
        })
    }

    pub fn vault_id(&self) -> &str {
        &self.vault_id
    }

    pub fn current_epoch(&self) -> u32 {
        self.keys.keys().next_back().copied().unwrap_or(0)
    }

    pub fn current(&self) -> &Key {
        // A VaultKeys is never empty: `new` and `open` always add one.
        &self.keys[&self.current_epoch()]
    }

    pub fn get(&self, epoch: u32) -> Option<&Key> {
        self.keys.get(&epoch)
    }

    /// Starts a new epoch with a fresh key (device change, key refresh,
    /// TPM migration). Returns the new epoch number.
    pub fn rotate(&mut self) -> Result<u32, CryptoError> {
        let next = self
            .current_epoch()
            .checked_add(1)
            .ok_or(CryptoError::Malformed)?;
        self.keys.insert(next, Key::random()?);
        Ok(next)
    }
}

fn seal_context(vault_id: &str, epoch: u32) -> Vec<u8> {
    lp(&[b"vault-key", vault_id.as_bytes(), &epoch.to_be_bytes()])
}

fn chain_seal(
    newer: &Key,
    vault_id: &str,
    epoch: u32,
    older: &Key,
) -> Result<Vec<u8>, CryptoError> {
    let k = newer.derive(CHAIN_CTX, &seal_context(vault_id, epoch));
    let mut nonce = [0u8; NONCE_LEN];
    fill_random(&mut nonce)?;
    let mut buf = Zeroizing::new(*older.as_bytes());
    let tag = aead_seal(&k, &nonce, &seal_context(vault_id, epoch - 1), &mut buf[..])?;
    let mut out = nonce.to_vec();
    out.extend_from_slice(&buf[..]);
    out.extend_from_slice(&tag);
    Ok(out)
}

fn chain_open(newer: &Key, vault_id: &str, epoch: u32, blob: &[u8]) -> Result<Key, CryptoError> {
    if epoch < 2 || blob.len() != NONCE_LEN + KEY_LEN + TAG_LEN {
        return Err(CryptoError::Malformed);
    }
    let k = newer.derive(CHAIN_CTX, &seal_context(vault_id, epoch));
    let nonce: [u8; NONCE_LEN] = blob[..NONCE_LEN]
        .try_into()
        .map_err(|_| CryptoError::Malformed)?;
    let tag: [u8; TAG_LEN] = blob[NONCE_LEN + KEY_LEN..]
        .try_into()
        .map_err(|_| CryptoError::Malformed)?;
    let mut buf = Zeroizing::new([0u8; KEY_LEN]);
    buf.copy_from_slice(&blob[NONCE_LEN..NONCE_LEN + KEY_LEN]);
    aead_open(
        &k,
        &nonce,
        &seal_context(vault_id, epoch - 1),
        &mut buf[..],
        &tag,
    )?;
    Ok(Key::from_secret(&buf))
}

/// One epoch as stored: sealed to each recipient, plus the chain link.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedEpoch {
    pub epoch: u32,
    /// (recipient id, sealed key): device ids and [`RECOVERY`].
    pub recipients: Vec<(String, Vec<u8>)>,
    /// The previous epoch's key sealed under this one (absent for epoch 1).
    pub prev: Option<Vec<u8>>,
}

/// The stored key record of one vault.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedKeys {
    pub vault_id: String,
    pub epochs: Vec<SealedEpoch>,
}

impl SealedKeys {
    /// Seals the current epoch to `recipients` and links it to the one
    /// before. Earlier epochs keep their sealed records unchanged.
    pub fn seal(
        keys: &VaultKeys,
        previous: Option<&SealedKeys>,
        recipients: &[(&str, &xwing::PublicKey)],
    ) -> Result<SealedKeys, CryptoError> {
        let epoch = keys.current_epoch();
        let ctx = seal_context(&keys.vault_id, epoch);
        let mut sealed = Vec::with_capacity(recipients.len());
        for (id, pk) in recipients {
            sealed.push((
                (*id).to_owned(),
                xwing::seal_to(pk, &ctx, keys.current().as_bytes())?,
            ));
        }
        let prev = match keys.get(epoch.wrapping_sub(1)) {
            Some(older) if epoch > 1 => {
                Some(chain_seal(keys.current(), &keys.vault_id, epoch, older)?)
            }
            _ => None,
        };
        let mut epochs: Vec<SealedEpoch> = previous
            .map(|p| {
                p.epochs
                    .iter()
                    .filter(|e| e.epoch < epoch)
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        epochs.push(SealedEpoch {
            epoch,
            recipients: sealed,
            prev,
        });
        Ok(SealedKeys {
            vault_id: keys.vault_id.clone(),
            epochs,
        })
    }

    /// Opens the newest epoch sealed to `me`, then walks the chain back to
    /// epoch 1.
    ///
    /// `signed` is who each epoch is sealed to, from the verified log
    /// ([`super::LogState::epochs`]). Anyone can seal a key to this
    /// device's public key, so a record is only trusted when it matches
    /// the log: no epoch above the log's, and the same recipients.
    pub fn open(
        &self,
        me_id: &str,
        me: &xwing::SecretKey,
        signed: &BTreeMap<u32, BTreeSet<String>>,
    ) -> Result<VaultKeys, CryptoError> {
        let mut by_epoch: Vec<&SealedEpoch> = self.epochs.iter().collect();
        by_epoch.sort_by_key(|e| std::cmp::Reverse(e.epoch));
        for (i, e) in by_epoch.iter().enumerate() {
            let ids: BTreeSet<String> = e.recipients.iter().map(|(id, _)| id.clone()).collect();
            let repeated = by_epoch.get(i + 1).is_some_and(|n| n.epoch == e.epoch);
            if repeated || ids.len() != e.recipients.len() || signed.get(&e.epoch) != Some(&ids) {
                return Err(CryptoError::Rejected);
            }
        }
        let (start, blob) = by_epoch
            .iter()
            .find_map(|e| {
                e.recipients
                    .iter()
                    .find(|(id, _)| id == me_id)
                    .map(|(_, b)| (e, b))
            })
            .ok_or(CryptoError::UnknownEpoch)?;
        // A record the store held back must not leave this device on an
        // older key than the log says it has.
        let newest_for_me = signed
            .iter()
            .rev()
            .find(|(_, ids)| ids.contains(me_id))
            .map(|(e, _)| *e);
        if newest_for_me != Some(start.epoch) {
            return Err(CryptoError::Rejected);
        }
        // Epochs start at 1; the log never signs a 0, but don't rely on it.
        if start.epoch == 0 {
            return Err(CryptoError::Malformed);
        }
        let raw = xwing::open_from(me, &seal_context(&self.vault_id, start.epoch), blob)?;
        let raw: &[u8; KEY_LEN] = raw[..].try_into().map_err(|_| CryptoError::Malformed)?;
        let mut keys = BTreeMap::new();
        keys.insert(start.epoch, Key::from_secret(raw));
        let mut epoch = start.epoch;
        // Every epoch down to 1 must be there and linked: a missing record
        // or a stripped link is refused, not read as shorter history.
        while epoch > 1 {
            let link = by_epoch
                .iter()
                .find(|e| e.epoch == epoch)
                .and_then(|e| e.prev.as_ref())
                .ok_or(CryptoError::Malformed)?;
            let older = chain_open(&keys[&epoch], &self.vault_id, epoch, link)?;
            epoch -= 1;
            keys.insert(epoch, older);
        }
        Ok(VaultKeys {
            vault_id: self.vault_id.clone(),
            keys,
        })
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.raw(MAGIC)
            .u8(VERSION)
            .str(&self.vault_id)
            .u32(self.epochs.len() as u32);
        for e in &self.epochs {
            w.u32(e.epoch).u32(e.recipients.len() as u32);
            for (id, blob) in &e.recipients {
                w.str(id).bytes(blob);
            }
            match &e.prev {
                None => w.u8(0),
                Some(p) => w.u8(1).bytes(p),
            };
        }
        w.finish()
    }

    pub fn parse(b: &[u8]) -> Result<SealedKeys, CryptoError> {
        let bad = |_| CryptoError::Malformed;
        let mut r = Reader::new(b);
        if r.raw(4).map_err(bad)? != MAGIC || r.u8().map_err(bad)? != VERSION {
            return Err(CryptoError::Malformed);
        }
        let vault_id = r.str().map_err(bad)?.to_owned();
        let n = r.u32().map_err(bad)?;
        let mut epochs = Vec::new();
        for _ in 0..n.min(100_000) {
            let epoch = r.u32().map_err(bad)?;
            let m = r.u32().map_err(bad)?;
            let mut recipients = Vec::new();
            for _ in 0..m.min(10_000) {
                recipients.push((
                    r.str().map_err(bad)?.to_owned(),
                    r.bytes().map_err(bad)?.to_vec(),
                ));
            }
            let prev = match r.u8().map_err(bad)? {
                0 => None,
                1 => Some(r.bytes().map_err(bad)?.to_vec()),
                _ => return Err(CryptoError::Malformed),
            };
            epochs.push(SealedEpoch {
                epoch,
                recipients,
                prev,
            });
        }
        r.end().map_err(bad)?;
        Ok(SealedKeys { vault_id, epochs })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const VID: &str = "vlt_aaaaaaaaaaaaaaaaaaaaaaaaaa";

    /// What a verified log would say: epochs 1..=n, each sealed to `to`.
    fn signed(n: u32, to: &[&str]) -> BTreeMap<u32, BTreeSet<String>> {
        (1..=n)
            .map(|e| (e, to.iter().map(|s| (*s).to_owned()).collect()))
            .collect()
    }

    #[test]
    fn seal_open_and_chain() {
        let dev = xwing::SecretKey::generate().unwrap();
        let rec = xwing::SecretKey::generate().unwrap();
        let (dpk, rpk) = (dev.public_key(), rec.public_key());
        let keys = VaultKeys::new(VID).unwrap();
        let k1 = keys.current().clone();
        let s1 = SealedKeys::seal(&keys, None, &[("dev_a", &dpk), (RECOVERY, &rpk)]).unwrap();

        // Seal each epoch as it happens, linking it to the one before.
        let mut keys2 = VaultKeys::new(VID).unwrap();
        let mut s = SealedKeys::seal(&keys2, None, &[("dev_a", &dpk), (RECOVERY, &rpk)]).unwrap();
        for _ in 0..3 {
            keys2.rotate().unwrap();
            s = SealedKeys::seal(&keys2, Some(&s), &[("dev_a", &dpk), (RECOVERY, &rpk)]).unwrap();
        }
        let parsed = SealedKeys::parse(&s.to_bytes()).unwrap();
        assert_eq!(parsed, s);
        let opened = parsed
            .open("dev_a", &dev, &signed(4, &["dev_a", RECOVERY]))
            .unwrap();
        assert_eq!(opened.current_epoch(), 4);
        for e in 1..=4 {
            assert_eq!(opened.get(e), keys2.get(e), "epoch {e}");
        }
        let via_recovery = parsed
            .open(RECOVERY, &rec, &signed(4, &["dev_a", RECOVERY]))
            .unwrap();
        assert_eq!(via_recovery.get(1), keys2.get(1));

        // The first record still opens epoch 1 alone.
        assert_eq!(
            s1.open("dev_a", &dev, &signed(1, &["dev_a", RECOVERY]))
                .unwrap()
                .get(1),
            Some(&k1)
        );
    }

    #[test]
    fn removed_device_gets_no_new_epoch() {
        let a = xwing::SecretKey::generate().unwrap();
        let b = xwing::SecretKey::generate().unwrap();
        let mut keys = VaultKeys::new(VID).unwrap();
        let s1 = SealedKeys::seal(
            &keys,
            None,
            &[("dev_a", &a.public_key()), ("dev_b", &b.public_key())],
        )
        .unwrap();
        keys.rotate().unwrap();
        let s2 = SealedKeys::seal(&keys, Some(&s1), &[("dev_a", &a.public_key())]).unwrap();
        // b can still read epoch 1 (history it already had), never epoch 2.
        let mut log = signed(1, &["dev_a", "dev_b"]);
        log.insert(2, BTreeSet::from(["dev_a".to_owned()]));
        let b_keys = s2.open("dev_b", &b, &log).unwrap();
        assert_eq!(b_keys.current_epoch(), 1);
        assert!(b_keys.get(2).is_none());
        assert_eq!(s2.open("dev_a", &a, &log).unwrap().current_epoch(), 2);
    }

    #[test]
    fn wrong_key_and_tampering() {
        let a = xwing::SecretKey::generate().unwrap();
        let x = xwing::SecretKey::generate().unwrap();
        let keys = VaultKeys::new(VID).unwrap();
        let s = SealedKeys::seal(&keys, None, &[("dev_a", &a.public_key())]).unwrap();
        let log = signed(1, &["dev_a"]);
        assert_eq!(
            s.open("dev_a", &x, &log).unwrap_err(),
            CryptoError::Rejected
        );
        assert_eq!(
            s.open("dev_x", &a, &log).unwrap_err(),
            CryptoError::UnknownEpoch
        );
        // A record moved to another vault id fails.
        let moved = SealedKeys {
            vault_id: "vlt_bbbbbbbbbbbbbbbbbbbbbbbbbb".into(),
            ..s.clone()
        };
        assert!(moved.open("dev_a", &a, &log).is_err());
        let mut b = s.to_bytes();
        b.push(0);
        assert!(SealedKeys::parse(&b).is_err());
    }

    #[test]
    fn forged_records_are_refused() {
        let dev = xwing::SecretKey::generate().unwrap();
        let dpk = dev.public_key();
        let mut keys = VaultKeys::new(VID).unwrap();
        let s1 = SealedKeys::seal(&keys, None, &[("dev_a", &dpk)]).unwrap();
        let log = signed(1, &["dev_a"]);

        // Anyone with the public key can seal a key of their choosing to
        // epoch 2. The log only knows epoch 1, so it is refused.
        let mut attacker = keys.clone();
        attacker.rotate().unwrap();
        let forged = SealedKeys::seal(&attacker, Some(&s1), &[("dev_a", &dpk)]).unwrap();
        assert_eq!(
            forged.open("dev_a", &dev, &log).unwrap_err(),
            CryptoError::Rejected
        );

        // An epoch whose recipients differ from the signed list is refused.
        let extra = xwing::SecretKey::generate().unwrap().public_key();
        let wider = SealedKeys::seal(&keys, None, &[("dev_a", &dpk), ("dev_x", &extra)]).unwrap();
        assert_eq!(
            wider.open("dev_a", &dev, &log).unwrap_err(),
            CryptoError::Rejected
        );

        // A stripped link or a link on epoch 1 is refused, not read as
        // shorter history, and never underflows the epoch number.
        keys.rotate().unwrap();
        let s2 = SealedKeys::seal(&keys, Some(&s1), &[("dev_a", &dpk)]).unwrap();
        let log2 = signed(2, &["dev_a"]);
        assert!(s2.open("dev_a", &dev, &log2).is_ok());
        let mut stripped = s2.clone();
        stripped.epochs[1].prev = None;
        assert_eq!(
            stripped.open("dev_a", &dev, &log2).unwrap_err(),
            CryptoError::Malformed
        );
        // Holding back the newest record would leave the device on epoch 1.
        let mut held_back = s2.clone();
        held_back.epochs.pop();
        assert_eq!(
            held_back.open("dev_a", &dev, &log2).unwrap_err(),
            CryptoError::Rejected
        );
        // A gap in the chain (epoch 3 present, epoch 2 missing) is refused.
        keys.rotate().unwrap();
        let s3 = SealedKeys::seal(&keys, Some(&s2), &[("dev_a", &dpk)]).unwrap();
        let log3 = signed(3, &["dev_a"]);
        assert!(s3.open("dev_a", &dev, &log3).is_ok());
        let mut gap = s3.clone();
        gap.epochs.retain(|e| e.epoch != 2);
        assert_eq!(
            gap.open("dev_a", &dev, &log3).unwrap_err(),
            CryptoError::Malformed
        );
    }

    #[test]
    fn epoch_zero_is_refused() {
        let dev = xwing::SecretKey::generate().unwrap();
        let keys = VaultKeys::new(VID).unwrap();
        let mut zero = SealedKeys::seal(&keys, None, &[("dev_a", &dev.public_key())]).unwrap();
        zero.epochs[0].epoch = 0;
        // A log that (wrongly) signs epoch 0 to this device, so the
        // recipient checks pass and only the epoch rule can refuse it.
        let log: BTreeMap<u32, BTreeSet<String>> =
            [(0, ["dev_a".to_owned()].into())].into_iter().collect();
        assert_eq!(
            zero.open("dev_a", &dev, &log).unwrap_err(),
            CryptoError::Malformed
        );
    }

    #[test]
    fn debug_hides_keys() {
        let k = VaultKeys::new(VID).unwrap();
        let d = format!("{k:?}");
        assert!(d.contains("epochs [1]"));
        assert!(!d.contains("Key("));
    }
}
