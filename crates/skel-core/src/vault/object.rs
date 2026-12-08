//! Sealed objects (SPEC-002 section 1): snapshots, backups and manifests,
//! sealed with the vault key and named by the BLAKE3 hash of the sealed
//! bytes (S2).
//!
//! Layout: `"SKOB" ‖ 0x01 ‖ epoch (u32) ‖ nonce (24) ‖ ciphertext ‖ tag`.
//! Key: `derive_key("skeletal/object/v1", vault_key ‖ lp(vault id, kind))`.
//! The header is the associated data. Plaintext is padded to the next power
//! of two (at least 1 KiB, then 64 KiB steps), so sizes don't reveal how
//! many items a vault holds (F8).

use zeroize::Zeroizing;

use crate::crypto::{
    CryptoError, NONCE_LEN, Secret, TAG_LEN, aead_open, aead_seal, fill_random, lp,
};

use super::keys::VaultKeys;

const MAGIC: &[u8; 4] = b"SKOB";
const VERSION: u8 = 1;
const HEADER_LEN: usize = 4 + 1 + 4 + NONCE_LEN;
const CTX: &str = "skeletal/object/v1";

/// What an object holds. Part of its key, so one kind can't pose as another.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Snapshot,
    History,
    Log,
    Backup,
    Manifest,
}

impl Kind {
    fn as_str(self) -> &'static str {
        match self {
            Kind::Snapshot => "snapshot",
            Kind::History => "history",
            Kind::Log => "log",
            Kind::Backup => "backup",
            Kind::Manifest => "manifest",
        }
    }
}

/// Padded length for `n` plaintext bytes (plus the 4-byte length prefix).
pub fn padded_len(n: usize) -> usize {
    let min = n + 4;
    if min <= 1024 {
        1024
    } else if min <= 64 * 1024 {
        min.next_power_of_two()
    } else {
        min.div_ceil(64 * 1024) * 64 * 1024
    }
}

/// The object's name: BLAKE3 of its sealed bytes.
pub fn name(sealed: &[u8]) -> [u8; 32] {
    *blake3::hash(sealed).as_bytes()
}

pub fn seal(keys: &VaultKeys, kind: Kind, data: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let n = u32::try_from(data.len()).map_err(|_| CryptoError::Malformed)?;
    let epoch = keys.current_epoch();
    let key = keys.current().derive(
        CTX,
        &lp(&[keys.vault_id().as_bytes(), kind.as_str().as_bytes()]),
    );
    let mut nonce = [0u8; NONCE_LEN];
    fill_random(&mut nonce)?;
    let mut out = Vec::with_capacity(HEADER_LEN + padded_len(data.len()) + TAG_LEN);
    out.extend_from_slice(MAGIC);
    out.push(VERSION);
    out.extend_from_slice(&epoch.to_be_bytes());
    out.extend_from_slice(&nonce);
    let mut buf = Zeroizing::new(Vec::with_capacity(padded_len(data.len())));
    buf.extend_from_slice(&n.to_be_bytes());
    buf.extend_from_slice(data);
    buf.resize(padded_len(data.len()), 0);
    let tag = aead_seal(&key, &nonce, &out[..HEADER_LEN], &mut buf)?;
    out.extend_from_slice(&buf);
    out.extend_from_slice(&tag);
    Ok(out)
}

pub fn open(keys: &VaultKeys, kind: Kind, sealed: &[u8]) -> Result<Secret, CryptoError> {
    if sealed.len() < HEADER_LEN + 1024 + TAG_LEN || &sealed[..4] != MAGIC || sealed[4] != VERSION {
        return Err(CryptoError::Malformed);
    }
    let epoch = u32::from_be_bytes([sealed[5], sealed[6], sealed[7], sealed[8]]);
    let vault_key = keys.get(epoch).ok_or(CryptoError::UnknownEpoch)?;
    let key = vault_key.derive(
        CTX,
        &lp(&[keys.vault_id().as_bytes(), kind.as_str().as_bytes()]),
    );
    let nonce: [u8; NONCE_LEN] = sealed[9..HEADER_LEN]
        .try_into()
        .map_err(|_| CryptoError::Malformed)?;
    let (body, tag) = sealed[HEADER_LEN..].split_at(sealed.len() - HEADER_LEN - TAG_LEN);
    let tag: [u8; TAG_LEN] = tag.try_into().map_err(|_| CryptoError::Malformed)?;
    let mut buf = Zeroizing::new(body.to_vec());
    aead_open(&key, &nonce, &sealed[..HEADER_LEN], &mut buf, &tag)?;
    let n = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    if n + 4 > buf.len() || padded_len(n) != buf.len() || buf[4 + n..].iter().any(|b| *b != 0) {
        return Err(CryptoError::Rejected);
    }
    Ok(Zeroizing::new(buf[4..4 + n].to_vec()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_padding_and_binding() {
        let mut keys = VaultKeys::new("vlt_aaaaaaaaaaaaaaaaaaaaaaaaaa").unwrap();
        let small = seal(&keys, Kind::Snapshot, b"tiny").unwrap();
        let bigger = seal(&keys, Kind::Snapshot, &[1; 900]).unwrap();
        assert_eq!(small.len(), bigger.len(), "padded to the same bucket");
        assert_eq!(&open(&keys, Kind::Snapshot, &small).unwrap()[..], b"tiny");
        assert_eq!(
            open(&keys, Kind::Backup, &small).unwrap_err(),
            CryptoError::Rejected
        );
        keys.rotate().unwrap();
        // Old objects still open after a new epoch.
        assert_eq!(&open(&keys, Kind::Snapshot, &small).unwrap()[..], b"tiny");
        let other = VaultKeys::new("vlt_aaaaaaaaaaaaaaaaaaaaaaaaaa").unwrap();
        assert!(open(&other, Kind::Snapshot, &small).is_err());
        let mut t = small.clone();
        t[7] ^= 1;
        assert!(open(&keys, Kind::Snapshot, &t).is_err());
        assert_ne!(name(&small), name(&bigger));
        assert_eq!(padded_len(1021), 2048);
        assert_eq!(padded_len(70_000), 128 * 1024);
    }
}
