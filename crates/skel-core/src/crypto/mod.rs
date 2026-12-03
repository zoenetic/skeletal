//! Skeletal's cryptography (ADR-001, ADR-004 Q4, SPEC-001 section 5).
//!
//! - BLAKE3 for hashing, key derivation and keyed hashes, one context string
//!   per use ([`ctx`], A8).
//! - XChaCha20-Poly1305 with random 192-bit nonces for every encryption.
//! - X-Wing (ML-KEM-768 + X25519) to seal keys to devices, exactly per the
//!   IETF draft ([`xwing`]).
//! - Ed25519 with strict verification for software devices and the recovery
//!   key ([`sign`]).
//!
//! Everything secret zeroizes on drop and never prints in `Debug`.

pub mod b64;
pub mod commit;
pub mod seal;
pub mod sign;
pub mod xwing;

use chacha20poly1305::aead::{AeadInOut, KeyInit};
use chacha20poly1305::{Tag, XChaCha20Poly1305, XNonce};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// BLAKE3 context strings, one per use (ADR-001 Q5a, A8). Never reuse one
/// for a different purpose; add a new one instead.
pub mod ctx {
    /// Per-value key from the vault key (SPEC-001 5.2).
    pub const VALUE_KEY: &str = "skeletal/value/v1";
    /// Prefix of value commitments (ADR-001 Q5b). Hashed, not a KDF context.
    pub const COMMIT: &[u8] = b"skeletal/commit/v1";
    /// Key that seals a vault key to one X-Wing recipient.
    pub const RECIPIENT_SEAL: &str = "skeletal/recipient-seal/v1";
}

/// Signing namespaces, one per message type (ADR-001 Q5d, X-6).
pub mod ns {
    pub const LOG_ENTRY: &str = "skeletal/entry/v1";
    pub const POINTER: &str = "skeletal/pointer/v1";
    pub const DEVICE_LIST: &str = "skeletal/device-list/v1";
}

/// Length of symmetric keys and hashes.
pub const KEY_LEN: usize = 32;
/// XChaCha20 nonce length.
pub const NONCE_LEN: usize = 24;
/// Poly1305 tag length.
pub const TAG_LEN: usize = 16;

/// Crypto failures. Deliberately vague: callers learn that something
/// didn't verify, never which byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryptoError {
    /// Malformed input (wrong length, prefix or encoding).
    Malformed,
    /// Authentication failed: wrong key, wrong place, or tampered.
    Rejected,
    /// The value needs a key epoch we don't have.
    UnknownEpoch,
    /// A public key failed validation (FIPS 203 check).
    BadPublicKey,
    /// The OS random source failed.
    Random,
}

impl std::fmt::Display for CryptoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            CryptoError::Malformed => "malformed data",
            CryptoError::Rejected => "didn't verify (wrong key, moved, or tampered with)",
            CryptoError::UnknownEpoch => "needs a key this device doesn't have",
            CryptoError::BadPublicKey => "invalid public key",
            CryptoError::Random => "the system random source failed",
        })
    }
}

impl std::error::Error for CryptoError {}

/// A 256-bit symmetric key (a vault key for one epoch, or a derived key).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Key([u8; KEY_LEN]);

/// Keys compare in constant time.
impl subtle::ConstantTimeEq for Key {
    fn ct_eq(&self, other: &Key) -> subtle::Choice {
        self.0.ct_eq(&other.0)
    }
}

impl PartialEq for Key {
    fn eq(&self, other: &Key) -> bool {
        subtle::ConstantTimeEq::ct_eq(self, other).into()
    }
}

impl Eq for Key {}

impl Key {
    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Key {
        Key(bytes)
    }

    /// Copies a key out of a buffer the caller wipes (such as a
    /// `Zeroizing` array), without leaving another copy behind.
    pub fn from_secret(bytes: &[u8; KEY_LEN]) -> Key {
        let mut k = Key([0; KEY_LEN]);
        k.0.copy_from_slice(bytes);
        k
    }

    /// A fresh random key from the OS.
    pub fn random() -> Result<Key, CryptoError> {
        let mut k = [0u8; KEY_LEN];
        fill_random(&mut k)?;
        Ok(Key(k))
    }

    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }

    /// BLAKE3 `derive_key(context, self ‖ input)`.
    pub fn derive(&self, context: &str, input: &[u8]) -> Key {
        let mut h = blake3::Hasher::new_derive_key(context);
        h.update(&self.0);
        h.update(input);
        Key(*h.finalize().as_bytes())
    }
}

impl std::fmt::Debug for Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Key(..)")
    }
}

/// Fills `buf` from the OS random source only (K3).
pub fn fill_random(buf: &mut [u8]) -> Result<(), CryptoError> {
    getrandom::fill(buf).map_err(|_| CryptoError::Random)
}

/// Appends `part` prefixed with its length as u32 big-endian (P1), so
/// "ab" + "c" never encodes like "a" + "bc". A part over 4 GiB can't be
/// framed, so it stops the process rather than break that guarantee.
pub fn put_lp(out: &mut Vec<u8>, part: &[u8]) {
    let Ok(len) = u32::try_from(part.len()) else {
        panic!("length-prefixed part over 4 GiB");
    };
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(part);
}

/// Length-prefixed concatenation of `parts`.
pub fn lp(parts: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::with_capacity(parts.iter().map(|p| p.len() + 4).sum());
    for p in parts {
        put_lp(&mut out, p);
    }
    out
}

/// XChaCha20-Poly1305 encrypt in place; returns the tag.
pub fn aead_seal(
    key: &Key,
    nonce: &[u8; NONCE_LEN],
    ad: &[u8],
    buf: &mut [u8],
) -> Result<[u8; TAG_LEN], CryptoError> {
    let cipher = XChaCha20Poly1305::new(key.as_bytes().into());
    let tag = cipher
        .encrypt_inout_detached(&XNonce::from(*nonce), ad, buf.into())
        .map_err(|_| CryptoError::Malformed)?;
    Ok(tag.into())
}

/// XChaCha20-Poly1305 decrypt in place. On failure the buffer is zeroed.
pub fn aead_open(
    key: &Key,
    nonce: &[u8; NONCE_LEN],
    ad: &[u8],
    buf: &mut [u8],
    tag: &[u8; TAG_LEN],
) -> Result<(), CryptoError> {
    let cipher = XChaCha20Poly1305::new(key.as_bytes().into());
    let r = cipher.decrypt_inout_detached(&XNonce::from(*nonce), ad, buf.into(), &Tag::from(*tag));
    if r.is_err() {
        buf.zeroize();
        return Err(CryptoError::Rejected);
    }
    Ok(())
}

/// Secret bytes that zeroize on drop.
pub type Secret = Zeroizing<Vec<u8>>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn length_prefixes_separate_components() {
        assert_ne!(lp(&[b"ab", b"c"]), lp(&[b"a", b"bc"]));
        assert_eq!(lp(&[b"", b"x"]), vec![0, 0, 0, 0, 0, 0, 0, 1, b'x']);
    }

    #[test]
    fn key_debug_hides_bytes() {
        let k = Key::from_bytes([7; 32]);
        assert_eq!(format!("{k:?}"), "Key(..)");
    }

    #[test]
    fn contexts_are_distinct() {
        let k = Key::from_bytes([1; 32]);
        assert_ne!(
            k.derive(ctx::VALUE_KEY, b"x"),
            k.derive(ctx::RECIPIENT_SEAL, b"x")
        );
    }

    #[test]
    fn aead_round_trip_and_tamper() {
        let k = Key::from_bytes([3; 32]);
        let n = [9; 24];
        let mut buf = b"hello".to_vec();
        let tag = aead_seal(&k, &n, b"ad", &mut buf).unwrap();
        assert_ne!(buf, b"hello");
        let mut ok = buf.clone();
        aead_open(&k, &n, b"ad", &mut ok, &tag).unwrap();
        assert_eq!(ok, b"hello");
        let mut bad = buf.clone();
        assert_eq!(
            aead_open(&k, &n, b"AD", &mut bad, &tag),
            Err(CryptoError::Rejected)
        );
        assert!(bad.iter().all(|b| *b == 0));
    }
}
