//! Ed25519 signatures for software devices and the recovery key
//! (ADR-001 Q5c). Verification is strict (K3): no small-order keys, no
//! non-canonical signatures.
//!
//! Every message is signed under a namespace, one per message type
//! (ADR-001 Q5d): the signed bytes are `lp(namespace) ‖ lp(message)`.
//!
//! Signature bytes can be malleable in some schemes (ECDSA), so hash chains
//! must hash the signed content, never the signature (ADR-001 Q5c).

use ed25519_dalek::{Signature, Signer, SigningKey as EdSigning, VerifyingKey as EdVerifying};
use zeroize::{Zeroize, ZeroizeOnDrop};

use super::{CryptoError, fill_random, lp};

pub const PUBLIC_KEY_LEN: usize = 32;
pub const SIGNATURE_LEN: usize = 64;

/// An Ed25519 signing key held as its 32-byte seed.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SigningKey([u8; 32]);

impl std::fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("sign::SigningKey(..)")
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct VerifyingKey([u8; PUBLIC_KEY_LEN]);

impl std::fmt::Debug for VerifyingKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "sign::VerifyingKey({})",
            &blake3::hash(&self.0).to_hex()[..16]
        )
    }
}

fn signed_bytes(namespace: &str, message: &[u8]) -> Vec<u8> {
    lp(&[namespace.as_bytes(), message])
}

impl SigningKey {
    pub fn from_seed(seed: [u8; 32]) -> SigningKey {
        SigningKey(seed)
    }

    pub fn generate() -> Result<SigningKey, CryptoError> {
        let mut seed = [0u8; 32];
        fill_random(&mut seed)?;
        Ok(SigningKey(seed))
    }

    pub fn seed(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn verifying_key(&self) -> VerifyingKey {
        VerifyingKey(EdSigning::from_bytes(&self.0).verifying_key().to_bytes())
    }

    pub fn sign(&self, namespace: &str, message: &[u8]) -> [u8; SIGNATURE_LEN] {
        let key = EdSigning::from_bytes(&self.0);
        key.sign(&signed_bytes(namespace, message)).to_bytes()
    }
}

impl VerifyingKey {
    /// Parses a public key, refusing weak (small-order) points.
    pub fn from_bytes(bytes: &[u8]) -> Result<VerifyingKey, CryptoError> {
        let arr: [u8; PUBLIC_KEY_LEN] = bytes.try_into().map_err(|_| CryptoError::Malformed)?;
        let vk = EdVerifying::from_bytes(&arr).map_err(|_| CryptoError::BadPublicKey)?;
        if vk.is_weak() {
            return Err(CryptoError::BadPublicKey);
        }
        Ok(VerifyingKey(arr))
    }

    pub fn as_bytes(&self) -> &[u8; PUBLIC_KEY_LEN] {
        &self.0
    }

    pub fn verify(&self, namespace: &str, message: &[u8], sig: &[u8]) -> Result<(), CryptoError> {
        let sig: [u8; SIGNATURE_LEN] = sig.try_into().map_err(|_| CryptoError::Malformed)?;
        let vk = EdVerifying::from_bytes(&self.0).map_err(|_| CryptoError::BadPublicKey)?;
        vk.verify_strict(
            &signed_bytes(namespace, message),
            &Signature::from_bytes(&sig),
        )
        .map_err(|_| CryptoError::Rejected)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::ns;

    #[test]
    fn sign_and_verify() {
        let k = SigningKey::generate().unwrap();
        let vk = k.verifying_key();
        let sig = k.sign(ns::LOG_ENTRY, b"entry");
        vk.verify(ns::LOG_ENTRY, b"entry", &sig).unwrap();
        assert_eq!(
            vk.verify(ns::LOG_ENTRY, b"entrx", &sig),
            Err(CryptoError::Rejected)
        );
        // A signature in one namespace never verifies in another (L2, A8).
        assert_eq!(
            vk.verify(ns::POINTER, b"entry", &sig),
            Err(CryptoError::Rejected)
        );
        let other = SigningKey::generate().unwrap().verifying_key();
        assert_eq!(
            other.verify(ns::LOG_ENTRY, b"entry", &sig),
            Err(CryptoError::Rejected)
        );
        assert_eq!(
            vk.verify(ns::LOG_ENTRY, b"entry", &sig[..10]),
            Err(CryptoError::Malformed)
        );
    }

    #[test]
    fn rfc8032_test_1_key() {
        // RFC 8032 section 7.1, TEST 1: seed -> public key.
        let seed: [u8; 32] =
            hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
        let pk = hex::<32>("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
        assert_eq!(SigningKey::from_seed(seed).verifying_key().as_bytes(), &pk);
    }

    #[test]
    fn weak_keys_refused() {
        // The identity point (small order).
        let mut id = [0u8; 32];
        id[0] = 1;
        assert_eq!(
            VerifyingKey::from_bytes(&id),
            Err(CryptoError::BadPublicKey)
        );
    }

    fn hex<const N: usize>(s: &str) -> [u8; N] {
        core::array::from_fn(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
    }
}
