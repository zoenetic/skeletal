//! Value commitments (ADR-001 Q5b, SPEC-001 6.2):
//! `BLAKE3("skeletal/commit/v1" ‖ len(salt) ‖ salt ‖ value)` with a fresh
//! 256-bit salt per version.

use subtle::ConstantTimeEq;

use super::{CryptoError, KEY_LEN, ctx, fill_random};

pub const SALT_LEN: usize = 32;

pub fn commitment(salt: &[u8; SALT_LEN], value: &[u8]) -> [u8; KEY_LEN] {
    let mut h = blake3::Hasher::new();
    h.update(ctx::COMMIT);
    h.update(&(SALT_LEN as u32).to_be_bytes());
    h.update(salt);
    h.update(value);
    *h.finalize().as_bytes()
}

/// A fresh salt and the commitment to `value` with it.
pub fn commit(value: &[u8]) -> Result<([u8; SALT_LEN], [u8; KEY_LEN]), CryptoError> {
    let mut salt = [0u8; SALT_LEN];
    fill_random(&mut salt)?;
    Ok((salt, commitment(&salt, value)))
}

/// Constant-time check that `value` matches `expected`.
pub fn verify(salt: &[u8; SALT_LEN], value: &[u8], expected: &[u8; KEY_LEN]) -> bool {
    commitment(salt, value).ct_eq(expected).into()
}

/// Lockfile text form: `b3:` + lowercase hex.
pub fn to_text(c: &[u8; KEY_LEN]) -> String {
    let mut s = String::from("b3:");
    for b in c {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vector() {
        // Fixed regression vector: salt 0x00..0x1f, value "hunter2".
        let salt: [u8; 32] = core::array::from_fn(|i| i as u8);
        let c = commitment(&salt, b"hunter2");
        let mut manual = Vec::new();
        manual.extend_from_slice(b"skeletal/commit/v1");
        manual.extend_from_slice(&[0, 0, 0, 32]);
        manual.extend_from_slice(&salt);
        manual.extend_from_slice(b"hunter2");
        assert_eq!(&c, blake3::hash(&manual).as_bytes());
        assert!(verify(&salt, b"hunter2", &c));
        assert!(!verify(&salt, b"hunter3", &c));
        assert!(to_text(&c).starts_with("b3:"));
        assert_eq!(to_text(&c).len(), 67);
    }

    #[test]
    fn fresh_salts_differ() {
        let (s1, c1) = commit(b"x").unwrap();
        let (s2, c2) = commit(b"x").unwrap();
        assert_ne!(s1, s2);
        assert_ne!(c1, c2);
    }
}
