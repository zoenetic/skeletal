//! Random ids: `vlt_…` for vaults, `dev_…` for devices. 128 random bits as
//! 26 lowercase base32 characters (RFC 4648 alphabet, no padding; F8).

use crate::crypto::{CryptoError, fill_random};

const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

/// Lowercase unpadded base32.
pub fn base32(data: &[u8]) -> String {
    let mut out = String::with_capacity((data.len() * 8).div_ceil(5));
    let mut acc: u32 = 0;
    let mut bits = 0;
    for &b in data {
        acc = (acc << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(ALPHABET[((acc >> bits) & 31) as usize]));
        }
    }
    if bits > 0 {
        out.push(char::from(ALPHABET[((acc << (5 - bits)) & 31) as usize]));
    }
    out
}

fn random_id(prefix: &str) -> Result<String, CryptoError> {
    let mut b = [0u8; 16];
    fill_random(&mut b)?;
    Ok(format!("{prefix}{}", base32(&b)))
}

pub fn new_vault_id() -> Result<String, CryptoError> {
    random_id("vlt_")
}

pub fn new_device_id() -> Result<String, CryptoError> {
    random_id("dev_")
}

/// `dev_` + 26 base32 characters.
pub fn is_device_id(s: &str) -> bool {
    s.strip_prefix("dev_")
        .is_some_and(|r| r.len() == 26 && r.bytes().all(|b| ALPHABET.contains(&b)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc4648_base32_lowercase() {
        assert_eq!(base32(b""), "");
        assert_eq!(base32(b"f"), "my");
        assert_eq!(base32(b"fo"), "mzxq");
        assert_eq!(base32(b"foobar"), "mzxw6ytboi");
    }

    #[test]
    fn ids_are_valid() {
        let v = new_vault_id().unwrap();
        assert!(crate::format::is_vault_id(&v), "{v}");
        let d = new_device_id().unwrap();
        assert!(is_device_id(&d), "{d}");
        assert_ne!(new_vault_id().unwrap(), v);
    }
}
