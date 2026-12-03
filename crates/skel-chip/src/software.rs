//! The password-wrapped software device key (plan I2, ADR-001 Q1 for
//! chipless devices).
//!
//! File layout, version 1 (all integers big-endian):
//!
//! ```text
//! "SKDK" 0x01                    magic and version
//! device id (30 bytes, ASCII)    dev_…
//! m_cost, t_cost, p_cost (u32)   Argon2id settings
//! salt (32)                      random, new on every password change
//! X-Wing public key (1216)       so the device is known while locked
//! Ed25519 public key (32)
//! nonce (24)
//! wrapped secret (32) ‖ tag (16) XChaCha20-Poly1305
//! ```
//!
//! The key-encryption key is `derive_key("skeletal/device-wrap/v1",
//! Argon2id(password, salt))`. Everything before the wrapped secret is the
//! associated data, so changing the id, the settings or the public keys
//! makes the file fail to open. After unwrapping, the public keys are
//! recomputed and must match.

use argon2::{Algorithm, Argon2, Params, Version};
use skel_core::crypto::{Key, NONCE_LEN, TAG_LEN, aead_open, aead_seal, fill_random, sign, xwing};
use skel_core::ids::is_device_id;
use zeroize::Zeroizing;

use crate::{ChipError, ChipKind, DevicePublic, DeviceSecret};

const MAGIC: &[u8; 4] = b"SKDK";
const VERSION: u8 = 1;
const ID_LEN: usize = 30;
const SALT_LEN: usize = 32;
const WRAP_CTX: &str = "skeletal/device-wrap/v1";
const HEADER_LEN: usize =
    4 + 1 + ID_LEN + 12 + SALT_LEN + xwing::PUBLIC_KEY_LEN + sign::PUBLIC_KEY_LEN;
const FILE_LEN: usize = HEADER_LEN + NONCE_LEN + 32 + TAG_LEN;

/// Argon2id settings. Stored in the file so they can be raised later.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Argon2Params {
    /// Memory in KiB.
    pub m_cost: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

impl Argon2Params {
    /// What new keys use: 256 MiB, 3 passes, 1 lane. About a second on a
    /// laptop, once per login; expensive for anyone guessing offline.
    pub const DEFAULT: Argon2Params = Argon2Params {
        m_cost: 256 * 1024,
        t_cost: 3,
        p_cost: 1,
    };

    /// The weakest settings a new key may use.
    pub const MIN: Argon2Params = Argon2Params {
        m_cost: 64 * 1024,
        t_cost: 2,
        p_cost: 1,
    };

    /// Cheap settings for tests only. Exists only in test builds (the
    /// `test-support` feature), so shipped code can't pick it.
    #[cfg(any(test, feature = "test-support"))]
    pub const INSECURE_TEST: Argon2Params = Argon2Params {
        m_cost: 64,
        t_cost: 1,
        p_cost: 1,
    };

    /// The strongest settings a key may use: 4x [`Self::DEFAULT`]. The file
    /// is only authenticated after Argon2 runs, so this caps what a
    /// tampered file can make unlock spend (1 GiB, 12 passes, 4 lanes).
    pub const MAX: Argon2Params = Argon2Params {
        m_cost: 1024 * 1024,
        t_cost: 12,
        p_cost: 4,
    };

    /// Upper limits when reading a file.
    fn readable(&self) -> bool {
        (8..=Self::MAX.m_cost).contains(&self.m_cost)
            && (1..=Self::MAX.t_cost).contains(&self.t_cost)
            && (1..=Self::MAX.p_cost).contains(&self.p_cost)
    }

    /// Settings a new key or a new password may use: at least [`Self::MIN`]
    /// and readable again on the next unlock.
    fn allowed(&self) -> bool {
        #[cfg(any(test, feature = "test-support"))]
        if *self == Self::INSECURE_TEST {
            return true;
        }
        self.readable() && self.m_cost >= Self::MIN.m_cost && self.t_cost >= Self::MIN.t_cost
    }

    fn kek(&self, password: &[u8], salt: &[u8; SALT_LEN]) -> Result<Key, ChipError> {
        let params = Params::new(self.m_cost, self.t_cost, self.p_cost, Some(32))
            .map_err(|_| ChipError::BadParams)?;
        let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let mut out = Zeroizing::new([0u8; 32]);
        argon
            .hash_password_into(password, salt, &mut out[..])
            .map_err(|_| ChipError::BadParams)?;
        Ok(Key::from_bytes(*out).derive(WRAP_CTX, &[]))
    }
}

/// A software device key file, parsed but still wrapped.
#[derive(Debug, Clone)]
pub struct SoftwareKey {
    public: DevicePublic,
    params: Argon2Params,
    salt: [u8; SALT_LEN],
    nonce: [u8; NONCE_LEN],
    wrapped: [u8; 32],
    tag: [u8; TAG_LEN],
}

impl SoftwareKey {
    /// A new device: fresh secret and id, wrapped with `password`.
    pub fn create(
        password: &[u8],
        params: Argon2Params,
    ) -> Result<(SoftwareKey, DeviceSecret), ChipError> {
        if !params.allowed() {
            return Err(ChipError::BadParams);
        }
        let secret = DeviceSecret::generate()?;
        let id = skel_core::ids::new_device_id()?;
        let key = Self::wrap(&secret, &id, password, params)?;
        Ok((key, secret))
    }

    fn wrap(
        secret: &DeviceSecret,
        id: &str,
        password: &[u8],
        params: Argon2Params,
    ) -> Result<SoftwareKey, ChipError> {
        let mut salt = [0u8; SALT_LEN];
        fill_random(&mut salt)?;
        let mut nonce = [0u8; NONCE_LEN];
        fill_random(&mut nonce)?;
        let kek = params.kek(password, &salt)?;
        let mut k = SoftwareKey {
            public: secret.public(id, ChipKind::Software),
            params,
            salt,
            nonce,
            wrapped: [0; 32],
            tag: [0; TAG_LEN],
        };
        // Seal in a wiped buffer; only ciphertext ever enters the struct.
        let mut buf = Zeroizing::new(*secret.as_bytes());
        k.tag = aead_seal(&kek, &k.nonce, &k.header(), &mut buf[..])?;
        k.wrapped = *buf;
        Ok(k)
    }

    pub fn public(&self) -> &DevicePublic {
        &self.public
    }

    pub fn params(&self) -> Argon2Params {
        self.params
    }

    /// Opens the key with the unlock password.
    pub fn unwrap(&self, password: &[u8]) -> Result<DeviceSecret, ChipError> {
        let kek = self.params.kek(password, &self.salt)?;
        let mut buf = Zeroizing::new(self.wrapped);
        aead_open(&kek, &self.nonce, &self.header(), &mut buf[..], &self.tag)
            .map_err(|_| ChipError::WrongSecret)?;
        let secret = DeviceSecret::from_bytes(*buf);
        // The stored public keys must belong to this secret.
        if secret.public(&self.public.id, ChipKind::Software) != self.public {
            return Err(ChipError::Malformed);
        }
        Ok(secret)
    }

    /// Re-wraps with a new password (and fresh salt). The caller must
    /// replace the old file and, per review G1, treat old copies in backups
    /// as exposed to the old password.
    pub fn change_password(
        &self,
        old: &[u8],
        new: &[u8],
        params: Argon2Params,
    ) -> Result<SoftwareKey, ChipError> {
        if !params.allowed() {
            return Err(ChipError::BadParams);
        }
        let secret = self.unwrap(old)?;
        Self::wrap(&secret, &self.public.id, new, params)
    }

    fn header(&self) -> Vec<u8> {
        let mut h = Vec::with_capacity(HEADER_LEN);
        h.extend_from_slice(MAGIC);
        h.push(VERSION);
        h.extend_from_slice(self.public.id.as_bytes());
        h.extend_from_slice(&self.params.m_cost.to_be_bytes());
        h.extend_from_slice(&self.params.t_cost.to_be_bytes());
        h.extend_from_slice(&self.params.p_cost.to_be_bytes());
        h.extend_from_slice(&self.salt);
        h.extend_from_slice(self.public.xwing.as_bytes());
        h.extend_from_slice(self.public.signing.as_bytes());
        h
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = self.header();
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.wrapped);
        out.extend_from_slice(&self.tag);
        out
    }

    pub fn parse(bytes: &[u8]) -> Result<SoftwareKey, ChipError> {
        if bytes.len() != FILE_LEN || &bytes[..4] != MAGIC || bytes[4] != VERSION {
            return Err(ChipError::Malformed);
        }
        let mut r = Reader { b: bytes, at: 5 };
        let id = std::str::from_utf8(r.take(ID_LEN)).map_err(|_| ChipError::Malformed)?;
        if !is_device_id(id) {
            return Err(ChipError::Malformed);
        }
        let params = Argon2Params {
            m_cost: r.u32(),
            t_cost: r.u32(),
            p_cost: r.u32(),
        };
        if !params.readable() {
            return Err(ChipError::BadParams);
        }
        let salt = r.array();
        let xwing = xwing::PublicKey::from_bytes(r.take(xwing::PUBLIC_KEY_LEN))
            .map_err(|_| ChipError::Malformed)?;
        let signing = sign::VerifyingKey::from_bytes(r.take(sign::PUBLIC_KEY_LEN))
            .map_err(|_| ChipError::Malformed)?;
        Ok(SoftwareKey {
            public: DevicePublic {
                id: id.to_owned(),
                chip: ChipKind::Software,
                xwing,
                signing,
            },
            params,
            salt,
            nonce: r.array(),
            wrapped: r.array(),
            tag: r.array(),
        })
    }
}

struct Reader<'a> {
    b: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> &'a [u8] {
        let s = &self.b[self.at..self.at + n];
        self.at += n;
        s
    }

    fn u32(&mut self) -> u32 {
        let mut a = [0u8; 4];
        a.copy_from_slice(self.take(4));
        u32::from_be_bytes(a)
    }

    fn array<const N: usize>(&mut self) -> [u8; N] {
        let mut a = [0u8; N];
        a.copy_from_slice(self.take(N));
        a
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const P: Argon2Params = Argon2Params::INSECURE_TEST;

    #[test]
    fn create_unwrap_round_trip() {
        let (key, secret) = SoftwareKey::create(b"correct horse", P).unwrap();
        let bytes = key.to_bytes();
        assert_eq!(bytes.len(), FILE_LEN);
        let parsed = SoftwareKey::parse(&bytes).unwrap();
        assert_eq!(parsed.public(), key.public());
        let opened = parsed.unwrap(b"correct horse").unwrap();
        assert_eq!(opened.as_bytes(), secret.as_bytes());
        assert_eq!(parsed.unwrap(b"wrong").unwrap_err(), ChipError::WrongSecret);
    }

    #[test]
    fn create_and_change_refuse_weak_or_unreadable_settings() {
        let weak = Argon2Params {
            m_cost: 1024,
            ..Argon2Params::MIN
        };
        let huge = Argon2Params {
            m_cost: Argon2Params::MAX.m_cost + 1,
            ..Argon2Params::MIN
        };
        let lanes = Argon2Params {
            p_cost: Argon2Params::MAX.p_cost + 1,
            ..Argon2Params::MIN
        };
        let (key, _) = SoftwareKey::create(b"pw", P).unwrap();
        for bad in [weak, huge, lanes] {
            assert_eq!(
                SoftwareKey::create(b"pw", bad).unwrap_err(),
                ChipError::BadParams
            );
            assert_eq!(
                key.change_password(b"pw", b"new", bad).unwrap_err(),
                ChipError::BadParams
            );
        }
    }

    #[test]
    fn change_password() {
        let (key, secret) = SoftwareKey::create(b"old", P).unwrap();
        let new = key.change_password(b"old", b"new", P).unwrap();
        assert_eq!(new.public(), key.public());
        assert_eq!(new.unwrap(b"new").unwrap().as_bytes(), secret.as_bytes());
        assert_eq!(new.unwrap(b"old").unwrap_err(), ChipError::WrongSecret);
        assert_ne!(new.to_bytes(), key.to_bytes());
        assert_eq!(
            key.change_password(b"nope", b"x", P).unwrap_err(),
            ChipError::WrongSecret
        );
    }

    #[test]
    fn every_byte_is_protected() {
        let (key, _) = SoftwareKey::create(b"pw", P).unwrap();
        let bytes = key.to_bytes();
        // Flip one bit in each region; each must fail to parse or open.
        let probes = [
            0,
            4,
            6,
            40,
            44,
            60,
            100,
            1000,
            HEADER_LEN - 1,
            HEADER_LEN + 3,
            FILE_LEN - 20,
            FILE_LEN - 1,
        ];
        for i in probes {
            let mut b = bytes.clone();
            b[i] ^= 0x01;
            let opened = SoftwareKey::parse(&b).and_then(|k| k.unwrap(b"pw"));
            assert!(opened.is_err(), "byte {i}");
        }
        assert_eq!(
            SoftwareKey::parse(&bytes[..100]).unwrap_err(),
            ChipError::Malformed
        );
    }

    #[test]
    fn header_is_bound_to_the_secret() {
        let (key, _) = SoftwareKey::create(b"pw", P).unwrap();
        // Another valid device id, same length: parses, must not open.
        let mut moved = key.clone();
        moved.public.id = skel_core::ids::new_device_id().unwrap();
        let reparsed = SoftwareKey::parse(&moved.to_bytes()).unwrap();
        assert_eq!(reparsed.unwrap(b"pw").unwrap_err(), ChipError::WrongSecret);
        // In-range settings change with everything else kept: must not open.
        let mut b = key.to_bytes();
        b[39..43].copy_from_slice(&2u32.to_be_bytes());
        let reparsed = SoftwareKey::parse(&b).unwrap();
        assert!(reparsed.unwrap(b"pw").is_err());
    }

    #[test]
    fn stored_public_keys_must_match_the_secret() {
        // Sealed correctly (so the AEAD passes) but naming another
        // device's public keys: the match check alone must refuse it.
        let secret = DeviceSecret::generate().unwrap();
        let other = DeviceSecret::generate().unwrap();
        let id = skel_core::ids::new_device_id().unwrap();
        let mut key = SoftwareKey::wrap(&secret, &id, b"pw", P).unwrap();
        key.public = other.public(&id, ChipKind::Software);
        let kek = P.kek(b"pw", &key.salt).unwrap();
        let mut buf = Zeroizing::new(*secret.as_bytes());
        key.tag = aead_seal(&kek, &key.nonce, &key.header(), &mut buf[..]).unwrap();
        key.wrapped = *buf;
        assert_eq!(key.unwrap(b"pw").unwrap_err(), ChipError::Malformed);
    }

    #[test]
    fn create_output_always_parses() {
        let (key, _) = SoftwareKey::create(b"pw", P).unwrap();
        assert!(SoftwareKey::parse(&key.to_bytes()).is_ok());
        let max = Argon2Params::MAX;
        assert!(max.readable() && max.allowed());
    }

    #[test]
    fn tampered_settings_are_refused() {
        let (key, _) = SoftwareKey::create(b"pw", P).unwrap();
        let mut b = key.to_bytes();
        // m_cost = u32::MAX would make unlock eat all memory.
        b[35..39].copy_from_slice(&u32::MAX.to_be_bytes());
        assert_eq!(SoftwareKey::parse(&b).unwrap_err(), ChipError::BadParams);
        // Just over the cap is refused too; the cap itself is fine.
        b[35..39].copy_from_slice(&(Argon2Params::MAX.m_cost + 1).to_be_bytes());
        assert_eq!(SoftwareKey::parse(&b).unwrap_err(), ChipError::BadParams);
        b[35..39].copy_from_slice(&Argon2Params::MAX.m_cost.to_be_bytes());
        assert!(SoftwareKey::parse(&b).is_ok());
    }

    #[test]
    fn derived_keys_differ_and_debug_is_masked() {
        let s = DeviceSecret::generate().unwrap();
        assert_ne!(s.xwing().seed(), s.signing().seed());
        assert_eq!(format!("{s:?}"), "DeviceSecret(..)");
    }
}

#[cfg(test)]
mod real_settings {
    use super::*;

    #[test]
    fn minimum_settings_work() {
        let (key, secret) = SoftwareKey::create(b"pw", Argon2Params::MIN).unwrap();
        assert_eq!(key.unwrap(b"pw").unwrap().as_bytes(), secret.as_bytes());
    }
}
