//! Device keys behind one interface (ADR-001 Q1, ADR-004 Q3).
//!
//! Each device has one 32-byte secret. From it come the device's X-Wing key
//! (opens vault keys sealed to this device) and its Ed25519 key (signs this
//! device's writes). The secret never leaves the device.
//!
//! M1 ships the software key: the secret is wrapped with the unlock password
//! through Argon2id (plan I2, D33). TPM and FIDO2 wrapping arrive in M4 behind
//! the same [`DeviceKeyFile`] type; moving to them starts a new key epoch
//! and purges old password-wrapped copies from backups (I2).
//!
//! This crate does no file I/O: callers hand it bytes and store what it
//! returns.
#![forbid(unsafe_code)]
#![cfg_attr(test, allow(clippy::unwrap_used))]

pub mod software;

use skel_core::crypto::{CryptoError, Key, sign, xwing};
use zeroize::{Zeroize, ZeroizeOnDrop};

pub use software::{Argon2Params, SoftwareKey};

mod ctx {
    pub const XWING: &str = "skeletal/device/xwing/v1";
    pub const ED25519: &str = "skeletal/device/ed25519/v1";
}

/// Where a device's secret is protected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChipKind {
    /// Wrapped with the unlock password (Argon2id). Shown as a warning in
    /// `skel devices` (D33).
    Software,
}

/// What can go wrong unwrapping or wrapping a device key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChipError {
    /// The password (or later PIN or key touch) didn't open the key.
    WrongSecret,
    /// The key file is damaged or from an unknown format.
    Malformed,
    /// The key file's settings are outside what this build accepts.
    BadParams,
    /// A crypto primitive failed (e.g. no randomness).
    Crypto(CryptoError),
}

impl std::fmt::Display for ChipError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ChipError::WrongSecret => f.write_str("wrong password"),
            ChipError::Malformed => f.write_str("the device key file is damaged"),
            ChipError::BadParams => {
                f.write_str("the device key file has settings this version refuses")
            }
            ChipError::Crypto(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for ChipError {}

impl From<CryptoError> for ChipError {
    fn from(e: CryptoError) -> Self {
        ChipError::Crypto(e)
    }
}

/// The unwrapped device secret. Hold it only to open vault keys, then drop
/// it (A1). Zeroizes on drop; never printed.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct DeviceSecret([u8; 32]);

impl std::fmt::Debug for DeviceSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DeviceSecret(..)")
    }
}

impl DeviceSecret {
    pub fn generate() -> Result<DeviceSecret, CryptoError> {
        Ok(DeviceSecret(*Key::random()?.as_bytes()))
    }

    pub(crate) fn from_bytes(b: [u8; 32]) -> DeviceSecret {
        DeviceSecret(b)
    }

    pub(crate) fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn xwing(&self) -> xwing::SecretKey {
        xwing::SecretKey::from_seed(blake3::derive_key(ctx::XWING, &self.0))
    }

    /// A local key for this device's own state (e.g. the MAC on home
    /// rules), separate from its X-Wing and signing keys.
    pub fn local_key(&self, context: &str) -> Key {
        Key::from_bytes(blake3::derive_key(context, &self.0))
    }

    pub fn signing(&self) -> sign::SigningKey {
        sign::SigningKey::from_seed(blake3::derive_key(ctx::ED25519, &self.0))
    }

    pub fn public(&self, id: &str, chip: ChipKind) -> DevicePublic {
        DevicePublic {
            id: id.to_owned(),
            chip,
            xwing: self.xwing().public_key(),
            signing: self.signing().verifying_key(),
        }
    }
}

/// A device's public identity: what other devices and the log know.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DevicePublic {
    pub id: String,
    pub chip: ChipKind,
    pub xwing: xwing::PublicKey,
    pub signing: sign::VerifyingKey,
}

/// A stored device key, whatever protects it.
#[derive(Debug, Clone)]
pub enum DeviceKeyFile {
    Software(SoftwareKey),
}

impl DeviceKeyFile {
    pub fn parse(bytes: &[u8]) -> Result<DeviceKeyFile, ChipError> {
        SoftwareKey::parse(bytes).map(DeviceKeyFile::Software)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        match self {
            DeviceKeyFile::Software(k) => k.to_bytes(),
        }
    }

    pub fn public(&self) -> &DevicePublic {
        match self {
            DeviceKeyFile::Software(k) => k.public(),
        }
    }
}
