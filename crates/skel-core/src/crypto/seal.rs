//! Sealed values: `(sealed)"skeletal:v1:<base64url>"` (SPEC-001 5.2).
//!
//! Body: `0x01 ‖ epoch (u32 BE) ‖ value version (u32 BE) ‖ nonce (24) ‖
//! ciphertext ‖ tag (16)`.
//!
//! - Key: `BLAKE3-derive_key("skeletal/value/v1", vault_key ‖ field_path)`.
//! - Associated data: the length-prefixed vault id, item type, item name,
//!   field name, value version and commitment (P1), then the whole header
//!   (P4). A sealed value moved to another vault, item, field or version
//!   fails to open.
//! - Plaintext padded (ISO/IEC 7816-4 style) to the next 32 bytes up to
//!   1 KiB, then to the next 256 bytes, so short secrets don't leak their
//!   length (S-Q3, P9).

use zeroize::{Zeroize, Zeroizing};

use super::{
    CryptoError, Key, NONCE_LEN, Secret, TAG_LEN, aead_open, aead_seal, b64, ctx, fill_random, lp,
};

pub const PREFIX: &str = "skeletal:v1:";
const VERSION: u8 = 0x01;
const HEADER_LEN: usize = 1 + 4 + 4 + NONCE_LEN;

/// Largest plaintext a sealed field takes; bigger content goes to the store
/// as a `file` object (SPEC-001 5.3).
pub const MAX_PLAINTEXT: usize = 1024 * 1024 - 1;

/// Where a value lives. Bound into both the key and the associated data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ValuePath<'a> {
    pub vault_id: &'a str,
    pub item_type: &'a str,
    pub item_name: &'a str,
    pub field: &'a str,
}

impl ValuePath<'_> {
    fn encoded(&self) -> Vec<u8> {
        lp(&[
            self.vault_id.as_bytes(),
            self.item_type.as_bytes(),
            self.item_name.as_bytes(),
            self.field.as_bytes(),
        ])
    }

    fn key(&self, vault_key: &Key) -> Key {
        vault_key.derive(ctx::VALUE_KEY, &self.encoded())
    }

    fn ad(&self, version: u32, commitment: &[u8], header: &[u8]) -> Vec<u8> {
        let mut ad = self.encoded();
        ad.extend_from_slice(&lp(&[&version.to_be_bytes(), commitment]));
        ad.extend_from_slice(header);
        ad
    }
}

/// What came out of [`open`].
pub struct Opened {
    pub epoch: u32,
    pub version: u32,
    pub plaintext: Secret,
}

impl std::fmt::Debug for Opened {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Opened")
            .field("epoch", &self.epoch)
            .field("version", &self.version)
            .finish_non_exhaustive()
    }
}

/// Header fields readable without a key (to pick the epoch's key).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub epoch: u32,
    pub version: u32,
}

/// Padded length for `n` plaintext bytes: always at least one pad byte.
pub fn padded_len(n: usize) -> usize {
    let min = n + 1;
    if min <= 1024 {
        min.div_ceil(32) * 32
    } else {
        min.div_ceil(256) * 256
    }
}

fn pad(plaintext: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut buf = Zeroizing::new(Vec::with_capacity(padded_len(plaintext.len())));
    buf.extend_from_slice(plaintext);
    buf.push(0x80);
    buf.resize(padded_len(plaintext.len()), 0);
    buf
}

/// Strips padding; rejects anything malformed (P9).
fn unpad(buf: &mut Vec<u8>) -> Result<(), CryptoError> {
    let end = buf
        .iter()
        .rposition(|b| *b != 0)
        .ok_or(CryptoError::Rejected)?;
    if buf[end] != 0x80 || buf.len() != padded_len(end) {
        return Err(CryptoError::Rejected);
    }
    buf[end..].zeroize();
    buf.truncate(end);
    Ok(())
}

/// Seals `plaintext` with a random nonce. Returns the full text,
/// `skeletal:v1:…`, without the `(sealed)` annotation.
pub fn seal(
    vault_key: &Key,
    epoch: u32,
    path: ValuePath<'_>,
    version: u32,
    commitment: &[u8],
    plaintext: &[u8],
) -> Result<String, CryptoError> {
    let mut nonce = [0u8; NONCE_LEN];
    fill_random(&mut nonce)?;
    seal_with_nonce(
        vault_key, epoch, path, version, commitment, plaintext, &nonce,
    )
}

/// [`seal`] with a given nonce. Private so no caller can reuse a nonce;
/// the known-answer vectors test it from inside this module.
fn seal_with_nonce(
    vault_key: &Key,
    epoch: u32,
    path: ValuePath<'_>,
    version: u32,
    commitment: &[u8],
    plaintext: &[u8],
    nonce: &[u8; NONCE_LEN],
) -> Result<String, CryptoError> {
    if plaintext.len() > MAX_PLAINTEXT {
        return Err(CryptoError::Malformed);
    }
    let mut header = Vec::with_capacity(HEADER_LEN);
    header.push(VERSION);
    header.extend_from_slice(&epoch.to_be_bytes());
    header.extend_from_slice(&version.to_be_bytes());
    header.extend_from_slice(nonce);

    let key = path.key(vault_key);
    let ad = path.ad(version, commitment, &header);
    let mut buf = pad(plaintext);
    let tag = aead_seal(&key, nonce, &ad, &mut buf)?;

    let mut body = header;
    body.extend_from_slice(&buf);
    body.extend_from_slice(&tag);
    Ok(format!("{PREFIX}{}", b64::encode(&body)))
}

fn decode(text: &str) -> Result<Vec<u8>, CryptoError> {
    let body = text
        .strip_prefix(PREFIX)
        .and_then(b64::decode)
        .ok_or(CryptoError::Malformed)?;
    if body.len() < HEADER_LEN + 32 + TAG_LEN || body[0] != VERSION {
        return Err(CryptoError::Malformed);
    }
    Ok(body)
}

/// Reads the epoch and version without decrypting.
pub fn header(text: &str) -> Result<Header, CryptoError> {
    let body = decode(text)?;
    let n = |i: usize| u32::from_be_bytes([body[i], body[i + 1], body[i + 2], body[i + 3]]);
    Ok(Header {
        epoch: n(1),
        version: n(5),
    })
}

/// Opens a sealed value. `key_for_epoch` returns the vault key of an epoch
/// (keys chain backwards, ADR-001 D32, so older epochs stay readable).
pub fn open<'k>(
    key_for_epoch: impl FnOnce(u32) -> Option<&'k Key>,
    path: ValuePath<'_>,
    commitment: &[u8],
    text: &str,
) -> Result<Opened, CryptoError> {
    let body = decode(text)?;
    let Header { epoch, version } = header(text)?;
    let vault_key = key_for_epoch(epoch).ok_or(CryptoError::UnknownEpoch)?;
    let (head, rest) = body.split_at(HEADER_LEN);
    let (ct, tag) = rest.split_at(rest.len() - TAG_LEN);
    let nonce: [u8; NONCE_LEN] = head[9..].try_into().map_err(|_| CryptoError::Malformed)?;
    let tag: [u8; TAG_LEN] = tag.try_into().map_err(|_| CryptoError::Malformed)?;

    let key = path.key(vault_key);
    let ad = path.ad(version, commitment, head);
    let mut buf = Zeroizing::new(ct.to_vec());
    aead_open(&key, &nonce, &ad, &mut buf, &tag)?;
    unpad(&mut buf)?;
    Ok(Opened {
        epoch,
        version,
        plaintext: buf,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const VID: &str = "vlt_aaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn path<'a>(item: &'a str, field: &'a str) -> ValuePath<'a> {
        ValuePath {
            vault_id: VID,
            item_type: "login",
            item_name: item,
            field,
        }
    }

    fn key() -> Key {
        Key::from_bytes([0x42; 32])
    }

    #[test]
    fn round_trip() {
        let k = key();
        let t = seal(&k, 3, path("github", "password"), 7, b"", b"hunter2").unwrap();
        assert!(t.starts_with(PREFIX));
        assert_eq!(
            header(&t).unwrap(),
            Header {
                epoch: 3,
                version: 7
            }
        );
        let o = open(
            |e| (e == 3).then_some(&k),
            path("github", "password"),
            b"",
            &t,
        )
        .unwrap();
        assert_eq!(&o.plaintext[..], b"hunter2");
        assert_eq!((o.epoch, o.version), (3, 7));
    }

    #[test]
    fn padding_buckets() {
        assert_eq!(padded_len(0), 32);
        assert_eq!(padded_len(31), 32);
        assert_eq!(padded_len(32), 64);
        assert_eq!(padded_len(1023), 1024);
        assert_eq!(padded_len(1024), 1280);
        assert_eq!(padded_len(1279), 1280);
        let k = key();
        let a = seal(&k, 1, path("a", "password"), 1, b"", b"x").unwrap();
        let b = seal(&k, 1, path("a", "password"), 1, b"", &[b'y'; 30]).unwrap();
        assert_eq!(a.len(), b.len(), "short secrets look the same size");
        let empty = seal(&k, 1, path("a", "password"), 1, b"", b"").unwrap();
        let o = open(|_| Some(&k), path("a", "password"), b"", &empty).unwrap();
        assert!(o.plaintext.is_empty());
    }

    #[test]
    fn plaintext_ending_in_pad_like_bytes() {
        let k = key();
        for pt in [&b"\x80"[..], b"a\x80\x00", b"\x00\x00", &[0x80; 31]] {
            let t = seal(&k, 1, path("a", "f"), 1, b"", pt).unwrap();
            let o = open(|_| Some(&k), path("a", "f"), b"", &t).unwrap();
            assert_eq!(&o.plaintext[..], pt);
        }
    }

    #[test]
    fn moved_values_fail() {
        let k = key();
        let t = seal(&k, 1, path("github", "password"), 1, b"", b"s").unwrap();
        let fail = |p: ValuePath<'_>, c: &[u8]| open(|_| Some(&k), p, c, &t).unwrap_err();
        assert_eq!(fail(path("gitlab", "password"), b""), CryptoError::Rejected);
        assert_eq!(fail(path("github", "totp"), b""), CryptoError::Rejected);
        assert_eq!(
            fail(path("github", "password"), b"x"),
            CryptoError::Rejected
        );
        let other_vault = ValuePath {
            vault_id: "vlt_bbbbbbbbbbbbbbbbbbbbbbbbbb",
            ..path("github", "password")
        };
        assert_eq!(fail(other_vault, b""), CryptoError::Rejected);
        let other_type = ValuePath {
            item_type: "api-key",
            ..path("github", "password")
        };
        assert_eq!(fail(other_type, b""), CryptoError::Rejected);
        let other_key = Key::from_bytes([1; 32]);
        assert_eq!(
            open(|_| Some(&other_key), path("github", "password"), b"", &t).unwrap_err(),
            CryptoError::Rejected
        );
        assert_eq!(
            open(|_| None, path("github", "password"), b"", &t).unwrap_err(),
            CryptoError::UnknownEpoch
        );
    }

    #[test]
    fn p1_component_boundaries() {
        // Item "ab" + field "c" must not open as item "a" + field "bc".
        let k = key();
        let t = seal(&k, 1, path("ab", "c"), 1, b"", b"s").unwrap();
        assert!(open(|_| Some(&k), path("a", "bc"), b"", &t).is_err());
    }

    #[test]
    fn header_tampering_fails() {
        let k = key();
        let t = seal(&k, 1, path("a", "f"), 1, b"", b"s").unwrap();
        let mut body = b64::decode(&t[PREFIX.len()..]).unwrap();
        body[8] ^= 1; // version 1 -> 0
        let forged = format!("{PREFIX}{}", b64::encode(&body));
        assert_eq!(header(&forged).unwrap().version, 0);
        assert!(open(|_| Some(&k), path("a", "f"), b"", &forged).is_err());
        for i in 0..body.len() {
            let mut b = b64::decode(&t[PREFIX.len()..]).unwrap();
            b[i] ^= 0x10;
            let f = format!("{PREFIX}{}", b64::encode(&b));
            assert!(
                open(|_| Some(&k), path("a", "f"), b"", &f).is_err(),
                "byte {i}"
            );
        }
    }

    #[test]
    fn malformed_text() {
        let k = key();
        for t in [
            "",
            "skeletal:v1:",
            "skeletal:v2:AAAA",
            "skeletal:v1:!!!!",
            "age1:abc",
        ] {
            assert_eq!(
                open(|_| Some(&k), path("a", "f"), b"", t).unwrap_err(),
                CryptoError::Malformed
            );
        }
    }

    #[test]
    fn nonces_are_random() {
        let k = key();
        let a = seal(&k, 1, path("a", "f"), 1, b"", b"s").unwrap();
        let b = seal(&k, 1, path("a", "f"), 1, b"", b"s").unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn sealed_text_passes_the_format_check() {
        let k = key();
        let t = seal(&k, 1, path("a", "f"), 1, b"", b"s").unwrap();
        assert!(crate::format::is_sealed_text(&t));
    }
}

/// Known-answer vectors (SPEC-001 5.2). Regenerate only when the format
/// version changes: these bytes are on users' disks.
#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod vectors {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn seal_v1_vectors() {
        let text = include_str!("../../tests/vectors/seal-v1.txt");
        let mut n = 0;
        for block in text
            .split("\n\n")
            .filter(|b| b.lines().any(|l| l.starts_with("sealed = ")))
        {
            let get = |k: &str| {
                let prefix = format!("{k} = ");
                block
                    .lines()
                    .find_map(|l| l.strip_prefix(&prefix))
                    .unwrap_or("")
                    .to_owned()
            };
            let key = Key::from_bytes(hex(&get("key")).try_into().unwrap());
            let epoch: u32 = get("epoch").parse().unwrap();
            let version: u32 = get("version").parse().unwrap();
            let (vid, ty, item, field) = (
                get("vault_id"),
                get("item_type"),
                get("item_name"),
                get("field"),
            );
            let path = ValuePath {
                vault_id: &vid,
                item_type: &ty,
                item_name: &item,
                field: &field,
            };
            let commitment = hex(&get("commitment"));
            let plaintext = hex(&get("plaintext"));
            let nonce: [u8; 24] = hex(&get("nonce")).try_into().unwrap();
            let want = get("sealed");

            let got = seal_with_nonce(&key, epoch, path, version, &commitment, &plaintext, &nonce)
                .unwrap();
            assert_eq!(got, want, "vector {n}");
            let opened = open(|e| (e == epoch).then_some(&key), path, &commitment, &want).unwrap();
            assert_eq!(&opened.plaintext[..], plaintext.as_slice());
            n += 1;
        }
        assert_eq!(n, 4);
    }

    #[test]
    fn opened_debug_hides_plaintext() {
        let key = Key::from_bytes([9; 32]);
        let path = ValuePath {
            vault_id: "v",
            item_type: "login",
            item_name: "x",
            field: "password",
        };
        let sealed = seal(&key, 1, path, 1, b"c", b"hunter2").unwrap();
        let opened = open(|_| Some(&key), path, b"c", &sealed).unwrap();
        let shown = format!("{opened:?}");
        assert!(!shown.contains("104"), "{shown}");
        assert_eq!(shown, "Opened { epoch: 1, version: 1, .. }");
    }
}
