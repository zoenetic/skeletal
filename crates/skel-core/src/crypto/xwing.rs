//! X-Wing hybrid KEM (ML-KEM-768 + X25519), implemented exactly as
//! draft-connolly-cfrg-xwing-kem specifies (ADR-004 Q4, review K5):
//!
//! - The secret key is a 32-byte seed, expanded with SHAKE256 to 96 bytes:
//!   64 for ML-KEM-768 `KeyGen_internal(d, z)`, 32 for the X25519 key.
//! - Public key: ML-KEM key (1184) ‖ X25519 key (32) = 1216 bytes.
//! - Ciphertext: ML-KEM ciphertext (1088) ‖ X25519 ephemeral (32) = 1120.
//! - Shared secret: `SHA3-256(ss_M ‖ ss_X ‖ ct_X ‖ pk_X ‖ "\.//^\")`.
//!
//! Draft 06 test vectors pass in CI. Drafts 07 to 11 keep this exact
//! algorithm; the draft version is pinned in [`RECIPIENT_TYPE`] so a change
//! in the final RFC gets a new type, never a silent reinterpretation.
//!
//! ML-KEM comes from `libcrux-ml-kem` (formally verified, pure Rust).

use libcrux_ml_kem::mlkem768;
use x25519_dalek::{PublicKey as XPublic, StaticSecret as XSecret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use super::{
    CryptoError, KEY_LEN, Key, NONCE_LEN, Secret, TAG_LEN, aead_open, aead_seal, ctx, fill_random,
};

/// Pinned in every sealed-to-recipient blob and public key encoding.
pub const RECIPIENT_TYPE: &str = "xwing-draft06";

pub const SEED_LEN: usize = 32;
pub const PUBLIC_KEY_LEN: usize = 1216;
pub const CIPHERTEXT_LEN: usize = 1120;
const MLKEM_PK_LEN: usize = 1184;
const MLKEM_CT_LEN: usize = 1088;
const LABEL: &[u8; 6] = br"\.//^\";

/// An X-Wing decapsulation key: just the 32-byte seed.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretKey([u8; SEED_LEN]);

impl std::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("xwing::SecretKey(..)")
    }
}

/// An X-Wing encapsulation key, validated on construction.
#[derive(Clone, PartialEq, Eq)]
pub struct PublicKey([u8; PUBLIC_KEY_LEN]);

impl std::fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let fp = blake3::hash(&self.0);
        write!(f, "xwing::PublicKey({})", &fp.to_hex()[..16])
    }
}

struct Expanded {
    mlkem: mlkem768::MlKem768KeyPair,
    x_secret: XSecret,
    x_public: XPublic,
}

impl SecretKey {
    pub fn from_seed(seed: [u8; SEED_LEN]) -> SecretKey {
        SecretKey(seed)
    }

    pub fn generate() -> Result<SecretKey, CryptoError> {
        let mut seed = [0u8; SEED_LEN];
        fill_random(&mut seed)?;
        Ok(SecretKey(seed))
    }

    pub fn seed(&self) -> &[u8; SEED_LEN] {
        &self.0
    }

    fn expand(&self) -> Expanded {
        let mut wide: Zeroizing<[u8; 96]> = Zeroizing::new(libcrux_sha3::shake256::<96>(&self.0));
        let mut d_z = Zeroizing::new([0u8; 64]);
        d_z.copy_from_slice(&wide[..64]);
        let mut x = [0u8; 32];
        x.copy_from_slice(&wide[64..]);
        wide.zeroize();
        // libcrux takes d ‖ z, as FIPS 203 KeyGen_internal(d, z).
        // Its private key type can't be zeroized; we hold it only for one call.
        let mlkem = mlkem768::generate_key_pair(*d_z);
        let x_secret = XSecret::from(x);
        x.zeroize();
        let x_public = XPublic::from(&x_secret);
        Expanded {
            mlkem,
            x_secret,
            x_public,
        }
    }

    pub fn public_key(&self) -> PublicKey {
        let e = self.expand();
        let mut pk = [0u8; PUBLIC_KEY_LEN];
        pk[..MLKEM_PK_LEN].copy_from_slice(e.mlkem.public_key().as_slice());
        pk[MLKEM_PK_LEN..].copy_from_slice(e.x_public.as_bytes());
        PublicKey(pk)
    }

    /// Recovers the shared secret. ML-KEM rejects implicitly: a tampered
    /// ciphertext yields an unrelated secret, which then fails the AEAD.
    pub fn decapsulate(&self, ct: &[u8; CIPHERTEXT_LEN]) -> Zeroizing<[u8; 32]> {
        let e = self.expand();
        let mut ct_m = [0u8; MLKEM_CT_LEN];
        ct_m.copy_from_slice(&ct[..MLKEM_CT_LEN]);
        let mut ct_x = [0u8; 32];
        ct_x.copy_from_slice(&ct[MLKEM_CT_LEN..]);
        let ss_m = Zeroizing::new(mlkem768::decapsulate(e.mlkem.private_key(), &ct_m.into()));
        let ss_x = e.x_secret.diffie_hellman(&XPublic::from(ct_x));
        combine(&ss_m, ss_x.as_bytes(), &ct_x, e.x_public.as_bytes())
    }
}

fn combine(
    ss_m: &[u8; 32],
    ss_x: &[u8; 32],
    ct_x: &[u8; 32],
    pk_x: &[u8; 32],
) -> Zeroizing<[u8; 32]> {
    let mut input = Zeroizing::new([0u8; 32 * 4 + 6]);
    input[..32].copy_from_slice(ss_m);
    input[32..64].copy_from_slice(ss_x);
    input[64..96].copy_from_slice(ct_x);
    input[96..128].copy_from_slice(pk_x);
    input[128..].copy_from_slice(LABEL);
    Zeroizing::new(libcrux_sha3::sha256(&input[..]))
}

impl PublicKey {
    /// Parses and validates (FIPS 203 encapsulation-key check, K5.5).
    pub fn from_bytes(bytes: &[u8]) -> Result<PublicKey, CryptoError> {
        let arr: [u8; PUBLIC_KEY_LEN] = bytes.try_into().map_err(|_| CryptoError::Malformed)?;
        let mut pk_m = [0u8; MLKEM_PK_LEN];
        pk_m.copy_from_slice(&arr[..MLKEM_PK_LEN]);
        if !mlkem768::validate_public_key(&pk_m.into()) {
            return Err(CryptoError::BadPublicKey);
        }
        Ok(PublicKey(arr))
    }

    pub fn as_bytes(&self) -> &[u8; PUBLIC_KEY_LEN] {
        &self.0
    }

    /// Short fingerprint for display and binding (BLAKE3 of the key).
    pub fn fingerprint(&self) -> [u8; 32] {
        *blake3::hash(&self.0).as_bytes()
    }

    pub fn encapsulate(&self) -> Result<(Zeroizing<[u8; 32]>, [u8; CIPHERTEXT_LEN]), CryptoError> {
        let mut eseed = Zeroizing::new([0u8; 64]);
        fill_random(&mut eseed[..])?;
        Ok(self.encapsulate_derand(&eseed))
    }

    /// Deterministic encapsulation. Private so no caller can reuse the
    /// randomness; the draft vectors test it from inside this module.
    fn encapsulate_derand(&self, eseed: &[u8; 64]) -> (Zeroizing<[u8; 32]>, [u8; CIPHERTEXT_LEN]) {
        let mut pk_m = [0u8; MLKEM_PK_LEN];
        pk_m.copy_from_slice(&self.0[..MLKEM_PK_LEN]);
        let mut pk_x = [0u8; 32];
        pk_x.copy_from_slice(&self.0[MLKEM_PK_LEN..]);
        let mut m_rand = [0u8; 32];
        m_rand.copy_from_slice(&eseed[..32]);
        let mut ek = [0u8; 32];
        ek.copy_from_slice(&eseed[32..]);
        let ek_x = XSecret::from(ek);
        ek.zeroize();
        let (ct_m, ss_m) = mlkem768::encapsulate(&pk_m.into(), m_rand);
        m_rand.zeroize();
        let ss_m = Zeroizing::new(ss_m);
        let ct_x = XPublic::from(&ek_x);
        let ss_x = ek_x.diffie_hellman(&XPublic::from(pk_x));
        let ss = combine(&ss_m, ss_x.as_bytes(), ct_x.as_bytes(), &pk_x);
        let mut ct = [0u8; CIPHERTEXT_LEN];
        ct[..MLKEM_CT_LEN].copy_from_slice(ct_m.as_ref());
        ct[MLKEM_CT_LEN..].copy_from_slice(ct_x.as_bytes());
        (ss, ct)
    }
}

/// Seals a small secret (a vault key) to one recipient:
/// `ct (1120) ‖ nonce (24) ‖ ciphertext ‖ tag (16)`.
/// The AEAD key is `derive_key("skeletal/recipient-seal/v1", ss)`; the
/// associated data is the caller's context plus the recipient's
/// fingerprint, so a blob can't be replayed to another key or purpose.
pub fn seal_to(
    recipient: &PublicKey,
    context: &[u8],
    secret: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let (ss, ct) = recipient.encapsulate()?;
    let mut nonce = [0u8; NONCE_LEN];
    fill_random(&mut nonce)?;
    let key = Key::from_secret(&ss).derive(ctx::RECIPIENT_SEAL, &[]);
    let ad = super::lp(&[RECIPIENT_TYPE.as_bytes(), context, &recipient.fingerprint()]);
    let mut buf = Zeroizing::new(secret.to_vec());
    let tag = aead_seal(&key, &nonce, &ad, &mut buf)?;
    let mut out = Vec::with_capacity(CIPHERTEXT_LEN + NONCE_LEN + buf.len() + TAG_LEN);
    out.extend_from_slice(&ct);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&buf);
    out.extend_from_slice(&tag);
    Ok(out)
}

/// Opens a blob from [`seal_to`].
pub fn open_from(me: &SecretKey, context: &[u8], blob: &[u8]) -> Result<Secret, CryptoError> {
    if blob.len() < CIPHERTEXT_LEN + NONCE_LEN + TAG_LEN {
        return Err(CryptoError::Malformed);
    }
    let (ct, rest) = blob.split_at(CIPHERTEXT_LEN);
    let (nonce, rest) = rest.split_at(NONCE_LEN);
    let (body, tag) = rest.split_at(rest.len() - TAG_LEN);
    let ct: &[u8; CIPHERTEXT_LEN] = ct.try_into().map_err(|_| CryptoError::Malformed)?;
    let nonce: [u8; NONCE_LEN] = nonce.try_into().map_err(|_| CryptoError::Malformed)?;
    let tag: [u8; TAG_LEN] = tag.try_into().map_err(|_| CryptoError::Malformed)?;
    let ss = me.decapsulate(ct);
    let key = Key::from_secret(&ss).derive(ctx::RECIPIENT_SEAL, &[]);
    let ad = super::lp(&[
        RECIPIENT_TYPE.as_bytes(),
        context,
        &me.public_key().fingerprint(),
    ]);
    let mut buf = Zeroizing::new(body.to_vec());
    aead_open(&key, &nonce, &ad, &mut buf, &tag)?;
    Ok(buf)
}

/// Every sealed vault key is exactly this long.
pub const SEALED_KEY_LEN: usize = CIPHERTEXT_LEN + NONCE_LEN + KEY_LEN + TAG_LEN;

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    struct Vector {
        seed: Vec<u8>,
        eseed: Vec<u8>,
        ss: Vec<u8>,
        sk: Vec<u8>,
        pk: Vec<u8>,
        ct: Vec<u8>,
    }

    fn vectors() -> Vec<Vector> {
        let text = include_str!("../../tests/vectors/xwing-draft06.txt");
        let mut out = Vec::new();
        for block in text.split("\n\n").filter(|b| b.contains("seed =")) {
            let get = |k: &str| {
                let line = block
                    .lines()
                    .find(|l| l.starts_with(&format!("{k} = ")))
                    .unwrap();
                hex(&line[k.len() + 3..])
            };
            out.push(Vector {
                seed: get("seed"),
                eseed: get("eseed"),
                ss: get("ss"),
                sk: get("sk"),
                pk: get("pk"),
                ct: get("ct"),
            });
        }
        out
    }

    #[test]
    fn draft_test_vectors() {
        let vs = vectors();
        assert_eq!(vs.len(), 3);
        for v in vs {
            let sk = SecretKey::from_seed(v.seed.clone().try_into().unwrap());
            assert_eq!(sk.seed().as_slice(), v.sk.as_slice());
            let pk = sk.public_key();
            assert_eq!(pk.as_bytes().as_slice(), v.pk.as_slice(), "public key");
            let pk = PublicKey::from_bytes(&v.pk).unwrap();
            let (ss, ct) = pk.encapsulate_derand(&v.eseed.clone().try_into().unwrap());
            assert_eq!(ct.as_slice(), v.ct.as_slice(), "ciphertext");
            assert_eq!(ss.as_slice(), v.ss.as_slice(), "shared secret");
            assert_eq!(
                sk.decapsulate(&ct).as_slice(),
                v.ss.as_slice(),
                "decapsulate"
            );
        }
    }

    #[test]
    fn random_round_trip() {
        let sk = SecretKey::generate().unwrap();
        let (ss, ct) = sk.public_key().encapsulate().unwrap();
        assert_eq!(sk.decapsulate(&ct), ss);
        let mut bad = ct;
        bad[0] ^= 1;
        assert_ne!(sk.decapsulate(&bad), ss);
    }

    #[test]
    fn invalid_public_keys() {
        assert_eq!(
            PublicKey::from_bytes(&[0; 10]).unwrap_err(),
            CryptoError::Malformed
        );
        // Coefficients out of range (all 0xff) fail the FIPS 203 check.
        assert_eq!(
            PublicKey::from_bytes(&[0xff; PUBLIC_KEY_LEN]).unwrap_err(),
            CryptoError::BadPublicKey
        );
    }

    #[test]
    fn seal_to_recipient() {
        let alice = SecretKey::generate().unwrap();
        let bob = SecretKey::generate().unwrap();
        let blob = seal_to(&alice.public_key(), b"vault vlt_x epoch 1", &[7; 32]).unwrap();
        assert_eq!(blob.len(), SEALED_KEY_LEN);
        assert_eq!(
            &open_from(&alice, b"vault vlt_x epoch 1", &blob).unwrap()[..],
            &[7; 32]
        );
        assert_eq!(
            open_from(&bob, b"vault vlt_x epoch 1", &blob).unwrap_err(),
            CryptoError::Rejected
        );
        assert_eq!(
            open_from(&alice, b"vault vlt_x epoch 2", &blob).unwrap_err(),
            CryptoError::Rejected
        );
        let mut t = blob.clone();
        t[CIPHERTEXT_LEN + 3] ^= 1;
        assert!(open_from(&alice, b"vault vlt_x epoch 1", &t).is_err());
        assert_eq!(
            open_from(&alice, b"", &blob[..100]).unwrap_err(),
            CryptoError::Malformed
        );
    }

    #[test]
    fn debug_hides_secrets() {
        let sk = SecretKey::from_seed([9; 32]);
        assert_eq!(format!("{sk:?}"), "xwing::SecretKey(..)");
    }
}
