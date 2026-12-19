//! 2FA codes (TOTP, RFC 6238) from a sealed secret.
//!
//! The secret is stored as a site gives it: base32 text, or an
//! `otpauth://totp/…?secret=…` link that can also carry the digits,
//! period and algorithm. A `totp` item's own `digits`, `period` and
//! `algorithm` fields win over the link's.

use hmac::{Hmac, KeyInit, Mac};
use zeroize::{Zeroize, Zeroizing};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Algorithm {
    Sha1,
    Sha256,
    Sha512,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Params {
    /// 6 to 8.
    pub digits: u32,
    /// Seconds each code lasts.
    pub period: u64,
    pub algorithm: Algorithm,
}

impl Default for Params {
    fn default() -> Params {
        Params {
            digits: 6,
            period: 30,
            algorithm: Algorithm::Sha1,
        }
    }
}

impl Params {
    /// Sets one setting from its text. Unknown names are ignored;
    /// values out of range are refused.
    pub fn set(&mut self, name: &str, value: &str) -> Result<(), String> {
        let value = value.trim();
        match name.to_ascii_lowercase().as_str() {
            "digits" => match value.parse() {
                Ok(d @ 6..=8) => self.digits = d,
                _ => return Err(format!("digits must be 6, 7 or 8, not `{value}`")),
            },
            "period" => match value.parse() {
                Ok(p @ 1..=3600) => self.period = p,
                _ => return Err(format!("period must be 1 to 3600 seconds, not `{value}`")),
            },
            "algorithm" => {
                self.algorithm = match value.to_ascii_uppercase().replace('-', "").as_str() {
                    "SHA1" => Algorithm::Sha1,
                    "SHA256" => Algorithm::Sha256,
                    "SHA512" => Algorithm::Sha512,
                    _ => {
                        return Err(format!(
                            "algorithm must be SHA1, SHA256 or SHA512, not `{value}`"
                        ));
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }
}

/// A secret as stored: base32, or an `otpauth://totp/` link. Returns the
/// key, and the settings the link carries (defaults otherwise).
pub fn parse(stored: &[u8]) -> Result<(Zeroizing<Vec<u8>>, Params), String> {
    let text = std::str::from_utf8(stored).map_err(|_| "the 2FA secret isn't text".to_owned())?;
    let text = text.trim();
    let mut params = Params::default();
    let Some(rest) = strip_prefix_ci(text, "otpauth://") else {
        return Ok((base32(text)?, params));
    };
    if strip_prefix_ci(rest, "totp/").is_none() {
        return Err("only time-based (totp) 2FA links make codes".into());
    }
    let query = rest.split_once('?').map(|(_, q)| q).unwrap_or("");
    let mut secret = None;
    for pair in query.split('&') {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        if k.eq_ignore_ascii_case("secret") {
            secret = Some(base32(v)?);
        } else {
            params.set(k, v)?;
        }
    }
    let secret = secret.ok_or("the 2FA link has no secret")?;
    Ok((secret, params))
}

fn strip_prefix_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    let head = s.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix)
        .then(|| &s[prefix.len()..])
}

/// RFC 4648 base32, as sites show it: any case, spaces, dashes and
/// padding allowed.
fn base32(text: &str) -> Result<Zeroizing<Vec<u8>>, String> {
    let mut out = Zeroizing::new(Vec::with_capacity(text.len() * 5 / 8));
    let (mut acc, mut bits) = (0u64, 0u32);
    for c in text.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a',
            b'2'..=b'7' => c - b'2' + 26,
            b' ' | b'-' | b'=' => continue,
            _ => return Err("the 2FA secret isn't base32".into()),
        };
        acc = (acc << 5) | u64::from(v);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    // The last bits of the secret are still in here.
    acc.zeroize();
    if out.is_empty() {
        return Err("the 2FA secret is empty".into());
    }
    Ok(out)
}

/// HMAC of `msg` under `key` with digest `$d`. The HMAC state holds the
/// key's pad blocks; with the crates' `zeroize` feature it wipes itself
/// when `finalize` drops it, and the output is wiped here. Copies the
/// compiler makes in registers or on the stack can't be reached.
macro_rules! mac {
    ($d:ty, $key:expr, $msg:expr) => {{
        let mut m = <Hmac<$d> as KeyInit>::new_from_slice($key).expect("HMAC takes any key length");
        m.update($msg);
        let mut out = m.finalize().into_bytes();
        let kept = Zeroizing::new(out.to_vec());
        out.as_mut_slice().zeroize();
        kept
    }};
}

/// The code at `unix` seconds, and how many seconds it has left.
pub fn code(key: &[u8], p: &Params, unix: u64) -> (Zeroizing<String>, u64) {
    let counter = (unix / p.period).to_be_bytes();
    let mac = match p.algorithm {
        Algorithm::Sha1 => mac!(sha1::Sha1, key, &counter),
        Algorithm::Sha256 => mac!(sha2::Sha256, key, &counter),
        Algorithm::Sha512 => mac!(sha2::Sha512, key, &counter),
    };
    // Dynamic truncation (RFC 4226 section 5.3).
    let at = usize::from(mac[mac.len() - 1] & 0x0f);
    let bin = u32::from_be_bytes([mac[at] & 0x7f, mac[at + 1], mac[at + 2], mac[at + 3]]);
    let n = bin % 10u32.pow(p.digits);
    let code = Zeroizing::new(format!("{n:0width$}", width = p.digits as usize));
    (code, p.period - unix % p.period)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(digits: u32, algorithm: Algorithm) -> Params {
        Params {
            digits,
            period: 30,
            algorithm,
        }
    }

    #[test]
    fn rfc_6238_vectors() {
        let k1 = b"12345678901234567890";
        let k256 = b"12345678901234567890123456789012";
        let k512 = b"1234567890123456789012345678901234567890123456789012345678901234";
        let cases: &[(u64, &str, &str, &str)] = &[
            (59, "94287082", "46119246", "90693936"),
            (1_111_111_109, "07081804", "68084774", "25091201"),
            (1_111_111_111, "14050471", "67062674", "99943326"),
            (1_234_567_890, "89005924", "91819424", "93441116"),
            (2_000_000_000, "69279037", "90698825", "38618901"),
            (20_000_000_000, "65353130", "77737706", "47863826"),
        ];
        for (t, s1, s256, s512) in cases {
            assert_eq!(*code(k1, &p(8, Algorithm::Sha1), *t).0, *s1, "{t}");
            assert_eq!(*code(k256, &p(8, Algorithm::Sha256), *t).0, *s256, "{t}");
            assert_eq!(*code(k512, &p(8, Algorithm::Sha512), *t).0, *s512, "{t}");
        }
        assert_eq!(code(k1, &p(6, Algorithm::Sha1), 59).1, 1);
    }

    #[test]
    fn six_digits_keep_leading_zeros() {
        // RFC vector 07081804 cut to six digits.
        let (c, _) = code(
            b"12345678901234567890",
            &p(6, Algorithm::Sha1),
            1_111_111_109,
        );
        assert_eq!(*c, "081804");
    }

    #[test]
    fn secrets_as_sites_give_them() {
        // "12345678901234567890" in base32.
        let b32 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        let (k, ps) = parse(b32.as_bytes()).unwrap();
        assert_eq!(&k[..], b"12345678901234567890");
        assert_eq!(ps, Params::default());
        let spaced = "gezd gnbv gy3t qojq gezd gnbv gy3t qojq";
        assert_eq!(&parse(spaced.as_bytes()).unwrap().0[..], &k[..]);
        let link = format!(
            "otpauth://totp/Example:oz?secret={b32}&issuer=Example&digits=8&period=60&algorithm=SHA256"
        );
        let (k2, ps) = parse(link.as_bytes()).unwrap();
        assert_eq!(&k2[..], &k[..]);
        assert_eq!(
            ps,
            Params {
                digits: 8,
                period: 60,
                algorithm: Algorithm::Sha256
            }
        );
        assert!(parse(b"otpauth://hotp/x?secret=GEZD").is_err());
        assert!(parse(b"otpauth://totp/x?issuer=y").is_err());
        assert!(parse(b"not base32!").is_err());
        assert!(parse(b"").is_err());
        assert!(parse(format!("otpauth://totp/x?secret={b32}&digits=9").as_bytes()).is_err());
    }
}
