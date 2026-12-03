//! Generated passwords and passphrases (SPEC-001 4.3, P7).
//!
//! OS randomness only. Characters and words are picked by rejection
//! sampling, so there is no modulo bias. If a named set ends up missing from
//! a password, the whole password is drawn again rather than patched.

use zeroize::Zeroizing;

use crate::crypto::{CryptoError, fill_random};
use crate::format::{CharSet, Recipe};

pub const DEFAULT_LENGTH: u16 = 24;
pub const DEFAULT_WORDS: u8 = 6;

static EFF: &str = include_str!("words/eff-large.txt");

/// The longest word in the EFF list.
const MAX_WORD: usize = 9;

pub fn eff_words() -> impl Iterator<Item = &'static str> {
    EFF.lines()
}

const SYMBOLS: &str = "!#$%&()*+,-./:;<=>?@[]^_{|}~";

fn chars(set: CharSet) -> &'static str {
    match set {
        CharSet::Letters => "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ",
        CharSet::Lower => "abcdefghijklmnopqrstuvwxyz",
        CharSet::Upper => "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
        CharSet::Digits => "0123456789",
        CharSet::Symbols => SYMBOLS,
    }
}

/// A uniform number below `n` (n ≤ 2^32).
fn below(n: u32) -> Result<u32, CryptoError> {
    let zone = u32::MAX - (u32::MAX % n);
    loop {
        let mut b = [0u8; 4];
        fill_random(&mut b)?;
        let v = u32::from_be_bytes(b);
        if v < zone {
            return Ok(v % n);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GenError {
    /// `exclude` removed every character of a set.
    EmptySet,
    Crypto(CryptoError),
}

impl From<CryptoError> for GenError {
    fn from(e: CryptoError) -> Self {
        GenError::Crypto(e)
    }
}

impl std::fmt::Display for GenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            GenError::EmptySet => f.write_str("`exclude` leaves a character set empty"),
            GenError::Crypto(e) => write!(f, "{e}"),
        }
    }
}

/// Bits of entropy the recipe gives (for the under-80-bits warning).
pub fn entropy_bits(r: &Recipe) -> f64 {
    if let Some(w) = r.words {
        return f64::from(w) * (7776f64).log2();
    }
    let alphabet = alphabet(r).map(|a| a.len()).unwrap_or(0).max(1);
    f64::from(r.length.unwrap_or(DEFAULT_LENGTH)) * (alphabet as f64).log2()
}

fn sets(r: &Recipe) -> Vec<CharSet> {
    r.sets
        .clone()
        .unwrap_or_else(|| vec![CharSet::Letters, CharSet::Digits, CharSet::Symbols])
}

fn alphabet(r: &Recipe) -> Result<Vec<char>, GenError> {
    let ex = r.exclude.as_deref().unwrap_or("");
    let mut all: Vec<char> = Vec::new();
    for s in sets(r) {
        let part: Vec<char> = chars(s).chars().filter(|c| !ex.contains(*c)).collect();
        if part.is_empty() {
            return Err(GenError::EmptySet);
        }
        for c in part {
            if !all.contains(&c) {
                all.push(c);
            }
        }
    }
    Ok(all)
}

/// Generates a value from a recipe.
pub fn generate(r: &Recipe) -> Result<Zeroizing<String>, GenError> {
    if let Some(n) = r.words {
        let words: Vec<&str> = eff_words().collect();
        let sep = r.separator.as_deref().unwrap_or("-");
        // Reserved up front so the buffer never regrows and leaves a
        // partial passphrase behind (the longest word has 9 letters,
        // pinned by `eff_list`).
        let n_words = usize::from(n);
        let mut out = Zeroizing::new(String::with_capacity(n_words * (MAX_WORD + sep.len())));
        for i in 0..n {
            if i > 0 {
                out.push_str(sep);
            }
            out.push_str(words[below(words.len() as u32)? as usize]);
        }
        return Ok(out);
    }
    let alpha = alphabet(r)?;
    let len = usize::from(r.length.unwrap_or(DEFAULT_LENGTH));
    let ex = r.exclude.as_deref().unwrap_or("");
    let need: Vec<Vec<char>> = sets(r)
        .into_iter()
        .map(|s| chars(s).chars().filter(|c| !ex.contains(*c)).collect())
        .collect();
    loop {
        let mut out = Zeroizing::new(String::with_capacity(len));
        for _ in 0..len {
            out.push(alpha[below(alpha.len() as u32)? as usize]);
        }
        // Every named set must appear, if the length allows it.
        if len < need.len() || need.iter().all(|set| out.chars().any(|c| set.contains(&c))) {
            return Ok(out);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn eff_list() {
        let w: Vec<_> = eff_words().collect();
        assert_eq!(w.len(), 7776);
        assert_eq!((w[0], w[7775]), ("abacus", "zoom"));
        assert_eq!(w.iter().map(|x| x.len()).max(), Some(MAX_WORD));
        // Pins every word by the file's BLAKE3 hash (words/README.md has it,
        // and the SHA-256 too).
        assert_eq!(
            blake3::hash(include_bytes!("words/eff-large.txt"))
                .to_hex()
                .as_str(),
            "af809c5955286a77b5e182b5916ae659e3a675cbbb58f65deb41fc1ed170acb9"
        );
    }

    #[test]
    fn passphrase_buffer_never_regrows() {
        for sep in ["-", " ", "::"] {
            let r = Recipe {
                words: Some(12),
                separator: Some(sep.into()),
                ..Recipe::default()
            };
            let p = generate(&r).unwrap();
            assert!(p.capacity() >= p.len());
            assert_eq!(p.capacity(), 12 * (MAX_WORD + sep.len()));
        }
    }

    #[test]
    fn passwords() {
        let r = Recipe::default();
        for _ in 0..100 {
            let p = generate(&r).unwrap();
            assert_eq!(p.chars().count(), 24);
            assert!(p.chars().any(|c| c.is_ascii_digit()));
            assert!(p.chars().any(|c| SYMBOLS.contains(c)));
        }
        let r = Recipe {
            length: Some(12),
            sets: Some(vec![CharSet::Digits]),
            exclude: Some("0123".into()),
            ..Recipe::default()
        };
        let p = generate(&r).unwrap();
        assert!(p.chars().all(|c| ('4'..='9').contains(&c)), "{}", &*p);
        let r = Recipe {
            sets: Some(vec![CharSet::Digits]),
            exclude: Some("0123456789".into()),
            ..Recipe::default()
        };
        assert_eq!(generate(&r).unwrap_err(), GenError::EmptySet);
        assert!(entropy_bits(&Recipe::default()) > 140.0);
    }

    #[test]
    fn passphrases() {
        let r = Recipe {
            words: Some(6),
            separator: Some(" ".into()),
            ..Recipe::default()
        };
        let p = generate(&r).unwrap();
        assert_eq!(p.split(' ').count(), 6);
        assert!((entropy_bits(&r) - 77.5).abs() < 0.1);
    }

    #[test]
    fn no_bias_smoke() {
        let mut counts = [0u32; 3];
        for _ in 0..3000 {
            counts[below(3).unwrap() as usize] += 1;
        }
        assert!(counts.iter().all(|c| (800..1200).contains(c)), "{counts:?}");
    }
}
