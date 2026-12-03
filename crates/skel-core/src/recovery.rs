//! Recovery words (ADR-001 Q4, A5; plan I3).
//!
//! A 128-bit random seed shown once as 12 words from the BIP-39 English
//! list. 12 words carry 132 bits: the seed plus a 4-bit checksum. The
//! checksum is keyed by the format version (`skeletal/recovery/checksum/v1`),
//! so words from a future format won't quietly pass as v1.
//!
//! From the seed come two keys, each with its own context string:
//! an X-Wing key that can open vault keys (recovery is a "device on paper")
//! and an Ed25519 key that signs commits (A5). The words are never stored.

use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::crypto::{CryptoError, fill_random, sign, xwing};

pub const WORDS: usize = 12;
const SEED_LEN: usize = 16;

mod ctx {
    pub const CHECKSUM: &str = "skeletal/recovery/checksum/v1";
    pub const XWING: &str = "skeletal/recovery/xwing/v1";
    pub const ED25519: &str = "skeletal/recovery/ed25519/v1";
}

static LIST: &str = include_str!("words/bip39-english.txt");

/// The 2048-word list, in order.
pub fn wordlist() -> impl Iterator<Item = &'static str> {
    LIST.lines()
}

fn words() -> &'static [&'static str] {
    static WORDS: std::sync::OnceLock<Vec<&'static str>> = std::sync::OnceLock::new();
    WORDS.get_or_init(|| wordlist().collect())
}

fn index_of(word: &str) -> Option<u16> {
    // The list is sorted, so binary search works.
    words()
        .binary_search(&word)
        .ok()
        .and_then(|i| u16::try_from(i).ok())
}

fn word_at(i: u16) -> &'static str {
    // `i` is 11 bits and the list has 2048 words (pinned by a test).
    words()[usize::from(i)]
}

/// Why typed words were refused. Messages never repeat the words.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WordsError {
    /// Not exactly 12 words.
    Count(usize),
    /// Word number `n` (1-based) isn't on the list.
    Unknown(usize),
    /// All words are on the list but the checksum fails: probably a typo.
    Checksum,
}

impl std::fmt::Display for WordsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            WordsError::Count(n) => write!(f, "expected 12 words, got {n}"),
            WordsError::Unknown(n) => {
                write!(f, "word {n} isn't a recovery word; check its spelling")
            }
            WordsError::Checksum => {
                f.write_str("these words don't fit together; check each one and their order")
            }
        }
    }
}

/// The recovery secret. Zeroizes on drop; never printed by `Debug`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Recovery([u8; SEED_LEN]);

/// Compares in constant time.
impl PartialEq for Recovery {
    fn eq(&self, other: &Recovery) -> bool {
        subtle::ConstantTimeEq::ct_eq(&self.0[..], &other.0[..]).into()
    }
}

impl Eq for Recovery {}

impl std::fmt::Debug for Recovery {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Recovery(..)")
    }
}

fn checksum(seed: &[u8; SEED_LEN]) -> u8 {
    blake3::derive_key(ctx::CHECKSUM, seed)[0] >> 4
}

impl Recovery {
    pub fn generate() -> Result<Recovery, CryptoError> {
        let mut seed = [0u8; SEED_LEN];
        fill_random(&mut seed)?;
        Ok(Recovery(seed))
    }

    #[cfg(test)]
    fn from_seed(seed: [u8; SEED_LEN]) -> Recovery {
        Recovery(seed)
    }

    /// The 12 words separated by spaces, to show once. The caller must not
    /// log or store them.
    pub fn words(&self) -> Zeroizing<String> {
        // 128 bits of seed followed by 4 bits of checksum, 11 bits a word.
        let mut bits = Zeroizing::new([0u8; 17]);
        bits[..SEED_LEN].copy_from_slice(&self.0);
        bits[SEED_LEN] = checksum(&self.0) << 4;
        let mut out = Zeroizing::new(String::with_capacity(WORDS * 9));
        for w in 0..WORDS {
            let mut idx = 0u16;
            for b in 0..11 {
                let bit = w * 11 + b;
                let set = (bits[bit / 8] >> (7 - bit % 8)) & 1;
                idx = (idx << 1) | u16::from(set);
            }
            if w > 0 {
                out.push(' ');
            }
            out.push_str(word_at(idx));
        }
        out
    }

    /// Parses typed words: case and extra spaces don't matter.
    pub fn from_words(text: &str) -> Result<Recovery, WordsError> {
        let lower = Zeroizing::new(text.to_lowercase());
        let words: Vec<&str> = lower.split_whitespace().collect();
        if words.len() != WORDS {
            return Err(WordsError::Count(words.len()));
        }
        let mut bits = Zeroizing::new([0u8; 17]);
        for (w, word) in words.iter().enumerate() {
            let idx = index_of(word).ok_or(WordsError::Unknown(w + 1))?;
            for b in 0..11 {
                if (idx >> (10 - b)) & 1 == 1 {
                    let bit = w * 11 + b;
                    bits[bit / 8] |= 1 << (7 - bit % 8);
                }
            }
        }
        let mut seed = [0u8; SEED_LEN];
        seed.copy_from_slice(&bits[..SEED_LEN]);
        let r = Recovery(seed);
        seed.zeroize();
        if checksum(&r.0) != bits[SEED_LEN] >> 4 {
            return Err(WordsError::Checksum);
        }
        Ok(r)
    }

    /// The X-Wing key that opens vault keys sealed to recovery.
    pub fn xwing(&self) -> xwing::SecretKey {
        xwing::SecretKey::from_seed(blake3::derive_key(ctx::XWING, &self.0))
    }

    /// The Ed25519 key that signs recovery actions (A5).
    pub fn signing(&self) -> sign::SigningKey {
        sign::SigningKey::from_seed(blake3::derive_key(ctx::ED25519, &self.0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn list_is_bip39_english() {
        let words: Vec<_> = wordlist().collect();
        assert_eq!(words.len(), 2048);
        assert_eq!(words[0], "abandon");
        assert_eq!(words[2047], "zoo");
        // Pins every word: one swapped word would change every phrase.
        // BLAKE3 of the file; its SHA-256 is in words/README.md.
        assert_eq!(
            blake3::hash(LIST.as_bytes()).to_hex().as_str(),
            "43afe08c75f902534cfd2a694bef11db381f4804cd3ef76cd05a8ad0d7199122"
        );
        let mut sorted = words.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted, words);
    }

    #[test]
    fn round_trip() {
        for _ in 0..50 {
            let r = Recovery::generate().unwrap();
            let words = r.words().to_string();
            assert_eq!(Recovery::from_words(&words).unwrap(), r);
            assert_eq!(
                Recovery::from_words(&format!("  {}\n", words.to_uppercase())).unwrap(),
                r
            );
        }
    }

    #[test]
    fn known_vector() {
        // Seed of zeros: the first 11 words are all "abandon"; the last word
        // holds 7 zero bits plus our checksum, so it differs from BIP-39's.
        let r = Recovery::from_seed([0; 16]);
        let w: Vec<String> = r.words().split(' ').map(str::to_owned).collect();
        assert!(w[..11].iter().all(|x| *x == "abandon"));
        let c = checksum(&[0; 16]);
        assert_eq!(w[11], word_at(u16::from(c)));
        assert_eq!(w.len(), 12);
    }

    #[test]
    fn errors() {
        let r = Recovery::from_seed([7; 16]);
        let all = r.words();
        let words: Vec<&str> = all.split(' ').collect();
        assert_eq!(
            Recovery::from_words(&words[..11].join(" ")),
            Err(WordsError::Count(11))
        );
        let mut typo = words.clone();
        typo[3] = "notaword";
        assert_eq!(
            Recovery::from_words(&typo.join(" ")),
            Err(WordsError::Unknown(4))
        );
        // Swapping two different words almost always breaks the checksum;
        // try every swap and require most to be caught.
        let mut caught = 0;
        let mut total = 0;
        for i in 0..12 {
            for j in i + 1..12 {
                if words[i] == words[j] {
                    continue;
                }
                let mut s = words.clone();
                s.swap(i, j);
                total += 1;
                if Recovery::from_words(&s.join(" ")) == Err(WordsError::Checksum) {
                    caught += 1;
                }
            }
        }
        assert!(caught * 10 >= total * 8, "{caught}/{total}");
    }

    #[test]
    fn derived_keys_are_separate_and_stable() {
        let r = Recovery::from_seed([1; 16]);
        assert_eq!(
            r.xwing().seed(),
            Recovery::from_seed([1; 16]).xwing().seed()
        );
        assert_ne!(r.xwing().seed(), r.signing().seed());
        assert_eq!(format!("{r:?}"), "Recovery(..)");
    }

    #[test]
    fn error_messages_never_contain_words() {
        let e = Recovery::from_words("abandon secretword").unwrap_err();
        assert!(!e.to_string().contains("secretword"));
    }
}
