//! Output scrubbing for agent sessions (I1, CLI-2): `skel run` stays the
//! parent and replaces every value it handed the child, and the common
//! encodings of it, before output reaches the agent.
//!
//! Streaming: output arrives in chunks, so the scrubber keeps back the last
//! `longest - 1` bytes until it knows they don't start a match.
//!
//! This is a seatbelt, not a wall: a program that prints a value reversed,
//! split or re-encoded some other way gets past it. The real fence is that
//! agents never get `get` or reveal, and only values in the repo's scope.

use zeroize::Zeroizing;

pub const MASK: &[u8] = b"[skeletal: hidden]";

/// Values shorter than this aren't scrubbed: hiding every "on" or "1"
/// would wreck output and hide nothing worth hiding.
pub const MIN_LEN: usize = 6;

#[derive(Debug)]
pub struct Scrubber {
    needles: Vec<Zeroizing<Vec<u8>>>,
    longest: usize,
    held: Zeroizing<Vec<u8>>,
    pub hits: usize,
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const B64URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn base64(data: &[u8], table: &[u8; 64], pad: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len().div_ceil(3) * 4);
    for c in data.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        let chars = c.len() + 1;
        for i in 0..4 {
            if i < chars {
                out.push(table[((n >> (18 - 6 * i)) & 63) as usize]);
            } else if pad {
                out.push(b'=');
            }
        }
    }
    out
}

fn hex(data: &[u8], upper: bool) -> Vec<u8> {
    let t: &[u8; 16] = if upper {
        b"0123456789ABCDEF"
    } else {
        b"0123456789abcdef"
    };
    data.iter()
        .flat_map(|b| [t[usize::from(b >> 4)], t[usize::from(b & 15)]])
        .collect()
}

fn url_encode(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for &b in data {
        if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
            out.push(b);
        } else {
            out.extend_from_slice(format!("%{b:02X}").as_bytes());
        }
    }
    out
}

/// The base64 text of `v` when it sits `k` bytes into a longer encoded
/// string (`k` = 1 or 2), keeping only the characters that depend on `v`
/// alone. `Basic base64("user:" + secret)` puts the secret at such an
/// offset.
fn base64_at(v: &[u8], k: usize, table: &[u8; 64]) -> Vec<u8> {
    let mut padded = vec![0u8; k];
    padded.extend_from_slice(v);
    let enc = base64(&padded, table, false);
    let first = (8 * k).div_ceil(6);
    let last = (8 * (k + v.len())) / 6;
    enc.get(first..last).map(<[u8]>::to_vec).unwrap_or_default()
}

/// Every form of `v` that gets scrubbed.
pub fn forms(v: &[u8]) -> Vec<Vec<u8>> {
    let mut f = vec![
        v.to_vec(),
        base64(v, B64, true),
        base64(v, B64, false),
        base64(v, B64URL, false),
        hex(v, false),
        hex(v, true),
        url_encode(v),
        base64_at(v, 1, B64),
        base64_at(v, 2, B64),
        base64_at(v, 1, B64URL),
        base64_at(v, 2, B64URL),
    ];
    // A JSON-escaped copy, for values with quotes or backslashes.
    if v.iter().any(|b| *b == b'"' || *b == b'\\') {
        let mut j = Vec::new();
        for &b in v {
            if b == b'"' || b == b'\\' {
                j.push(b'\\');
            }
            j.push(b);
        }
        f.push(j);
    }
    f.sort();
    f.dedup();
    f
}

impl Scrubber {
    pub fn new<'a>(values: impl IntoIterator<Item = &'a [u8]>) -> Scrubber {
        let mut needles: Vec<Zeroizing<Vec<u8>>> = Vec::new();
        for v in values {
            if v.len() >= MIN_LEN {
                needles.extend(forms(v).into_iter().map(Zeroizing::new));
            }
        }
        // Longest first, so a value that contains another is masked whole.
        needles.sort_by_key(|n| std::cmp::Reverse(n.len()));
        let longest = needles.first().map_or(0, |n| n.len());
        Scrubber {
            needles,
            longest,
            held: Zeroizing::new(Vec::new()),
            hits: 0,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.needles.is_empty()
    }

    fn mask(&mut self, buf: &[u8], out: &mut Vec<u8>, at_end: bool) -> usize {
        // Returns how many bytes of `buf` were consumed (everything that
        // can't be the start of a match cut off by the chunk's end).
        let mut i = 0;
        let keep = if at_end {
            0
        } else {
            self.longest.saturating_sub(1)
        };
        let safe_end = buf.len().saturating_sub(keep);
        while i < buf.len() {
            let rest = &buf[i..];
            // A longer needle may still be arriving: masking the shorter one
            // now would let the longer one's tail through in the clear.
            if !at_end
                && i >= safe_end
                && self
                    .needles
                    .iter()
                    .any(|n| n.len() > rest.len() && n.starts_with(rest))
            {
                break;
            }
            if let Some(n) = self.needles.iter().find(|n| rest.starts_with(n)) {
                out.extend_from_slice(MASK);
                i += n.len();
                self.hits += 1;
                continue;
            }
            if i >= safe_end {
                break;
            }
            out.push(buf[i]);
            i += 1;
        }
        i
    }

    /// Scrubs a chunk; may hold back a few bytes for the next one.
    pub fn push(&mut self, chunk: &[u8]) -> Vec<u8> {
        if self.needles.is_empty() {
            return chunk.to_vec();
        }
        let mut buf = Zeroizing::new(std::mem::take(&mut *self.held));
        buf.extend_from_slice(chunk);
        let mut out = Vec::with_capacity(buf.len());
        let used = self.mask(&buf, &mut out, false);
        self.held = Zeroizing::new(buf[used..].to_vec());
        out
    }

    /// Flushes what's held back at the end of the stream.
    pub fn finish(&mut self) -> Vec<u8> {
        let buf = Zeroizing::new(std::mem::take(&mut *self.held));
        let mut out = Vec::new();
        // Nothing more is coming, so hold nothing back.
        let used = self.mask(&buf, &mut out, true);
        out.extend_from_slice(&buf[used..]);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all(s: &mut Scrubber, chunks: &[&[u8]]) -> Vec<u8> {
        let mut out = Vec::new();
        for c in chunks {
            out.extend(s.push(c));
        }
        out.extend(s.finish());
        out
    }

    #[test]
    fn encodings() {
        assert_eq!(base64(b"hunter2", B64, true), b"aHVudGVyMg==");
        assert_eq!(base64(b"hunter2", B64, false), b"aHVudGVyMg");
        assert_eq!(hex(b"\xff\x01", false), b"ff01");
        assert_eq!(url_encode(b"a b/c"), b"a%20b%2Fc");
    }

    #[test]
    fn masks_every_form_across_chunks() {
        let secret = b"sk-live-abc123/xyz";
        let mut s = Scrubber::new([&secret[..]]);
        let text = format!(
            "raw={} b64={} hex={} url={} end",
            std::str::from_utf8(secret).unwrap(),
            String::from_utf8(base64(secret, B64, true)).unwrap(),
            String::from_utf8(hex(secret, false)).unwrap(),
            String::from_utf8(url_encode(secret)).unwrap(),
        );
        // Feed it one byte at a time: matches span chunks.
        let bytes = text.as_bytes();
        let chunks: Vec<&[u8]> = bytes.chunks(1).collect();
        let out = String::from_utf8(all(&mut s, &chunks)).unwrap();
        assert_eq!(
            out,
            "raw=[skeletal: hidden] b64=[skeletal: hidden] hex=[skeletal: hidden] url=[skeletal: hidden] end"
        );
        assert_eq!(s.hits, 4);
    }

    #[test]
    fn a_longer_value_is_not_cut_by_a_shorter_prefix() {
        let mut s = Scrubber::new([&b"abcdef"[..], &b"abcdefghij"[..]]);
        // Split right after the short value, while the long one is arriving.
        for split in 1..16 {
            let text = b"x abcdefghij y";
            let (a, b) = text.split_at(split.min(text.len()));
            assert_eq!(
                all(&mut s, &[a, b]),
                b"x [skeletal: hidden] y",
                "split at {split}"
            );
        }
        // The short one alone is still masked, at the end of the stream too.
        assert_eq!(all(&mut s, &[b"x abcdef", b""]), b"x [skeletal: hidden]");
        assert_eq!(all(&mut s, &[b"abcdefgh"]), b"[skeletal: hidden]gh");
    }

    #[test]
    fn base64_at_any_offset() {
        let secret = b"hunter2-secret";
        for prefix in [&b""[..], b"u", b"us", b"user:", b"ab:"] {
            let mut whole = prefix.to_vec();
            whole.extend_from_slice(secret);
            whole.extend_from_slice(b"!");
            let text = base64(&whole, B64, true);
            let mut s = Scrubber::new([&secret[..]]);
            let out = all(&mut s, &[&text]);
            assert!(
                s.hits > 0,
                "prefix {prefix:?}: {}",
                String::from_utf8_lossy(&out)
            );
        }
    }

    #[test]
    fn short_values_and_plain_output() {
        let mut s = Scrubber::new([&b"on"[..]]);
        assert!(s.is_empty());
        assert_eq!(all(&mut s, &[b"turn it on"]), b"turn it on");
        let mut s = Scrubber::new([&b"abcdefgh"[..]]);
        assert_eq!(all(&mut s, &[b"abcdefg", b"x tail"]), b"abcdefgx tail");
        assert_eq!(all(&mut s, &[b"no secrets here"]), b"no secrets here");
    }
}
