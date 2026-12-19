//! Fuzzing the incremental sync path (SPEC-005 §8): random `didChange`
//! edits, in both column encodings, against a model that counts columns
//! its own way. Seeded, so a failure names its seed and replays.

use lsp_types::{Position, Range};
use serde_json::{Value, json};

use super::{Client, Fake, URI, fake_meta, refreshing};
use crate::lines::{Encoding, apply_change};

/// xorshift64*: no dependency, same sequence on every machine.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
}

/// Bits of vault files and the characters that make columns hard.
const PIECES: &[&str] = &[
    "vault \"personal\" id=\"vlt_4q7k2m3x3w6r5t7v6y2z2a4b6c\" format=1\n",
    "login \"github\" {\n",
    "}\n",
    "    password (sealed)\"skeletal:v1:AAAA\"\n",
    "    username \"oz\"\n",
    "    token (ref)\"personal/github#password\"\n",
    "    pin (generate)\"6 digits\"\n",
    "\"",
    " ",
    "\n",
    "\r\n",
    "\r",
    "é",
    "😀",
    "𝄞",
    "\u{FEFF}",
    "{",
    "}",
    ";",
    "//",
    "/*",
    "*/",
    "\\",
    "#",
    "x",
    "\t",
    "=",
];

fn text(rng: &mut Rng, pieces: usize) -> String {
    (0..pieces)
        .map(|_| PIECES[rng.below(PIECES.len())])
        .collect()
}

/// Up to `max - 1` pieces.
fn some(rng: &mut Rng, max: usize) -> String {
    let n = rng.below(max);
    text(rng, n)
}

/// The position of char index `i`, counted without `LineIndex`. Lines
/// end at `\n`, `\r\n` or a lone `\r`.
fn model_position(chars: &[char], i: usize, enc: Encoding) -> Position {
    let (mut line, mut col) = (0u32, 0u32);
    for (j, &c) in chars[..i].iter().enumerate() {
        let ends = c == '\n' || (c == '\r' && chars.get(j + 1) != Some(&'\n'));
        if ends {
            line += 1;
            col = 0;
        } else {
            col += match enc {
                Encoding::Utf8 => c.len_utf8(),
                Encoding::Utf16 => c.len_utf16(),
            } as u32;
        }
    }
    Position::new(line, col)
}

/// Moves `i` off the middle of a `\r\n`, where no position points.
fn whole(chars: &[char], i: usize) -> usize {
    if i > 0 && chars[i - 1] == '\r' && chars.get(i) == Some(&'\n') {
        i - 1
    } else {
        i
    }
}

/// A random edit with good positions, applied to the model and to the
/// text the server's way.
fn good_edit(rng: &mut Rng, model: &mut Vec<char>, text: &mut String, enc: Encoding) -> Value {
    if rng.below(40) == 0 {
        let new = some(rng, 12);
        *model = new.chars().collect();
        apply_change(text, None, &new, enc);
        return json!({ "text": new });
    }
    let mut a = whole(model, rng.below(model.len() + 1));
    let mut b = whole(model, rng.below(model.len() + 1));
    if a > b {
        std::mem::swap(&mut a, &mut b);
    }
    if rng.below(3) == 0 {
        b = a;
    }
    let new = some(rng, 4);
    let range = Range::new(model_position(model, a, enc), model_position(model, b, enc));
    model.splice(a..b, new.chars());
    apply_change(text, Some(range), &new, enc);
    json!({ "range": range, "text": new })
}

/// Any position at all: past the end, mid-character, huge, reversed.
fn any_position(rng: &mut Rng, text: &str) -> Position {
    let lines = text.matches('\n').count() as u32;
    let line = match rng.below(5) {
        0 => u32::MAX,
        _ => rng.below(lines as usize + 3) as u32,
    };
    let character = match rng.below(6) {
        0 => u32::MAX,
        _ => rng.below(30) as u32,
    };
    Position::new(line, character)
}

#[test]
fn incremental_edits_match_the_model() {
    for enc in [Encoding::Utf16, Encoding::Utf8] {
        for seed in 1..=40u64 {
            let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15));
            let mut t = text(&mut rng, 30);
            let mut model: Vec<char> = t.chars().collect();
            for step in 0..400 {
                good_edit(&mut rng, &mut model, &mut t, enc);
                assert_eq!(
                    t,
                    model.iter().collect::<String>(),
                    "seed {seed}, step {step}, {enc:?}"
                );
            }
        }
    }
}

#[test]
fn bad_positions_clamp_and_keep_the_text_whole() {
    for enc in [Encoding::Utf16, Encoding::Utf8] {
        for seed in 1..=40u64 {
            let mut rng = Rng(seed.wrapping_mul(0xD1B5_4A32_D192_ED03));
            let mut t = text(&mut rng, 30);
            for _ in 0..400 {
                let before = t.clone();
                let range = Range::new(any_position(&mut rng, &t), any_position(&mut rng, &t));
                let new = some(&mut rng, 3);
                apply_change(&mut t, Some(range), &new, enc);
                // Whatever the positions, the edit only replaces one span.
                let keep = before.len() + new.len() - t.len();
                assert!(t.len() >= new.len() && keep <= before.len(), "seed {seed}");
                assert!(t.contains(&new), "seed {seed}");
            }
        }
    }
}

/// The server, fed random edits (good ones, then bad ones too), answers
/// every request and ends with the same view as a fresh open of the
/// model's text.
#[test]
fn server_survives_random_edits_and_agrees_with_a_fresh_open() {
    for (seed, caps) in [
        (7u64, refreshing()),
        (
            11,
            json!({ "general": { "positionEncodings": ["utf-8"] },
                    "workspace": { "inlayHint": { "refreshSupport": true } } }),
        ),
    ] {
        let enc = if seed == 11 {
            Encoding::Utf8
        } else {
            Encoding::Utf16
        };
        let mut rng = Rng(seed);
        let mut c = Client::start_with(caps.clone(), Box::new(Fake(Ok(fake_meta(0)))));
        let mut t = text(&mut rng, 40);
        let mut model: Vec<char> = t.chars().collect();
        c.open(URI, &t);
        let mut version = 1;
        for round in 0..30 {
            let mut changes = Vec::new();
            for _ in 0..rng.below(6) + 1 {
                changes.push(good_edit(&mut rng, &mut model, &mut t, enc));
            }
            version += 1;
            c.notify(
                "textDocument/didChange",
                json!({ "textDocument": { "uri": URI, "version": version }, "contentChanges": changes }),
            );
            c.diagnostics();
            let view = view(&mut c, &mut rng, &t);
            let mut fresh = Client::start_with(caps.clone(), Box::new(Fake(Ok(fake_meta(0)))));
            fresh.open(URI, &model.iter().collect::<String>());
            assert_eq!(
                view,
                view_at(&mut fresh, &view.1),
                "seed {seed}, round {round}"
            );
            fresh.shutdown();
        }
        // Now with positions no editor should send.
        for _ in 0..30 {
            let range = Range::new(any_position(&mut rng, &t), any_position(&mut rng, &t));
            let new = some(&mut rng, 3);
            apply_change(&mut t, Some(range), &new, enc);
            version += 1;
            c.notify(
                "textDocument/didChange",
                json!({ "textDocument": { "uri": URI, "version": version },
                        "contentChanges": [{ "range": range, "text": new }] }),
            );
            c.diagnostics();
            view(&mut c, &mut rng, &t);
        }
        c.shutdown();
    }
}

/// What the server says about the document, and the positions asked at.
type View = (Vec<Value>, Vec<Position>);

fn view(c: &mut Client, rng: &mut Rng, text: &str) -> View {
    let at: Vec<Position> = (0..4).map(|_| any_position(rng, text)).collect();
    view_at(c, &at)
}

fn view_at(c: &mut Client, at: &[Position]) -> View {
    let mut out = Vec::new();
    for m in [
        "textDocument/documentSymbol",
        "textDocument/foldingRange",
        "textDocument/semanticTokens/full",
    ] {
        out.push(c.request(m, Client::doc(URI)));
    }
    out.push(c.request(
        "textDocument/inlayHint",
        json!({ "textDocument": { "uri": URI },
                "range": { "start": { "line": 0, "character": 0 }, "end": { "line": 9999, "character": 0 } } }),
    ));
    for p in at {
        for m in ["textDocument/hover", "textDocument/completion"] {
            out.push(c.request(m, json!({ "textDocument": { "uri": URI }, "position": p })));
        }
    }
    (out, at.to_vec())
}
