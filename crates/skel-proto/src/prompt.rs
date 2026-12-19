//! What skeletald says to a prompt it started, and what the prompt answers
//! (SPEC-003 section 4 "Prompts", KH-6, K1).
//!
//! skeletald starts the prompt program itself and hands it one end of a
//! private socket pair. Nothing else can reach that socket, so an answer
//! on it came from the window skeletald drew, not from a program posing
//! as one. Each message is one frame ([`crate::frame`]) of strict JSON.
//!
//! 1. skeletald sends a [`Show`].
//! 2. The prompt draws it and sends back one [`Answer`]: the request id,
//!    the hash of the [`Show`] it drew ([`shown_hash`]) and the choice.
//!
//! skeletald accepts the answer only if the id and hash match what it sent
//! and the choice is one it offered. Closing the socket, a timeout or any
//! mismatch counts as "no".

use serde::{Deserialize, Serialize};

/// Protocol version, checked on both sides.
pub const VERSION: u32 = 1;

/// BLAKE3 context for [`shown_hash`] (X-6: one context per use).
pub const SHOWN_CONTEXT: &str = "skeletal/prompt-shown/v1";

/// Most choices a prompt may offer.
pub const MAX_CHOICES: usize = 4;

/// Longest text of each kind, in bytes. A prompt this long is a bug or an
/// attempt to push what matters off screen; either way it isn't drawn.
pub const MAX_TITLE: usize = 120;
pub const MAX_DETAIL: usize = 300;
pub const MAX_COMMAND: usize = 400;
pub const MAX_FROM: usize = 120;
pub const MAX_LABEL: usize = 32;
pub const MAX_NAMES: usize = 16;
pub const MAX_NAME: usize = 128;

/// Which window shape to draw (mockups, canvas row "Milestone 2").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    /// Delete, purge, reveal, restore a backup: a yes/no on your own action.
    Confirm,
    /// Something else wants a value or a change: an agent's command, a
    /// sensitive vault, a new MCP server, a mode change.
    Approve,
    /// Type or paste a new value for one field (hidden entry). The value
    /// comes back by fd with the second choice, never in the JSON.
    Entry,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Choice {
    /// Returned in the answer, e.g. `deny`, `once`, `hour`, `session`.
    pub id: String,
    /// Button text.
    pub label: String,
    /// Drawn as the suggested button. Only a colour: keyboard focus always
    /// starts on the first choice, which must be the safe one. Never on a
    /// `danger` choice.
    #[serde(default)]
    pub primary: bool,
    /// Drawn as destructive (purge, delete).
    #[serde(default)]
    pub danger: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Show {
    pub version: u32,
    /// Random, one per prompt.
    pub id: String,
    pub kind: Kind,
    /// One line, e.g. "claude wants the prod vault".
    pub title: String,
    /// A second line, e.g. the folder it's asking from.
    #[serde(default)]
    pub detail: Option<String>,
    /// The command it will run, shown as code, verbatim, with any escape
    /// drawn visibly. The only field that may hold newlines.
    #[serde(default)]
    pub command: Option<String>,
    /// Variable names or item paths involved. Never values.
    #[serde(default)]
    pub names: Vec<String>,
    /// Who is asking, as skeletald decided it (never what the client says).
    pub from: String,
    /// The safe choice first: it has focus when the window opens, so Enter
    /// on a prompt you didn't expect does nothing harmful.
    pub choices: Vec<Choice>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Answer {
    pub version: u32,
    /// The [`Show::id`] this answers.
    pub id: String,
    /// [`shown_hash`] of the [`Show`] that was drawn, as hex.
    pub shown: String,
    /// One of the offered [`Choice::id`]s.
    pub choice: String,
    /// [`Kind::Entry`] only, with its second choice: index of the fd that
    /// carries the value typed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<u8>,
}

impl Show {
    /// Checks a show is drawable: right version; 1 to [`MAX_CHOICES`]
    /// choices with distinct ids, the first not `danger`, at most one
    /// primary and never a `danger` one; every text within its limit and
    /// free of control, bidi and invisible format characters (newlines
    /// only in `command`), so what you approve reads as what runs.
    pub fn check(&self) -> Result<(), &'static str> {
        if self.version != VERSION {
            return Err("unknown prompt version");
        }
        if self.choices.is_empty() || self.choices.len() > MAX_CHOICES {
            return Err("a prompt needs 1 to 4 choices");
        }
        for (i, c) in self.choices.iter().enumerate() {
            if c.id.is_empty()
                || c.id.len() > MAX_LABEL
                || self.choices[..i].iter().any(|d| d.id == c.id)
            {
                return Err("choice ids must be distinct, short and not empty");
            }
            text(&c.id, MAX_LABEL, false)?;
            text(&c.label, MAX_LABEL, false)?;
            if c.label.is_empty() {
                return Err("a choice needs a label");
            }
            if c.primary && c.danger {
                return Err("a risky choice is never the primary one");
            }
        }
        if self.choices[0].danger {
            return Err("the first choice must be the safe one");
        }
        if self.choices.iter().filter(|c| c.primary).count() > 1 {
            return Err("at most one primary choice");
        }
        if self.kind == Kind::Entry && (self.choices.len() != 2 || self.choices[1].danger) {
            return Err("an entry prompt has Cancel and one safe way to save");
        }
        text(&self.id, MAX_LABEL, false)?;
        text(&self.title, MAX_TITLE, false)?;
        if self.title.is_empty() {
            return Err("a prompt needs a title");
        }
        if let Some(d) = &self.detail {
            text(d, MAX_DETAIL, false)?;
        }
        if let Some(c) = &self.command {
            text(c, MAX_COMMAND, true)?;
        }
        text(&self.from, MAX_FROM, false)?;
        if self.names.len() > MAX_NAMES {
            return Err("too many names to show");
        }
        for n in &self.names {
            text(n, MAX_NAME, false)?;
        }
        Ok(())
    }
}

/// Checks one piece of text is short and draws as what it says. `code`
/// (the command) may also hold newlines and tabs.
fn text(s: &str, max: usize, code: bool) -> Result<(), &'static str> {
    if s.len() > max {
        return Err("text too long to show");
    }
    if s.chars()
        .any(|c| !(code && matches!(c, '\n' | '\t')) && hidden(c))
    {
        return Err("text has control or invisible characters");
    }
    Ok(())
}

/// Characters that don't draw as themselves: controls, bidi overrides and
/// isolates, zero-width and other format characters, variation selectors,
/// blank fillers and spaces other than the plain one. Look-alike letters
/// (Cyrillic `а`) do draw, and the window marks non-ASCII in a command.
fn hidden(c: char) -> bool {
    c.is_control()
        || (c.is_whitespace() && c != ' ' && c != '\n')
        || matches!(c,
            '\u{00AD}' | '\u{034F}' | '\u{061C}' | '\u{115F}' | '\u{1160}'
            | '\u{17B4}' | '\u{17B5}' | '\u{180B}'..='\u{180F}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{2800}' | '\u{3164}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{FEFF}' | '\u{FFA0}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{1D173}'..='\u{1D17A}'
            | '\u{E0000}'..='\u{E0FFF}')
}

/// The hash of exactly what a prompt was asked to draw: BLAKE3 of its JSON
/// as sent, under [`SHOWN_CONTEXT`], as hex. The prompt hashes the bytes it
/// received; skeletald hashes the bytes it sent.
pub fn shown_hash(show_json: &[u8]) -> String {
    let mut h = blake3::Hasher::new_derive_key(SHOWN_CONTEXT);
    h.update(show_json);
    h.finalize().to_hex().to_string()
}

/// The prompt program's side: its stdin is the socket skeletald gave it.
pub mod client {
    use std::io;
    use std::os::fd::AsFd;
    use std::os::unix::net::UnixStream;

    use super::{Answer, Show, VERSION, shown_hash};
    use crate::frame::Conn;

    /// Takes the socket from stdin. Refuses anything that isn't a socket,
    /// so a prompt started by hand doesn't sit waiting on a terminal.
    pub fn from_stdin() -> io::Result<Conn> {
        let fd = io::stdin().as_fd().try_clone_to_owned()?;
        let st = rustix::fs::fstat(&fd)?;
        if rustix::fs::FileType::from_raw_mode(st.st_mode) != rustix::fs::FileType::Socket {
            return Err(io::Error::other(
                "skel-prompt is started by skeletald, not by hand",
            ));
        }
        Ok(Conn::new(UnixStream::from(fd)))
    }

    /// Reads the one [`Show`] and the hash to answer with.
    pub fn read_show(conn: &mut Conn) -> io::Result<(Show, String)> {
        let body = conn
            .recv()?
            .ok_or_else(|| io::Error::other("skeletald closed the prompt"))?;
        let show: Show = serde_json::from_slice(&body).map_err(io::Error::other)?;
        show.check().map_err(io::Error::other)?;
        let hash = shown_hash(&body);
        Ok((show, hash))
    }

    /// Sends the answer for `show`.
    pub fn answer(conn: &mut Conn, show: &Show, shown: &str, choice: &str) -> io::Result<()> {
        let a = Answer {
            version: VERSION,
            id: show.id.clone(),
            shown: shown.to_owned(),
            choice: choice.to_owned(),
            value: None,
        };
        let body = serde_json::to_vec(&a).map_err(io::Error::other)?;
        conn.send(&body, &[])
    }

    /// Sends an entry prompt's answer with the value typed, in a sealed
    /// memfd: never in the JSON.
    pub fn answer_value(
        conn: &mut Conn,
        show: &Show,
        shown: &str,
        choice: &str,
        value: &[u8],
    ) -> io::Result<()> {
        let a = Answer {
            version: VERSION,
            id: show.id.clone(),
            shown: shown.to_owned(),
            choice: choice.to_owned(),
            value: Some(0),
        };
        let body = serde_json::to_vec(&a).map_err(io::Error::other)?;
        let fd = crate::secret::to_fd(value)?;
        conn.send(&body, &[fd.as_fd()])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    pub fn sample() -> Show {
        Show {
            version: VERSION,
            id: "p1".into(),
            kind: Kind::Approve,
            title: "claude wants the prod vault".into(),
            detail: Some("~/rnd/scrape".into()),
            command: Some("python deploy.py".into()),
            names: vec!["PROD_DB_URL".into()],
            from: "agent claude (pid 42)".into(),
            choices: vec![
                Choice {
                    id: "deny".into(),
                    label: "Deny".into(),
                    primary: false,
                    danger: false,
                },
                Choice {
                    id: "session".into(),
                    label: "Allow this session".into(),
                    primary: true,
                    danger: false,
                },
            ],
        }
    }

    #[test]
    fn checks() {
        assert_eq!(sample().check(), Ok(()));
        let mut s = sample();
        s.choices.clear();
        assert!(s.check().is_err());
        let mut s = sample();
        s.choices[1].id = "deny".into();
        assert!(s.check().is_err());
        let mut s = sample();
        s.choices[0].primary = true;
        assert!(s.check().is_err());
        let mut s = sample();
        s.version = 2;
        assert!(s.check().is_err());
    }

    #[test]
    fn the_safe_choice_comes_first() {
        let mut s = sample();
        s.choices[0].danger = true;
        assert!(s.check().is_err());
        let mut s = sample();
        s.choices[1].danger = true;
        assert!(s.check().is_err(), "primary and danger together");
        s.choices[1].primary = false;
        assert_eq!(s.check(), Ok(()));
    }

    #[test]
    fn text_draws_as_what_it_says() {
        let bad = [
            "python deploy.py\u{202E}yp.ecnalab",
            "ok\rrm -rf ~",
            "a\u{200B}b",
            "a\u{2066}b\u{2069}",
            "esc\x1b[2Jx",
            "tag\u{E0041}",
            "vs\u{FE0F}x",
            "vs\u{E0100}x",
            "fill\u{3164}x",
            "fill\u{115F}x",
            "cgj\u{034F}x",
            "khmer\u{17B4}x",
            "braille\u{2800}x",
            "nbsp\u{00A0}x",
            "em\u{2003}x",
        ];
        for t in bad {
            let mut s = sample();
            s.command = Some(t.into());
            assert!(s.check().is_err(), "command {t:?}");
            let mut s = sample();
            s.title = t.into();
            assert!(s.check().is_err(), "title {t:?}");
        }
        // Newlines only in the command.
        let mut s = sample();
        s.command = Some("set -e\npython deploy.py\t--now".into());
        assert_eq!(s.check(), Ok(()));
        s.detail = Some("a\nb".into());
        assert!(s.check().is_err());
        // Every field has a limit.
        let long = |n| "x".repeat(n + 1);
        let mut s = sample();
        s.command = Some(long(MAX_COMMAND));
        assert!(s.check().is_err());
        let mut s = sample();
        s.title = long(MAX_TITLE);
        assert!(s.check().is_err());
        let mut s = sample();
        s.detail = Some(long(MAX_DETAIL));
        assert!(s.check().is_err());
        let mut s = sample();
        s.from = long(MAX_FROM);
        assert!(s.check().is_err());
        let mut s = sample();
        s.choices[0].label = long(MAX_LABEL);
        assert!(s.check().is_err());
        let mut s = sample();
        s.names = vec!["A".into(); MAX_NAMES + 1];
        assert!(s.check().is_err());
        let mut s = sample();
        s.names = vec![long(MAX_NAME)];
        assert!(s.check().is_err());
    }

    #[test]
    fn strict_and_hashed() {
        let j = serde_json::to_vec(&sample()).unwrap();
        let back: Show = serde_json::from_slice(&j).unwrap();
        assert_eq!(back, sample());
        assert!(
            serde_json::from_str::<Answer>(
                r#"{"version":1,"id":"p1","shown":"x","choice":"deny","extra":1}"#
            )
            .is_err()
        );
        let mut other = sample();
        other.command = Some("python deploy.py --all".into());
        assert_ne!(
            shown_hash(&j),
            shown_hash(&serde_json::to_vec(&other).unwrap())
        );
        assert_eq!(shown_hash(&j).len(), 64);
    }
}
