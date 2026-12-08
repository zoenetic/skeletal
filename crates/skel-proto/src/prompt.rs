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

/// Which window shape to draw (mockups, canvas row "Milestone 2").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    /// Delete, purge, reveal, restore a backup: a yes/no on your own action.
    Confirm,
    /// Something else wants a value or a change: an agent's command, a
    /// sensitive vault, a new MCP server, a mode change.
    Approve,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Choice {
    /// Returned in the answer, e.g. `deny`, `once`, `hour`, `session`.
    pub id: String,
    /// Button text.
    pub label: String,
    /// The default button (drawn as the primary one). Never the risky
    /// choice: focus starts on the first choice, which is the safe one.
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
    /// The command it will run, shown as code.
    #[serde(default)]
    pub command: Option<String>,
    /// Variable names or item paths involved. Never values.
    #[serde(default)]
    pub names: Vec<String>,
    /// Who is asking, as skeletald decided it (never what the client says).
    pub from: String,
    /// The safe choice first.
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
}

impl Show {
    /// Checks a show is drawable: right version, 1 to [`MAX_CHOICES`]
    /// choices with distinct ids, at most one primary.
    pub fn check(&self) -> Result<(), &'static str> {
        if self.version != VERSION {
            return Err("unknown prompt version");
        }
        if self.choices.is_empty() || self.choices.len() > MAX_CHOICES {
            return Err("a prompt needs 1 to 4 choices");
        }
        for (i, c) in self.choices.iter().enumerate() {
            if c.id.is_empty() || self.choices[..i].iter().any(|d| d.id == c.id) {
                return Err("choice ids must be distinct and not empty");
            }
        }
        if self.choices.iter().filter(|c| c.primary).count() > 1 {
            return Err("at most one primary choice");
        }
        Ok(())
    }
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
        };
        let body = serde_json::to_vec(&a).map_err(io::Error::other)?;
        conn.send(&body, &[])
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
