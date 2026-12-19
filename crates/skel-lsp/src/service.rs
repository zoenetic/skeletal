//! Talking to skeletald, off the protocol thread (SPEC-005 LSP-1).
//!
//! The server asks for a vault file's metadata; a worker thread makes the
//! blocking call and sends the answer back. skeletald classes this process
//! as `lsp` (or as an agent, under one) and serves metadata only (V3).

use std::thread;

use crossbeam_channel::{Receiver, Sender};
use skel_proto::methods::{DocMeta, DocMetaGet, DocMetaParams};
use skel_proto::{Client, Code};

/// Why there's no metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Why {
    /// Keys are locked, or Skeletal isn't set up yet.
    Locked,
    /// skeletald isn't running.
    Unreachable,
    /// Refused: this editor runs under an agent (V8), so parse-only.
    Refused,
}

/// What the server can ask of skeletald.
pub trait Service: Send {
    fn meta(&mut self, vault: &str) -> Result<DocMeta, Why>;
}

/// An answer for the protocol thread.
#[derive(Debug)]
pub struct Answer {
    pub vault: String,
    pub meta: Result<DocMeta, Why>,
}

/// Starts the worker. Questions go in, answers come out.
pub fn spawn(mut svc: Box<dyn Service>) -> (Sender<String>, Receiver<Answer>) {
    let (ask_tx, ask_rx) = crossbeam_channel::unbounded::<String>();
    let (ans_tx, ans_rx) = crossbeam_channel::unbounded();
    thread::spawn(move || {
        for vault in ask_rx {
            let meta = svc.meta(&vault);
            if ans_tx.send(Answer { vault, meta }).is_err() {
                break;
            }
        }
    });
    (ask_tx, ans_rx)
}

/// The real skeletald, over its socket. Never starts it: that's the
/// user service's job, and an editor shouldn't spawn the key holder.
#[derive(Debug, Default)]
pub struct Skeletald {
    client: Option<Client>,
}

impl Skeletald {
    fn connect() -> Option<Client> {
        let path = skel_proto::paths::socket()?;
        let stream = std::os::unix::net::UnixStream::connect(path).ok()?;
        // Only a listener running as this user (a planted socket learns
        // nothing anyway, but answers it gives would be lies).
        let peer = rustix::net::sockopt::socket_peercred(&stream).ok()?;
        if peer.uid != rustix::process::getuid() {
            return None;
        }
        let mut c = Client::from_stream(stream);
        c.hello("skel-lsp", env!("CARGO_PKG_VERSION")).ok()?;
        Some(c)
    }
}

impl Service for Skeletald {
    fn meta(&mut self, vault: &str) -> Result<DocMeta, Why> {
        if self.client.is_none() {
            self.client = Skeletald::connect();
        }
        let c = self.client.as_mut().ok_or(Why::Unreachable)?;
        let p = DocMetaParams {
            vault: vault.to_owned(),
        };
        match c.call::<DocMetaGet>(&p, &[]) {
            Ok((m, _)) => Ok(m),
            Err(e)
                if e.code == Code::Locked.number() || e.code == Code::NotInitialised.number() =>
            {
                Err(Why::Locked)
            }
            Err(e) if e.code == Code::Refused.number() => Err(Why::Refused),
            Err(_) => {
                // Lost the connection, or something odd: start afresh
                // next time.
                self.client = None;
                Err(Why::Unreachable)
            }
        }
    }
}

/// A service that's never there, for tests and `--offline`.
#[derive(Debug, Default)]
pub struct Offline;

impl Service for Offline {
    fn meta(&mut self, _: &str) -> Result<DocMeta, Why> {
        Err(Why::Unreachable)
    }
}

/// "3 days ago", from Unix seconds.
pub fn age(then: i64, now: i64) -> String {
    let s = (now - then).max(0);
    let (n, unit) = match s {
        0..60 => return "just now".into(),
        60..3_600 => (s / 60, "minute"),
        3_600..86_400 => (s / 3_600, "hour"),
        86_400..5_184_000 => (s / 86_400, "day"),
        5_184_000..31_536_000 => (s / 2_592_000, "month"),
        _ => (s / 31_536_000, "year"),
    };
    if n == 1 {
        format!("1 {unit} ago")
    } else {
        format!("{n} {unit}s ago")
    }
}

pub fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ages() {
        assert_eq!(age(100, 130), "just now");
        assert_eq!(age(0, 60), "1 minute ago");
        assert_eq!(age(0, 7_200), "2 hours ago");
        assert_eq!(age(0, 3 * 86_400 + 5), "3 days ago");
        assert_eq!(age(0, 90 * 86_400), "3 months ago");
        assert_eq!(age(0, 800 * 86_400), "2 years ago");
        assert_eq!(age(500, 100), "just now");
    }
}
