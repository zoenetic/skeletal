//! Talking to skeletald, off the protocol thread (SPEC-005 LSP-1).
//!
//! The server asks for a vault file's metadata, a new sealed value, to
//! record a save, to accept an outside edit, or to rename an item; a
//! worker thread makes the blocking calls, one at a time, and sends the
//! answers back. skeletald classes this process as `lsp` (or as an agent,
//! under one) and serves metadata and `doc.*` only (V3).
//!
//! A value never passes through here: for "Set value…" skeletald draws its
//! own prompt and hands back only the sealed text.

use std::thread;

use crossbeam_channel::{Receiver, Sender};
use skel_proto::methods::{
    DocAccept, DocAcceptParams, DocMeta, DocMetaGet, DocMetaParams, DocRename, DocRenameParams,
    DocSaved, DocSavedParams, DocSavedResult, DocSeal, DocSealParams,
};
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

/// Why a value wasn't sealed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotSealed {
    /// Not there, locked, or not for this editor.
    Why(Why),
    /// You cancelled in the prompt: say nothing.
    Cancelled,
    /// skeletald said no, and why (its messages never hold a value).
    Failed(String),
}

/// What the server can ask of skeletald.
pub trait Service: Send {
    fn meta(&mut self, vault: &str) -> Result<DocMeta, Why>;

    /// Seals a new value for a field; skeletald asks for it, or makes it.
    fn seal(&mut self, _: &DocSealParams) -> Result<String, NotSealed> {
        Err(NotSealed::Why(Why::Unreachable))
    }

    /// The editor saved a vault file.
    fn saved(&mut self, _vault: &str) -> Result<DocSavedResult, Why> {
        Err(Why::Unreachable)
    }

    /// "Accept these changes": skeletald lists them in its own prompt.
    /// `Ok(false)`: you said no there.
    fn accept(&mut self, _: &DocAcceptParams) -> Result<bool, NotSealed> {
        Err(NotSealed::Why(Why::Unreachable))
    }

    /// Renames an item; the ids of the vaults whose files changed.
    fn rename(&mut self, _: &DocRenameParams) -> Result<Vec<String>, NotSealed> {
        Err(NotSealed::Why(Why::Unreachable))
    }
}

/// A question for the worker.
#[derive(Debug)]
pub enum Job {
    Meta(String),
    /// `token` comes back with the answer.
    Seal(u64, DocSealParams),
    Saved(String),
    Accept(u64, DocAcceptParams),
    Rename(u64, DocRenameParams),
}

/// An answer for the protocol thread.
#[derive(Debug)]
pub enum Answer {
    Meta {
        vault: String,
        meta: Result<DocMeta, Why>,
    },
    Seal {
        token: u64,
        sealed: Result<String, NotSealed>,
    },
    Saved {
        saved: Result<DocSavedResult, Why>,
    },
    Accept {
        token: u64,
        accepted: Result<bool, NotSealed>,
    },
    Rename {
        token: u64,
        moved: Result<Vec<String>, NotSealed>,
    },
}

/// Starts the worker. Questions go in, answers come out, in order: a save
/// asked before a metadata refresh is recorded before it.
pub fn spawn(mut svc: Box<dyn Service>) -> (Sender<Job>, Receiver<Answer>) {
    let (ask_tx, ask_rx) = crossbeam_channel::unbounded::<Job>();
    let (ans_tx, ans_rx) = crossbeam_channel::unbounded();
    thread::spawn(move || {
        for job in ask_rx {
            let a = match job {
                Job::Meta(vault) => Answer::Meta {
                    meta: svc.meta(&vault),
                    vault,
                },
                Job::Seal(token, p) => Answer::Seal {
                    token,
                    sealed: svc.seal(&p),
                },
                Job::Saved(vault) => Answer::Saved {
                    saved: svc.saved(&vault),
                },
                Job::Accept(token, p) => Answer::Accept {
                    token,
                    accepted: svc.accept(&p),
                },
                Job::Rename(token, p) => Answer::Rename {
                    token,
                    moved: svc.rename(&p),
                },
            };
            if ans_tx.send(a).is_err() {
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

    fn client(&mut self) -> Result<&mut Client, Why> {
        if self.client.is_none() {
            self.client = Skeletald::connect();
        }
        self.client.as_mut().ok_or(Why::Unreachable)
    }

    /// Makes one call; a lost connection starts afresh next time.
    fn call<M: skel_proto::methods::Method>(&mut self, p: &M::Params) -> Result<M::Result, Fail> {
        let c = self.client().map_err(Fail::Why)?;
        match c.call::<M>(p, &[]) {
            Ok((r, _)) => Ok(r),
            Err(e)
                if e.code == Code::Locked.number() || e.code == Code::NotInitialised.number() =>
            {
                Err(Fail::Why(Why::Locked))
            }
            Err(e) if e.code == Code::Refused.number() => Err(Fail::Refused(e.message)),
            Err(e) if e.code == Code::Internal.number() || e.code == Code::Parse.number() => {
                // Lost the connection, or something odd.
                self.client = None;
                Err(Fail::Why(Why::Unreachable))
            }
            Err(e) => Err(Fail::Said(e.message)),
        }
    }
}

/// How one call failed.
enum Fail {
    Why(Why),
    Refused(String),
    Said(String),
}

impl Service for Skeletald {
    fn meta(&mut self, vault: &str) -> Result<DocMeta, Why> {
        let p = DocMetaParams {
            vault: vault.to_owned(),
        };
        self.call::<DocMetaGet>(&p).map_err(|f| match f {
            Fail::Why(w) => w,
            Fail::Refused(_) => Why::Refused,
            Fail::Said(_) => Why::Unreachable,
        })
    }

    fn seal(&mut self, p: &DocSealParams) -> Result<String, NotSealed> {
        match self.call::<DocSeal>(p) {
            Ok(r) => r.sealed.ok_or(NotSealed::Cancelled),
            Err(Fail::Why(w)) => Err(NotSealed::Why(w)),
            // Not a cancel: no window, an agent, a bad answer. Say why.
            Err(Fail::Refused(m) | Fail::Said(m)) => Err(NotSealed::Failed(m)),
        }
    }

    fn saved(&mut self, vault: &str) -> Result<DocSavedResult, Why> {
        let p = DocSavedParams {
            vault: vault.to_owned(),
        };
        self.call::<DocSaved>(&p).map_err(|f| match f {
            Fail::Why(w) => w,
            Fail::Refused(_) => Why::Refused,
            Fail::Said(_) => Why::Unreachable,
        })
    }

    fn accept(&mut self, p: &DocAcceptParams) -> Result<bool, NotSealed> {
        match self.call::<DocAccept>(p) {
            Ok(r) => Ok(r.accepted),
            Err(Fail::Why(w)) => Err(NotSealed::Why(w)),
            Err(Fail::Refused(m) | Fail::Said(m)) => Err(NotSealed::Failed(m)),
        }
    }

    fn rename(&mut self, p: &DocRenameParams) -> Result<Vec<String>, NotSealed> {
        match self.call::<DocRename>(p) {
            Ok(r) => Ok(r.vaults),
            Err(Fail::Why(w)) => Err(NotSealed::Why(w)),
            Err(Fail::Refused(m) | Fail::Said(m)) => Err(NotSealed::Failed(m)),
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
