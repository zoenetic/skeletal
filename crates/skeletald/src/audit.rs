//! The audit log on disk (KH-8, T7, X-5): `~/.skeletal/state/audit.log`,
//! one JSON object per line, hash-chained by `skel_core::audit`.
//!
//! Every call skeletald answers is written here before the answer goes out.
//! If the line can't be written, a call that would hand out a value is
//! refused instead (fail closed). Names and callers only, never values.
//!
//! At 8 MiB the file moves to `audit.log.1` (replacing the older one) and
//! the chain carries on in a new file, so the last 8 to 16 MiB are kept.

use std::fs::OpenOptions;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use skel_core::audit::{self, Entry, GENESIS, Linked};
use skel_store::{from_hex, hex};

use crate::home::Home;

const FILE: &str = "audit.log";
const OLD: &str = "audit.log.1";
const ROTATE_AT: u64 = 8 * 1024 * 1024;
/// Never read more than this of one file (the cap plus a margin).
const MAX_READ: usize = 32 * 1024 * 1024;

/// One line of the file.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Line {
    seq: u64,
    time: i64,
    class: String,
    pid: i32,
    exe: String,
    method: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    target: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    names: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    command: Option<String>,
    outcome: String,
    prev: String,
    hash: String,
}

impl Line {
    fn from(l: &Linked) -> Line {
        let e = &l.entry;
        Line {
            seq: e.seq,
            time: e.time,
            class: e.class.clone(),
            pid: e.pid,
            exe: e.exe.clone(),
            method: e.method.clone(),
            target: e.target.clone(),
            names: e.names.clone(),
            command: e.command.clone(),
            outcome: e.outcome.clone(),
            prev: hex(&l.prev),
            hash: hex(&l.hash),
        }
    }

    fn into_linked(self) -> Option<Linked> {
        Some(Linked {
            prev: from_hex(&self.prev)?,
            hash: from_hex(&self.hash)?,
            entry: Entry {
                seq: self.seq,
                time: self.time,
                class: self.class,
                pid: self.pid,
                exe: self.exe,
                method: self.method,
                target: self.target,
                names: self.names,
                command: self.command,
                outcome: self.outcome,
            },
        })
    }
}

/// What reading the log found.
#[derive(Debug, Default)]
pub struct Read {
    pub entries: Vec<Linked>,
    /// The first place the chain doesn't hold together, if any. A line
    /// that isn't a valid entry counts as a break at the entry after the
    /// last good one.
    pub broken_at: Option<u64>,
}

#[derive(Debug)]
struct Tail {
    seq: u64,
    prev: [u8; 32],
}

#[derive(Debug)]
pub struct AuditLog {
    dir: PathBuf,
    rotate_at: u64,
    tail: Mutex<Tail>,
}

impl AuditLog {
    /// Opens the log in `home`'s state folder and finds where the chain
    /// ends. A broken log is kept as it is (the break stays visible in
    /// `skel log`) and new entries carry on from its last good line.
    pub fn open(home: &Home) -> std::io::Result<AuditLog> {
        home.ensure()?;
        AuditLog::open_in(home.root().join("state"))
    }

    pub fn open_in(dir: PathBuf) -> std::io::Result<AuditLog> {
        let log = AuditLog {
            dir,
            rotate_at: ROTATE_AT,
            tail: Mutex::new(Tail {
                seq: 0,
                prev: GENESIS,
            }),
        };
        let r = log.read()?;
        if let Some(seq) = r.broken_at {
            eprintln!("skeletald: the audit log was changed outside skeletald (at entry {seq})");
        }
        if let Some(last) = r.entries.last() {
            let mut t = log.lock();
            t.seq = last.entry.seq;
            t.prev = last.hash;
        }
        Ok(log)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Tail> {
        self.tail.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn path(&self) -> PathBuf {
        self.dir.join(FILE)
    }

    /// Appends one entry; `seq` is filled in here. Returns the error if
    /// the line couldn't be written, so the caller can fail closed.
    pub fn record(&self, mut e: Entry) -> std::io::Result<u64> {
        let mut t = self.lock();
        e.seq = t.seq + 1;
        let hash = e.hash(&t.prev);
        let linked = Linked {
            entry: e,
            prev: t.prev,
            hash,
        };
        let mut line = serde_json::to_vec(&Line::from(&linked)).map_err(std::io::Error::other)?;
        line.push(b'\n');
        let path = self.path();
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(&path)?;
        // One write per line, so a crash can only cut the last line short.
        f.write_all(&line)?;
        t.seq = linked.entry.seq;
        t.prev = hash;
        if f.metadata().map(|m| m.len()).unwrap_or(0) >= self.rotate_at {
            drop(f);
            if let Err(e) = std::fs::rename(&path, self.dir.join(OLD)) {
                eprintln!("skeletald: couldn't rotate the audit log: {e}");
            }
        }
        Ok(linked.entry.seq)
    }

    /// Everything kept, oldest first, checked as one chain.
    pub fn read(&self) -> std::io::Result<Read> {
        let _t = self.lock();
        let mut out = Read::default();
        let mut lines = Vec::new();
        for name in [OLD, FILE] {
            if let Some(bytes) = read_file(&self.dir.join(name))? {
                lines.extend(
                    bytes
                        .split(|b| *b == b'\n')
                        .filter(|l| !l.is_empty())
                        .map(<[u8]>::to_vec),
                );
            }
        }
        for l in lines {
            match serde_json::from_slice::<Line>(&l)
                .ok()
                .and_then(Line::into_linked)
            {
                Some(e) => out.entries.push(e),
                None => {
                    let at = out.entries.last().map_or(1, |e| e.entry.seq + 1);
                    out.broken_at.get_or_insert(at);
                }
            }
        }
        if let Err(b) = audit::verify(&out.entries) {
            let seq = b.seq();
            out.broken_at = Some(out.broken_at.map_or(seq, |s| s.min(seq)));
        }
        Ok(out)
    }
}

fn read_file(p: &Path) -> std::io::Result<Option<Vec<u8>>> {
    skel_store::folder::read_limited(p, MAX_READ).map_err(|e| match e {
        skel_store::StoreError::Io(e) => e,
        other => std::io::Error::other(other.to_string()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp() -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "skel-audit-{}-{}",
            std::process::id(),
            skel_core::ids::base32(&rand::<16>())
        ));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn rand<const N: usize>() -> [u8; N] {
        let mut b = [0; N];
        skel_core::crypto::fill_random(&mut b).unwrap();
        b
    }

    fn entry(method: &str) -> Entry {
        Entry {
            time: 1_765_000_000,
            class: "terminal".into(),
            pid: 7,
            exe: "/usr/bin/skel".into(),
            method: method.into(),
            target: Some("personal/github".into()),
            outcome: "ok".into(),
            ..Entry::default()
        }
    }

    #[test]
    fn records_chain_and_reopen() {
        let d = tmp();
        let log = AuditLog::open_in(d.clone()).unwrap();
        assert_eq!(log.record(entry("item.get")).unwrap(), 1);
        assert_eq!(log.record(entry("item.put")).unwrap(), 2);
        drop(log);
        let log = AuditLog::open_in(d.clone()).unwrap();
        assert_eq!(log.record(entry("item.delete")).unwrap(), 3);
        let r = log.read().unwrap();
        assert_eq!(r.broken_at, None);
        let methods: Vec<_> = r.entries.iter().map(|e| e.entry.method.as_str()).collect();
        assert_eq!(methods, ["item.get", "item.put", "item.delete"]);
        let mode = std::fs::metadata(d.join(FILE)).unwrap();
        assert_eq!(
            std::os::unix::fs::PermissionsExt::mode(&mode.permissions()) & 0o777,
            0o600
        );
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn edits_and_junk_are_reported() {
        let d = tmp();
        let log = AuditLog::open_in(d.clone()).unwrap();
        for m in ["a", "b", "c"] {
            log.record(entry(m)).unwrap();
        }
        let text = std::fs::read_to_string(d.join(FILE)).unwrap();
        std::fs::write(d.join(FILE), text.replacen("\"b\"", "\"x\"", 1)).unwrap();
        assert_eq!(log.read().unwrap().broken_at, Some(2));
        // Removing a line is caught too.
        let lines: Vec<&str> = text.lines().collect();
        std::fs::write(d.join(FILE), format!("{}\n{}\n", lines[0], lines[2])).unwrap();
        assert_eq!(log.read().unwrap().broken_at, Some(3));
        // A line cut short by a crash.
        std::fs::write(d.join(FILE), format!("{text}{{\"seq\":4,")).unwrap();
        assert_eq!(log.read().unwrap().broken_at, Some(4));
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn rotation_keeps_the_chain() {
        let d = tmp();
        let mut log = AuditLog::open_in(d.clone()).unwrap();
        log.rotate_at = 600;
        for m in ["one", "two", "three", "four", "five"] {
            log.record(entry(m)).unwrap();
        }
        assert!(d.join(OLD).exists());
        let r = log.read().unwrap();
        assert_eq!(r.broken_at, None);
        assert_eq!(r.entries.last().unwrap().entry.method, "five");
        // Reopening picks up where the newest file ends.
        drop(log);
        let log = AuditLog::open_in(d.clone()).unwrap();
        assert_eq!(log.record(entry("six")).unwrap(), 6);
        let _ = std::fs::remove_dir_all(d);
    }
}
