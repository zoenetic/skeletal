//! The audit log on disk (KH-8, T7, X-5): `~/.skeletal/state/audit.log`,
//! one JSON object per line, hash-chained by `skel_core::audit`.
//!
//! Every call skeletald answers is written here before the answer goes out.
//! If the line can't be written, a call that would hand out a value is
//! refused instead (fail closed). Names and callers only, never values.
//!
//! At 8 MiB the file moves to `audit.log.1` (older ones shift to `.2` and
//! `.3`) and the chain carries on in a new file. When `.3` has to go, an
//! `audit.dropped` entry naming what goes is written first, and
//! `audit.head` records where the kept chain now starts, so entries
//! removed any other way show up as a break.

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
/// Older files, newest first.
const OLD: [&str; 3] = ["audit.log.1", "audit.log.2", "audit.log.3"];
/// `<seq> <prev hash>` of the oldest entry kept.
const HEAD: &str = "audit.head";
const ROTATE_AT: u64 = 8 * 1024 * 1024;
/// Free space needed before a change is made (see [`AuditLog::writable`]).
const MIN_FREE: u64 = 1024 * 1024;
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    agent: Option<String>,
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
            agent: e.agent.clone(),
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
                agent: self.agent,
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
    /// Head seq whose `audit.dropped` entry is already written, so a
    /// rotation that keeps failing after it doesn't write it again.
    dropped_for: Option<u64>,
}

/// Raw bytes of every kept file, oldest first, plus the head record.
struct Files {
    head: Option<Vec<u8>>,
    files: Vec<Vec<u8>>,
}

#[derive(Debug)]
pub struct AuditLog {
    dir: PathBuf,
    rotate_at: u64,
    tail: Mutex<Tail>,
    /// Tests only: make every write fail.
    #[cfg(test)]
    pub(crate) fail_writes: std::sync::atomic::AtomicBool,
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
                dropped_for: None,
            }),
            #[cfg(test)]
            fail_writes: Default::default(),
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
    pub fn record(&self, e: Entry) -> std::io::Result<u64> {
        let mut t = self.lock();
        let seq = self.append(&mut t, e)?;
        let len = std::fs::metadata(self.path()).map_or(0, |m| m.len());
        if len >= self.rotate_at
            && let Err(e) = self.rotate(&mut t)
        {
            eprintln!("skeletald: couldn't rotate the audit log: {e}");
        }
        Ok(seq)
    }

    /// Writes one line. A line left cut short by a crash is ended first,
    /// and a failed write is cut back off, so one bad write never glues
    /// itself to the next entry.
    fn append(&self, t: &mut Tail, mut e: Entry) -> std::io::Result<u64> {
        e.seq = t.seq + 1;
        let hash = e.hash(&t.prev);
        let linked = Linked {
            entry: e,
            prev: t.prev,
            hash,
        };
        let mut line = serde_json::to_vec(&Line::from(&linked)).map_err(std::io::Error::other)?;
        line.push(b'\n');
        let mut f = OpenOptions::new()
            .create(true)
            .read(true)
            .append(true)
            .mode(0o600)
            .open(self.path())?;
        let before = f.metadata()?.len();
        if before > 0 && !ends_with_newline(&f, before)? {
            line.insert(0, b'\n');
        }
        #[cfg(test)]
        if self.fail_writes.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(std::io::Error::other("test: writes fail"));
        }
        // One write per line.
        if let Err(err) = f.write_all(&line) {
            let _ = f.set_len(before);
            return Err(err);
        }
        t.seq = linked.entry.seq;
        t.prev = hash;
        Ok(linked.entry.seq)
    }

    /// Shifts the files along. If the oldest has to go, an entry saying
    /// which entries go is written first, then `audit.head` moves to the
    /// oldest entry still kept, then the files move.
    ///
    /// Safe to cut short at any step. The `audit.dropped` entry is on disk
    /// before anything is lost (a retry may write it twice, never zero
    /// times). Entries older than the head are ignored when reading, so a
    /// crash before the drop loses nothing kept. A shift cut short leaves a
    /// free slot, and the next rotation fills it instead of dropping again.
    fn rotate(&self, t: &mut Tail) -> std::io::Result<()> {
        let slot = |i: usize| self.dir.join(OLD[i]);
        let last = OLD.len() - 1;
        let top = match (0..OLD.len()).find(|&i| !slot(i).exists()) {
            Some(free) => free,
            None => {
                // The first whole entry after the file that goes.
                let mut head = None;
                for p in (0..last).rev().map(slot).chain([self.path()]) {
                    if let Some(bytes) = read_file(&p)?
                        && let Some(l) = first_line(&bytes)
                    {
                        head = Some((l.seq, l.prev));
                        break;
                    }
                }
                let Some((seq, prev)) = head else {
                    return Err(std::io::Error::other("no whole entry to keep"));
                };
                if t.dropped_for != Some(seq) {
                    self.append(
                        t,
                        Entry {
                            time: crate::keyholder::now(),
                            class: "skeletald".into(),
                            pid: std::process::id() as i32,
                            method: "audit.dropped".into(),
                            target: Some(format!("entries up to {}", seq.saturating_sub(1))),
                            outcome: "ok".into(),
                            ..Entry::default()
                        },
                    )?;
                    t.dropped_for = Some(seq);
                }
                let rec = format!("{seq} {prev}\n");
                skel_store::folder::write_atomic(&self.dir.join(HEAD), rec.as_bytes())?;
                last
            }
        };
        for w in (1..=top).rev() {
            std::fs::rename(slot(w - 1), slot(w))?;
        }
        std::fs::rename(self.path(), slot(0))?;
        t.dropped_for = None;
        Ok(())
    }

    /// Checks a line could be written now: the file opens for appending
    /// and its filesystem has at least [`MIN_FREE`] free. Best effort: space
    /// can still run out between this check and the write, and a value is
    /// held back then (see `Server::record`).
    pub fn writable(&self) -> std::io::Result<()> {
        #[cfg(test)]
        if self.fail_writes.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(std::io::Error::other("test: writes fail"));
        }
        OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(self.path())?;
        let st = rustix::fs::statvfs(&self.dir)?;
        if st.f_bavail.saturating_mul(st.f_frsize) < MIN_FREE {
            return Err(std::io::Error::other("its disk is nearly full"));
        }
        Ok(())
    }

    /// Raw bytes, read under the lock so a rotation can't happen halfway.
    fn files(&self) -> std::io::Result<Files> {
        let _t = self.lock();
        let head = read_file(&self.dir.join(HEAD))?;
        let mut files = Vec::new();
        for name in OLD.iter().rev().chain([&FILE]) {
            if let Some(bytes) = read_file(&self.dir.join(name))? {
                files.push(bytes);
            }
        }
        Ok(Files { head, files })
    }

    /// Everything kept, oldest first, checked as one chain. The first
    /// entry must be entry 1, or the one `audit.head` names.
    pub fn read(&self) -> std::io::Result<Read> {
        let raw = self.files()?;
        let mut out = Read::default();
        let lines = raw
            .files
            .iter()
            .flat_map(|b| b.split(|c| *c == b'\n'))
            .filter(|l| !l.is_empty());
        for l in lines {
            match serde_json::from_slice::<Line>(l)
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
        let (seq, prev) = match raw.head.as_deref().and_then(parse_head) {
            Some(h) => h,
            None => (1, GENESIS),
        };
        // Left over from a rotation cut short after the head moved.
        out.entries.retain(|e| e.entry.seq >= seq);
        if out.broken_at.is_some_and(|b| b < seq) {
            out.broken_at = None;
        }
        if let Some(first) = out.entries.first()
            && (first.entry.seq != seq || first.prev != prev)
        {
            out.broken_at = Some(first.entry.seq);
        }
        if let Err(b) = audit::verify(&out.entries) {
            let seq = b.seq();
            out.broken_at = Some(out.broken_at.map_or(seq, |s| s.min(seq)));
        }
        Ok(out)
    }
}

fn parse_head(b: &[u8]) -> Option<(u64, [u8; 32])> {
    let s = std::str::from_utf8(b).ok()?.trim_end();
    let (seq, prev) = s.split_once(' ')?;
    Some((seq.parse().ok()?, from_hex(prev)?))
}

/// The first whole entry in a file.
fn first_line(bytes: &[u8]) -> Option<Line> {
    bytes
        .split(|b| *b == b'\n')
        .find_map(|l| serde_json::from_slice::<Line>(l).ok())
}

fn ends_with_newline(f: &std::fs::File, len: u64) -> std::io::Result<bool> {
    use std::os::unix::fs::FileExt;
    let mut b = [0u8; 1];
    f.read_exact_at(&mut b, len - 1)?;
    Ok(b[0] == b'\n')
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
    fn rotation_keeps_the_chain_and_says_what_went() {
        let d = tmp();
        let mut log = AuditLog::open_in(d.clone()).unwrap();
        log.rotate_at = 600;
        for i in 0..40 {
            log.record(entry(&format!("m{i}"))).unwrap();
        }
        for f in OLD {
            assert!(d.join(f).exists(), "{f}");
        }
        let r = log.read().unwrap();
        assert_eq!(r.broken_at, None);
        assert!(r.entries.first().unwrap().entry.seq > 1);
        assert!(
            r.entries.iter().any(|e| e.entry.method == "audit.dropped"),
            "dropping old entries is itself logged"
        );
        // Reopening picks up where the newest file ends.
        let last = r.entries.last().unwrap().entry.seq;
        drop(log);
        let log = AuditLog::open_in(d.clone()).unwrap();
        assert_eq!(log.record(entry("after")).unwrap(), last + 1);
        // Removing the oldest file any other way is a break.
        std::fs::remove_file(d.join(OLD[2])).unwrap();
        assert!(log.read().unwrap().broken_at.is_some());
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn a_rotation_cut_short_loses_nothing_kept() {
        let d = tmp();
        let mut log = AuditLog::open_in(d.clone()).unwrap();
        log.rotate_at = 600;
        while !d.join(OLD[2]).exists() {
            log.record(entry("m")).unwrap();
        }
        // Cut short after moving the head: the oldest file is still there,
        // its entries are just older than the head now.
        let first = first_line(&std::fs::read(d.join(OLD[1])).unwrap()).unwrap();
        std::fs::write(d.join(HEAD), format!("{} {}\n", first.seq, first.prev)).unwrap();
        let r = log.read().unwrap();
        assert_eq!(r.broken_at, None);
        assert_eq!(r.entries.first().unwrap().entry.seq, first.seq);
        // Cut short after the first shift: a slot is free.
        std::fs::rename(d.join(OLD[1]), d.join(OLD[2])).unwrap();
        assert_eq!(log.read().unwrap().broken_at, None);
        let dropped = |log: &AuditLog| {
            log.read()
                .unwrap()
                .entries
                .iter()
                .filter(|e| e.entry.method == "audit.dropped")
                .count()
        };
        let before = dropped(&log);
        // The next rotation fills the free slot instead of dropping more.
        while !d.join(OLD[1]).exists() {
            log.record(entry("m")).unwrap();
        }
        let r = log.read().unwrap();
        assert_eq!(r.broken_at, None);
        assert_eq!(r.entries.first().unwrap().entry.seq, first.seq);
        assert_eq!(dropped(&log), before);
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn a_rotation_that_keeps_failing_says_so_once() {
        let d = tmp();
        let mut log = AuditLog::open_in(d.clone()).unwrap();
        log.rotate_at = 600;
        while !d.join(OLD[2]).exists() {
            log.record(entry("m")).unwrap();
        }
        // A folder where the head file goes: writing it fails.
        std::fs::create_dir(d.join(HEAD)).unwrap();
        for _ in 0..20 {
            log.record(entry("m")).unwrap();
        }
        let dropped = std::fs::read(d.join(FILE))
            .unwrap()
            .split(|c| *c == b'\n')
            .filter_map(|l| serde_json::from_slice::<Line>(l).ok())
            .filter(|l| l.method == "audit.dropped")
            .count();
        assert_eq!(dropped, 1);
        std::fs::remove_dir(d.join(HEAD)).unwrap();
        log.record(entry("m")).unwrap();
        assert_eq!(log.read().unwrap().broken_at, None);
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn a_cut_off_line_doesnt_swallow_the_next_entry() {
        let d = tmp();
        let log = AuditLog::open_in(d.clone()).unwrap();
        log.record(entry("a")).unwrap();
        let mut f = OpenOptions::new().append(true).open(d.join(FILE)).unwrap();
        f.write_all(b"{\"seq\":2,").unwrap();
        drop(f);
        let log = AuditLog::open_in(d.clone()).unwrap();
        log.record(entry("b")).unwrap();
        let r = log.read().unwrap();
        let methods: Vec<_> = r.entries.iter().map(|e| e.entry.method.as_str()).collect();
        assert_eq!(methods, ["a", "b"]);
        // The junk line is still reported.
        assert_eq!(r.broken_at, Some(2));
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn a_failed_write_leaves_nothing_behind() {
        let d = tmp();
        let log = AuditLog::open_in(d.clone()).unwrap();
        log.record(entry("a")).unwrap();
        log.fail_writes
            .store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(log.record(entry("b")).is_err());
        log.fail_writes
            .store(false, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(log.record(entry("c")).unwrap(), 2);
        let r = log.read().unwrap();
        assert_eq!(r.broken_at, None);
        let _ = std::fs::remove_dir_all(d);
    }
}
