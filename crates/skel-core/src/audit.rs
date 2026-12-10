//! The audit log's hash chain (KH-8, T7, X-5).
//!
//! Every call skeletald answers becomes one [`Entry`]: who called (class,
//! pid, program), what they asked for (method, the path or repo, variable
//! names), and whether it was allowed. Never a value.
//!
//! Each entry's hash covers its fields and the previous entry's hash, so
//! changing, removing or reordering an entry breaks every hash after it.
//! The chain is unkeyed: a same-user program that rewrites the whole file
//! and recomputes every hash goes unnoticed. It catches edits and gaps,
//! not a full rewrite (documented limit, like caller detection).

use crate::crypto::put_lp;

/// BLAKE3 context for entry hashes (X-6: one context per use).
pub const CONTEXT: &str = "skeletal/audit/v1";

/// The `prev` of the first entry ever, and of the first entry after a
/// broken log was set aside.
pub const GENESIS: [u8; 32] = [0; 32];

/// Longest `command` kept, in bytes.
pub const MAX_COMMAND: usize = 200;
/// Arguments kept after the program name.
pub const MAX_ARGS: usize = 4;
/// Longest single argument kept, in bytes.
pub const MAX_ARG: usize = 64;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Entry {
    /// Position in the chain, from 1.
    pub seq: u64,
    /// Unix seconds.
    pub time: i64,
    /// Caller class, as skeletald decided it (`terminal`, `agent`, …).
    pub class: String,
    pub pid: i32,
    /// The caller's program, from `/proc/<pid>/exe`.
    pub exe: String,
    /// The API method, e.g. `item.get` or `run.prepare`.
    pub method: String,
    /// What it was about: an item path, a vault or a repo.
    pub target: Option<String>,
    /// Variable names handed to a `skel run` child.
    pub names: Vec<String>,
    /// What `skel run` started (see [`short_command`]).
    pub command: Option<String>,
    /// `ok`, or the refusal's error code.
    pub outcome: String,
    /// For an agent's call: the agent it runs under (see
    /// [`short_command`]), since `exe` is then `skel`.
    pub agent: Option<String>,
}

impl Entry {
    fn encode(&self, prev: &[u8; 32]) -> Vec<u8> {
        let mut out = Vec::new();
        put_lp(&mut out, prev);
        put_lp(&mut out, &self.seq.to_be_bytes());
        put_lp(&mut out, &self.time.to_be_bytes());
        put_lp(&mut out, self.class.as_bytes());
        put_lp(&mut out, &self.pid.to_be_bytes());
        put_lp(&mut out, self.exe.as_bytes());
        put_lp(&mut out, self.method.as_bytes());
        put_opt(&mut out, self.target.as_deref());
        put_lp(&mut out, &(self.names.len() as u64).to_be_bytes());
        for n in &self.names {
            put_lp(&mut out, n.as_bytes());
        }
        put_opt(&mut out, self.command.as_deref());
        put_lp(&mut out, self.outcome.as_bytes());
        // Added later: only written when present, so entries from before
        // keep their hashes.
        if let Some(a) = &self.agent {
            put_opt(&mut out, Some(a));
        }
        out
    }

    /// This entry's hash, chained to `prev`.
    pub fn hash(&self, prev: &[u8; 32]) -> [u8; 32] {
        let mut h = blake3::Hasher::new_derive_key(CONTEXT);
        h.update(&self.encode(prev));
        *h.finalize().as_bytes()
    }

    pub fn allowed(&self) -> bool {
        self.outcome == "ok"
    }
}

/// `None` and `Some("")` must hash differently.
fn put_opt(out: &mut Vec<u8>, v: Option<&str>) {
    match v {
        None => out.push(0),
        Some(s) => {
            out.push(1);
            put_lp(out, s.as_bytes());
        }
    }
}

/// An entry with the chain links it was stored with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Linked {
    pub entry: Entry,
    pub prev: [u8; 32],
    pub hash: [u8; 32],
}

/// Where a chain stops holding together.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Break {
    /// This entry's stored hash isn't the hash of its fields.
    Altered { seq: u64 },
    /// This entry doesn't follow the one before it (removed, reordered or
    /// inserted entries).
    Gap { seq: u64 },
}

impl Break {
    pub fn seq(self) -> u64 {
        match self {
            Break::Altered { seq } | Break::Gap { seq } => seq,
        }
    }
}

/// Checks a run of entries: each hash matches its fields, and each entry
/// names the one before it with the next `seq`. The first entry is taken
/// as given (an older part of the log may have been rotated away).
pub fn verify(chain: &[Linked]) -> Result<(), Break> {
    let mut before: Option<&Linked> = None;
    for l in chain {
        if l.entry.hash(&l.prev) != l.hash {
            return Err(Break::Altered { seq: l.entry.seq });
        }
        if let Some(b) = before
            && (l.prev != b.hash || l.entry.seq != b.entry.seq.wrapping_add(1))
        {
            return Err(Break::Gap { seq: l.entry.seq });
        }
        before = Some(l);
    }
    Ok(())
}

/// What the log keeps of a command line: the program's file name, then
/// a script it runs (`python3 fetch.py`), or, for tools from [`SUBCOMMANDS`]
/// only, up to [`MAX_ARGS`] lowercase subcommand words (`cargo test`,
/// `npx github-mcp`), stopping at the first argument that isn't one. No
/// other argument is ever kept, so a secret passed as one (`-pPASS`,
/// `--token=…`, `Bearer …`, or a plain word like `letmein`) stays out of
/// the log.
pub fn short_command(argv: &[String]) -> Option<String> {
    let prog = argv.first()?;
    let prog = prog.rsplit('/').next().unwrap_or(prog);
    let mut out = clean(prog, MAX_ARG);
    let args = argv.iter().skip(1);
    if let Some(first) = argv.get(1)
        && script(first)
    {
        out.push(' ');
        out.push_str(first);
    } else if SUBCOMMANDS.contains(&prog) {
        for a in args.take(MAX_ARGS).take_while(|a| word(a)) {
            out.push(' ');
            out.push_str(a);
        }
    }
    Some(cut(&out, MAX_COMMAND))
}

/// Tools whose leading words name what they do, not data.
pub const SUBCOMMANDS: &[&str] = &[
    "cargo",
    "git",
    "npm",
    "pnpm",
    "yarn",
    "bun",
    "deno",
    "docker",
    "podman",
    "kubectl",
    "helm",
    "go",
    "make",
    "just",
    "uv",
    "poetry",
    "gh",
    "terraform",
    "npx",
    "pnpx",
    "bunx",
    "uvx",
];

/// Script extensions an argument may end in.
const SCRIPTS: &[&str] = &[
    ".py", ".js", ".mjs", ".cjs", ".ts", ".sh", ".rb", ".pl", ".lua", ".php",
];

/// A subcommand: lowercase words joined by `-`. No `_`, digits or
/// capitals, which is what most tokens are made of.
fn word(a: &str) -> bool {
    !a.is_empty()
        && a.len() <= 20
        && !a.starts_with('-')
        && a.chars().all(|c| c.is_ascii_lowercase() || c == '-')
}

/// A script file name, such as `fetch.py` or `bin/serve.sh`.
fn script(a: &str) -> bool {
    a.len() <= 32
        && !a.starts_with('-')
        && SCRIPTS.iter().any(|e| a.ends_with(e))
        && a.chars()
            .all(|c| c.is_ascii_alphabetic() || matches!(c, '-' | '_' | '.' | '/'))
}

fn clean(s: &str, max: usize) -> String {
    let s: String = s
        .chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect();
    cut(&s, max)
}

fn cut(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_owned();
    }
    let mut end = max.saturating_sub('…'.len_utf8());
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &s[..end])
}

#[cfg(test)]
mod tests {
    use super::*;

    const PINNED: &str = "f3a5af9afff8e88434198fe0fccff9801965bc77271d0f4ad5124df4cb680f97";

    fn entry(seq: u64) -> Entry {
        Entry {
            seq,
            time: 1_765_000_000 + seq as i64,
            class: "agent".into(),
            pid: 4242,
            exe: "/usr/bin/skel".into(),
            method: "run.prepare".into(),
            target: Some("~/rnd/scrape".into()),
            names: vec!["STRIPE_KEY".into()],
            command: Some("python fetch.py".into()),
            outcome: "ok".into(),
            agent: None,
        }
    }

    #[test]
    fn the_agent_is_covered_and_old_hashes_hold() {
        let old = entry(1);
        // Pinned: entries written before `agent` existed must still verify.
        let h: String = old
            .hash(&GENESIS)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(h, PINNED);
        let mut new = old.clone();
        new.agent = Some("claude".into());
        assert_ne!(new.hash(&GENESIS), old.hash(&GENESIS));
        let mut other = new.clone();
        other.agent = Some("codex".into());
        assert_ne!(other.hash(&GENESIS), new.hash(&GENESIS));
        let mut empty = new.clone();
        empty.agent = Some(String::new());
        assert_ne!(empty.hash(&GENESIS), old.hash(&GENESIS));
    }

    fn chain(n: u64) -> Vec<Linked> {
        let mut prev = GENESIS;
        (1..=n)
            .map(|s| {
                let e = entry(s);
                let hash = e.hash(&prev);
                let l = Linked {
                    entry: e,
                    prev,
                    hash,
                };
                prev = hash;
                l
            })
            .collect()
    }

    #[test]
    fn intact_chain_verifies() {
        assert_eq!(verify(&chain(5)), Ok(()));
        assert_eq!(verify(&[]), Ok(()));
        // A tail after rotation still verifies on its own.
        assert_eq!(verify(&chain(5)[2..]), Ok(()));
    }

    #[test]
    fn an_edit_is_caught() {
        let mut c = chain(4);
        c[2].entry.outcome = "SKEL-E400".into();
        assert_eq!(verify(&c), Err(Break::Altered { seq: 3 }));
    }

    #[test]
    fn a_removed_entry_is_caught() {
        let mut c = chain(4);
        c.remove(1);
        assert_eq!(verify(&c), Err(Break::Gap { seq: 3 }));
    }

    #[test]
    fn reordering_is_caught() {
        let mut c = chain(4);
        c.swap(1, 2);
        assert!(verify(&c).is_err());
    }

    #[test]
    fn fields_are_separated() {
        let mut a = entry(1);
        let mut b = entry(1);
        a.target = None;
        b.target = Some(String::new());
        assert_ne!(a.hash(&GENESIS), b.hash(&GENESIS));
        a = entry(1);
        b = entry(1);
        a.names = vec!["AB".into(), "C".into()];
        b.names = vec!["A".into(), "BC".into()];
        assert_ne!(a.hash(&GENESIS), b.hash(&GENESIS));
        // The previous hash is part of it.
        assert_ne!(entry(1).hash(&GENESIS), entry(1).hash(&[1; 32]));
    }

    #[test]
    fn commands_are_short_and_printable() {
        let argv: Vec<String> = ["/usr/bin/python3", "fetch.py", "--since", "7d"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert_eq!(short_command(&argv).as_deref(), Some("python3 fetch.py"));
        let v = |a: &[&str]| -> Vec<String> { a.iter().map(|s| s.to_string()).collect() };
        assert_eq!(
            short_command(&v(&["npx", "github-mcp"])).as_deref(),
            Some("npx github-mcp")
        );
        assert_eq!(
            short_command(&v(&["cargo", "test", "-p", "x"])).as_deref(),
            Some("cargo test")
        );
        let many: Vec<String> = std::iter::once("git".to_string())
            .chain((0..10).map(|_| "a".to_string()))
            .collect();
        assert_eq!(short_command(&many).as_deref(), Some("git a a a a"));
        // Secrets passed as arguments never get in.
        for secret in [
            v(&["curl", "-H", "Authorization: Bearer abc123"]),
            v(&["mysql", "-pHunter2"]),
            v(&["tool", "--token=sk_live_42"]),
            v(&["tool", "sk_live_abcdef"]),
            v(&["tool", "ghp_abcdefghijklmnopqrstuvwxyzABCD"]),
            v(&["tool", "TOKEN=abc"]),
            v(&["tool", "hunter2"]),
            v(&["mysql", "letmein"]),
            v(&["tool", "correcthorse"]),
            v(&["login", "hunter"]),
        ] {
            let c = short_command(&secret).unwrap();
            assert_eq!(c, secret[0], "{secret:?}");
        }
        let ctl = vec!["ec\x1bho".into(), "a\nb".into()];
        assert_eq!(short_command(&ctl).as_deref(), Some("ec?ho"));
        assert_eq!(short_command(&[]), None);
        let wide = vec!["é".repeat(100)];
        assert!(short_command(&wide).unwrap().len() <= MAX_ARG);
    }
}
