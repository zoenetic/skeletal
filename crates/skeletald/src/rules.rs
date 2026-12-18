//! Home rules (`agents.skel.kdl`, SPEC-001 section 7) and finding the repo
//! a caller is in.
//!
//! The rules file grants home values to repos and sets agent modes, so an
//! agent that could edit it could grant itself anything (E2). skeletald
//! acts only on the last version you accepted: a copy kept in its state,
//! with a keyed MAC under a key only the unlocked device has.
//! `agents.skel.kdl` is the readable side of that copy. Edit it by hand
//! and nothing changes until `skel agents accept` shows you the changes
//! in Skeletal's own window and you say yes. A broken or missing state
//! copy counts as empty rules (no grants, mode ask).
//!
//! The MAC covers a counter that goes up on every save, and skeletald
//! refuses a counter lower than one it has already seen while unlocked, so
//! an old copy can't be put back with its old MAC. (Across a restart the
//! in-memory mark is gone; a same-user process that can rewrite home files
//! is outside what detection can stop, per H4.) A save writes the new MAC
//! next to the old one before replacing the copy, so a crash between the
//! writes leaves rules that still check out.

use std::path::{Path, PathBuf};

use skel_core::crypto::Key;
use skel_core::format::{self, AgentsFile, HomeGrant, Mode, RepoConfig, RepoRule, SkelFile};
use skel_core::policy::run::normalize_remote;
use skel_proto::{Code, RpcError};
use subtle::ConstantTimeEq;

use crate::home::Home;
use crate::vault::rpc;

pub const KEY_CONTEXT: &str = "skeletal/rules-mac/v1";

fn io(e: impl std::fmt::Display) -> RpcError {
    rpc(
        Code::Internal,
        format!("couldn't read or save the home rules: {e}"),
    )
}

#[derive(Debug, Clone)]
pub struct Rules {
    /// The rules in force: the last version you accepted.
    pub file: AgentsFile,
    /// The accepted copy didn't check out, so the rules count as empty.
    pub ignored: bool,
    /// `agents.skel.kdl` differs from what's in force: changed outside
    /// Skeletal and not applied until accepted.
    pub changed: bool,
}

fn empty() -> AgentsFile {
    AgentsFile {
        format: format::FORMAT,
        default_mode: Mode::Ask,
        sensitive: vec![],
        repos: vec![],
        programs: vec![],
    }
}

/// What you read and edit.
pub fn path(home: &Home) -> PathBuf {
    home.root().join("agents.skel.kdl")
}

/// What's in force: the last accepted text.
fn accepted_path(home: &Home) -> PathBuf {
    home.root().join("state").join("rules.accepted")
}

/// The last edits `skel agents discard` threw away, for an undo by hand.
fn discarded_path(home: &Home) -> PathBuf {
    home.root().join("state").join("rules.discarded")
}

fn mac_path(home: &Home) -> PathBuf {
    home.root().join("state").join("rules.mac")
}

const RECORD: usize = 8 + 32;

fn mac(key: &Key, counter: u64, text: &str) -> [u8; 32] {
    let mut h = blake3::Hasher::new_keyed(key.as_bytes());
    h.update(&counter.to_le_bytes());
    h.update(text.as_bytes());
    *h.finalize().as_bytes()
}

/// The state file: one or two (counter, MAC) records, newest first.
fn records(bytes: &[u8]) -> Vec<(u64, &[u8])> {
    if bytes.is_empty() || !bytes.len().is_multiple_of(RECORD) || bytes.len() > 2 * RECORD {
        return vec![];
    }
    bytes
        .chunks(RECORD)
        .filter_map(|r| {
            let c = u64::from_le_bytes(r[..8].try_into().ok()?);
            Some((c, &r[8..]))
        })
        .collect()
}

fn record(counter: u64, mac: &[u8; 32]) -> Vec<u8> {
    let mut v = counter.to_le_bytes().to_vec();
    v.extend_from_slice(mac);
    v
}

fn text_of(bytes: Option<Vec<u8>>) -> Option<String> {
    bytes.map(|b| String::from_utf8(b).unwrap_or_default())
}

/// The rules MAC key plus the highest counter seen while unlocked.
#[derive(Debug)]
pub struct Guard {
    key: Key,
    seen: u64,
}

impl Guard {
    pub fn new(key: Key) -> Guard {
        Guard { key, seen: 0 }
    }

    pub fn load(&mut self, home: &Home) -> Result<Rules, RpcError> {
        let shown = text_of(home.read(&path(home)).map_err(io)?);
        // Homes from before E2 have no copy yet: the file itself was the
        // MAC'd text, so it is the accepted version.
        let accepted = match text_of(home.read(&accepted_path(home)).map_err(io)?) {
            Some(t) => Some(t),
            None => shown.clone(),
        };
        let Some(accepted) = accepted else {
            return Ok(Rules {
                file: empty(),
                ignored: false,
                changed: false,
            });
        };
        let stored = home.read(&mac_path(home)).map_err(io)?.unwrap_or_default();
        let checks = |c: u64, m: &[u8], text: &str| bool::from(m.ct_eq(&mac(&self.key, c, text)));
        let found = records(&stored)
            .into_iter()
            .find(|(c, m)| *c >= self.seen && checks(*c, m, &accepted));
        let parsed = match (found, format::parse(&accepted).map(|p| p.file)) {
            (Some((counter, _)), Ok(SkelFile::Agents(a))) => Some((counter, a)),
            _ => None,
        };
        let Some((counter, file)) = parsed else {
            return Ok(Rules {
                file: empty(),
                ignored: true,
                changed: shown.is_some(),
            });
        };
        self.seen = counter;
        // A file another record vouches for is one a save was part way
        // through replacing, not an edit.
        let changed = match &shown {
            Some(t) if *t == accepted => false,
            Some(t) => !records(&stored).iter().any(|(c, m)| checks(*c, m, t)),
            None => true,
        };
        Ok(Rules {
            file,
            ignored: false,
            changed,
        })
    }

    /// Makes `file` the accepted version, and `agents.skel.kdl` show it.
    pub fn save(&mut self, home: &Home, file: &AgentsFile) -> Result<(), RpcError> {
        let text = format::agents_text(file);
        // Check it parses back before it replaces anything.
        match format::parse(&text).map(|p| p.file) {
            Ok(SkelFile::Agents(_)) => {}
            _ => return Err(rpc(Code::Internal, "couldn't write valid home rules")),
        }
        let stored = home.read(&mac_path(home)).map_err(io)?.unwrap_or_default();
        let old = records(&stored);
        let top = old.iter().map(|(c, _)| *c).max().unwrap_or(0);
        let n = self.seen.max(top) + 1;
        let new = record(n, &mac(&self.key, n, &text));
        // New MAC beside the old one, then the copy and the file, then the
        // new MAC alone.
        let mut both = new.clone();
        if let Some((c, m)) = old.first() {
            both.extend_from_slice(&c.to_le_bytes());
            both.extend_from_slice(m);
        }
        home.write(&mac_path(home), &both).map_err(io)?;
        home.write(&accepted_path(home), text.as_bytes())
            .map_err(io)?;
        home.write(&path(home), text.as_bytes()).map_err(io)?;
        home.write(&mac_path(home), &new).map_err(io)?;
        self.seen = n;
        Ok(())
    }

    /// Like [`Self::save`], for a change made while `agents.skel.kdl` has
    /// edits waiting: the rules in force change, and the file keeps its
    /// edits, still waiting for `skel agents accept` or discard.
    pub fn save_in_force(&mut self, home: &Home, file: &AgentsFile) -> Result<(), RpcError> {
        let edited = home.read(&path(home)).map_err(io)?;
        self.save(home, file)?;
        match edited {
            Some(bytes) => home.write(&path(home), &bytes).map_err(io),
            None => std::fs::remove_file(path(home)).map_err(io),
        }
    }

    /// `agents.skel.kdl` as edited, when it differs from what's in force:
    /// (in force, edited). A deleted file reads as empty rules.
    pub fn pending(&mut self, home: &Home) -> Result<Option<(AgentsFile, AgentsFile)>, RpcError> {
        let r = self.load(home)?;
        if !r.changed {
            return Ok(None);
        }
        let edited = match home.read(&path(home)).map_err(io)? {
            None => empty(),
            Some(bytes) => match format::parse_bytes(&bytes) {
                Ok(p) => match p.file {
                    SkelFile::Agents(a) => a,
                    _ => {
                        return Err(
                            rpc(Code::Invalid, "agents.skel.kdl isn't a home rules file")
                                .fix("run `skel agents discard` to put back the rules in force"),
                        );
                    }
                },
                Err(diags) => {
                    let first = diags
                        .first()
                        .map(|d| format!("line {}: {}", d.position.line, d.message))
                        .unwrap_or_default();
                    return Err(rpc(
                        Code::Invalid,
                        format!("agents.skel.kdl has an error: {first}"),
                    )
                    .fix("fix it, or run `skel agents discard`"));
                }
            },
        };
        Ok(Some((r.file, edited)))
    }

    /// Puts `agents.skel.kdl` back to the rules in force. The edited
    /// text is kept in `state/rules.discarded` until the next discard.
    /// With a copy that didn't check out, the rules in force are empty
    /// rules, and those become the accepted copy again.
    pub fn discard(&mut self, home: &Home) -> Result<(), RpcError> {
        let r = self.load(home)?;
        if r.changed
            && let Some(edited) = home.read(&path(home)).map_err(io)?
        {
            home.write(&discarded_path(home), &edited).map_err(io)?;
        }
        if r.ignored {
            return self.save(home, &empty());
        }
        home.write(&path(home), format::agents_text(&r.file).as_bytes())
            .map_err(io)
    }
}

/// A rule applies to a repo only when both its remote and its folder
/// match (Oz, 2026-11-28). A moved or re-cloned repo asks again.
fn matches(rule: &RepoRule, repo: &Repo) -> bool {
    rule.remote == repo.id && rule.path.as_deref() == repo.root.to_str()
}

pub fn rule_for<'a>(file: &'a AgentsFile, repo: &Repo) -> Option<&'a RepoRule> {
    file.repos.iter().find(|r| matches(r, repo))
}

pub fn rule_mut<'a>(file: &'a mut AgentsFile, repo: &Repo) -> &'a mut RepoRule {
    if let Some(i) = file.repos.iter().position(|r| matches(r, repo)) {
        return &mut file.repos[i];
    }
    file.repos.push(RepoRule {
        remote: repo.id.clone(),
        path: repo.root.to_str().map(str::to_owned),
        ..RepoRule::default()
    });
    let last = file.repos.len() - 1;
    &mut file.repos[last]
}

pub fn grants(file: &AgentsFile, repo: &Repo) -> Vec<HomeGrant> {
    rule_for(file, repo)
        .map(|r| r.allow_home.clone())
        .unwrap_or_default()
}

pub fn mode(file: &AgentsFile, repo: &Repo) -> Mode {
    rule_for(file, repo)
        .and_then(|r| r.mode)
        .unwrap_or(file.default_mode)
}

/// The repo the caller is in.
#[derive(Debug, Clone)]
pub struct Repo {
    pub root: PathBuf,
    /// `github.com/oz/x`, or `path:/abs/root` without a usable remote.
    pub id: String,
    pub config: RepoConfig,
}

/// The caller's working folder, read by skeletald (not sent by it).
pub fn caller_cwd(pid: i32) -> Option<PathBuf> {
    std::fs::read_link(format!("/proc/{pid}/cwd")).ok()
}

/// Walks up from `cwd` to the nearest `skeletal.kdl`.
pub fn find_repo(cwd: &Path) -> Result<Option<Repo>, RpcError> {
    let mut dir = Some(cwd);
    while let Some(d) = dir {
        let f = d.join("skeletal.kdl");
        if f.is_file() {
            let bytes = std::fs::read(&f).map_err(io)?;
            let parsed = format::parse_bytes(&bytes).map_err(|diags| {
                let first = diags
                    .first()
                    .map(|d| format!("line {}: {}", d.position.line, d.message))
                    .unwrap_or_default();
                rpc(
                    Code::Invalid,
                    format!("{} has an error: {first}", f.display()),
                )
                .fix("run `skel check`")
            })?;
            let SkelFile::Repo(config) = parsed.file else {
                return Err(rpc(
                    Code::ReadOnly,
                    format!("{} was written by a newer Skeletal", f.display()),
                ));
            };
            let id = git_remote(d).unwrap_or_else(|| format!("path:{}", d.display()));
            return Ok(Some(Repo {
                root: d.to_owned(),
                id,
                config,
            }));
        }
        dir = d.parent();
    }
    Ok(None)
}

/// `origin`'s url from `.git/config`, normalised.
fn git_remote(root: &Path) -> Option<String> {
    let text = std::fs::read_to_string(root.join(".git").join("config")).ok()?;
    let mut in_origin = false;
    for line in text.lines() {
        let l = line.trim();
        if l.starts_with('[') {
            in_origin = l == "[remote \"origin\"]";
        } else if in_origin
            && let Some(v) = l
                .strip_prefix("url")
                .map(str::trim_start)
                .and_then(|r| r.strip_prefix('='))
        {
            return normalize_remote(v.trim());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn with_mode(m: Mode) -> AgentsFile {
        AgentsFile {
            default_mode: m,
            ..empty()
        }
    }

    #[test]
    fn rules_mac_counter_and_crash() {
        let d = std::env::temp_dir().join(format!("skel-rules-mac-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let home = Home::new(&d);
        let key = Key::from_secret(&[7; 32]);
        let mut g = Guard::new(key.clone());
        g.save(&home, &with_mode(Mode::Off)).unwrap();
        let old_copy = std::fs::read(accepted_path(&home)).unwrap();
        let old_mac = std::fs::read(mac_path(&home)).unwrap();
        g.save(&home, &with_mode(Mode::Auto)).unwrap();
        assert_eq!(g.load(&home).unwrap().file.default_mode, Mode::Auto);

        // Putting back the old copy with its old MAC is refused.
        std::fs::write(accepted_path(&home), &old_copy).unwrap();
        std::fs::write(mac_path(&home), &old_mac).unwrap();
        let r = g.load(&home).unwrap();
        assert!(r.ignored);
        assert_eq!(r.file.default_mode, Mode::Ask);

        // A crash part way through a save leaves rules that check out:
        // both MACs are on disk while the copy and file are replaced.
        let mut g = Guard::new(key.clone());
        g.save(&home, &with_mode(Mode::Off)).unwrap();
        let n = g.seen;
        let off_record = std::fs::read(mac_path(&home)).unwrap();
        let auto_text = format::agents_text(&with_mode(Mode::Auto));
        let mut both = record(n + 1, &mac(&key, n + 1, &auto_text));
        both.extend_from_slice(&off_record);
        std::fs::write(mac_path(&home), &both).unwrap();
        let r = Guard::new(key.clone()).load(&home).unwrap();
        assert!(!r.ignored && !r.changed);
        assert_eq!(r.file.default_mode, Mode::Off);
        std::fs::write(accepted_path(&home), &auto_text).unwrap();
        let r = Guard::new(key.clone()).load(&home).unwrap();
        assert!(!r.ignored);
        assert!(!r.changed, "the file not yet rewritten isn't an edit");
        assert_eq!(r.file.default_mode, Mode::Auto);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// E2: an edit to agents.skel.kdl changes nothing until accepted.
    #[test]
    fn edits_wait_for_accept() {
        let d = std::env::temp_dir().join(format!("skel-rules-edit-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let home = Home::new(&d);
        let key = Key::from_secret(&[7; 32]);
        let mut g = Guard::new(key.clone());
        g.save(&home, &with_mode(Mode::Off)).unwrap();
        assert_eq!(g.pending(&home).unwrap(), None);

        // An agent turning itself on: Off stays in force.
        let text = std::fs::read_to_string(path(&home)).unwrap();
        std::fs::write(path(&home), text.replace("off", "auto")).unwrap();
        let r = g.load(&home).unwrap();
        assert!(r.changed && !r.ignored);
        assert_eq!(r.file.default_mode, Mode::Off);
        let (now, edited) = g.pending(&home).unwrap().unwrap();
        assert_eq!(now.default_mode, Mode::Off);
        assert_eq!(edited.default_mode, Mode::Auto);

        // Discard puts the file back.
        g.discard(&home).unwrap();
        assert!(!g.load(&home).unwrap().changed);
        assert_eq!(std::fs::read_to_string(path(&home)).unwrap(), text);

        // Accepting is a save of what was shown.
        std::fs::write(path(&home), text.replace("off", "auto")).unwrap();
        let (_, edited) = g.pending(&home).unwrap().unwrap();
        g.save(&home, &edited).unwrap();
        let r = g.load(&home).unwrap();
        assert!(!r.changed);
        assert_eq!(r.file.default_mode, Mode::Auto);

        // A deleted file is a change to empty rules, not in force yet.
        std::fs::remove_file(path(&home)).unwrap();
        let r = g.load(&home).unwrap();
        assert!(r.changed);
        assert_eq!(r.file.default_mode, Mode::Auto);
        assert_eq!(g.pending(&home).unwrap().unwrap().1, empty());

        // A file that doesn't parse can't be accepted, only discarded.
        std::fs::write(path(&home), "skeletal-agents {").unwrap();
        assert_eq!(g.pending(&home).unwrap_err().kind(), Some(Code::Invalid));
        g.discard(&home).unwrap();
        assert!(!g.load(&home).unwrap().changed);

        // A copy that doesn't check out: empty rules in force, and the
        // file is a change you can accept or discard, not a dead end.
        let good = std::fs::read(accepted_path(&home)).unwrap();
        std::fs::write(accepted_path(&home), b"skeletal-agents format=1\n").unwrap();
        let r = g.load(&home).unwrap();
        assert!(r.ignored && r.changed);
        assert_eq!(g.pending(&home).unwrap().unwrap().0, empty());
        let kept = std::fs::read(path(&home)).unwrap();
        g.discard(&home).unwrap();
        let r = g.load(&home).unwrap();
        assert!(!r.ignored && !r.changed);
        assert_eq!(r.file, empty());
        assert_eq!(std::fs::read(discarded_path(&home)).unwrap(), kept);
        // With nothing to discard, the undo copy stays.
        g.discard(&home).unwrap();
        assert_eq!(std::fs::read(discarded_path(&home)).unwrap(), kept);
        // Back to where it was, for the rest.
        g.save(
            &home,
            &format::parse(std::str::from_utf8(&good).unwrap())
                .map(|p| match p.file {
                    SkelFile::Agents(a) => a,
                    _ => unreachable!(),
                })
                .unwrap(),
        )
        .unwrap();

        // Homes from before the copy existed: the MAC'd file is in force.
        std::fs::remove_file(accepted_path(&home)).unwrap();
        let r = Guard::new(key.clone()).load(&home).unwrap();
        assert!(!r.ignored && !r.changed);
        assert_eq!(r.file.default_mode, Mode::Auto);
        // ...and a hand edit there is still not in force.
        let text = std::fs::read_to_string(path(&home)).unwrap();
        std::fs::write(path(&home), text.replace("auto", "off")).unwrap();
        let r = Guard::new(key).load(&home).unwrap();
        assert!(r.ignored);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn remote_from_git_config() {
        let d = std::env::temp_dir().join(format!("skel-rules-{}", std::process::id()));
        std::fs::create_dir_all(d.join(".git")).unwrap();
        std::fs::write(
            d.join(".git/config"),
            "[core]\n\tbare = false\n[remote \"origin\"]\n\turl = git@github.com:oz/demo.git\n",
        )
        .unwrap();
        assert_eq!(git_remote(&d).as_deref(), Some("github.com/oz/demo"));
        std::fs::write(
            d.join("skeletal.kdl"),
            "skeletal format=1\n\nwant \"OPENAI_API_KEY\"\n",
        )
        .unwrap();
        std::fs::create_dir_all(d.join("src/deep")).unwrap();
        let r = find_repo(&d.join("src/deep")).unwrap().unwrap();
        assert_eq!(r.id, "github.com/oz/demo");
        assert_eq!(r.config.wants, ["OPENAI_API_KEY"]);
        let _ = std::fs::remove_dir_all(&d);
    }
}
