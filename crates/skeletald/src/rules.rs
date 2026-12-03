//! Home rules (`agents.skel.kdl`, SPEC-001 section 7) and finding the repo
//! a caller is in.
//!
//! The rules file grants home values to repos, so an agent that could edit
//! it could grant itself anything. skeletald keeps a keyed MAC of the file
//! in its state, under a key only the unlocked device has. If the file
//! changes behind its back, the rules count as empty (no grants, mode ask)
//! until you approve again from your terminal.
//!
//! The MAC covers a counter that goes up on every save, and skeletald
//! refuses a counter lower than one it has already seen while unlocked, so
//! an old rules file can't be put back with its old MAC. (Across a restart
//! the in-memory mark is gone; a same-user process that can rewrite home
//! files is outside what detection can stop, per H4.) A save writes the new
//! MAC next to the old one before replacing the file, so a crash between
//! the two writes leaves rules that still check out.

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
    pub file: AgentsFile,
    /// The file on disk didn't match its MAC, so it's being ignored.
    pub ignored: bool,
}

fn empty() -> AgentsFile {
    AgentsFile {
        format: format::FORMAT,
        default_mode: Mode::Ask,
        repos: vec![],
    }
}

fn path(home: &Home) -> PathBuf {
    home.root().join("agents.skel.kdl")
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
        let Some(bytes) = home.read(&path(home)).map_err(io)? else {
            return Ok(Rules {
                file: empty(),
                ignored: false,
            });
        };
        let ignored = || Rules {
            file: empty(),
            ignored: true,
        };
        let text = String::from_utf8(bytes).unwrap_or_default();
        let stored = home.read(&mac_path(home)).map_err(io)?.unwrap_or_default();
        let found = records(&stored)
            .into_iter()
            .find(|(c, m)| *c >= self.seen && bool::from(m.ct_eq(&mac(&self.key, *c, &text))));
        let Some((counter, _)) = found else {
            return Ok(ignored());
        };
        match format::parse(&text).map(|p| p.file) {
            Ok(SkelFile::Agents(a)) => {
                self.seen = counter;
                Ok(Rules {
                    file: a,
                    ignored: false,
                })
            }
            _ => Ok(ignored()),
        }
    }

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
        // New MAC beside the old one, then the file, then the new MAC alone.
        let mut both = new.clone();
        if let Some((c, m)) = old.first() {
            both.extend_from_slice(&c.to_le_bytes());
            both.extend_from_slice(m);
        }
        home.write(&mac_path(home), &both).map_err(io)?;
        home.write(&path(home), text.as_bytes()).map_err(io)?;
        home.write(&mac_path(home), &new).map_err(io)?;
        self.seen = n;
        Ok(())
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
        mode: None,
        allow: vec![],
        allow_home: vec![],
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
        let old_text = std::fs::read(path(&home)).unwrap();
        let old_mac = std::fs::read(mac_path(&home)).unwrap();
        g.save(&home, &with_mode(Mode::Auto)).unwrap();
        assert_eq!(g.load(&home).unwrap().file.default_mode, Mode::Auto);

        // Putting back the old file with its old MAC is refused.
        std::fs::write(path(&home), &old_text).unwrap();
        std::fs::write(mac_path(&home), &old_mac).unwrap();
        let r = g.load(&home).unwrap();
        assert!(r.ignored);
        assert_eq!(r.file.default_mode, Mode::Ask);

        // A hand edit is ignored.
        let mut g = Guard::new(key.clone());
        g.save(&home, &with_mode(Mode::Off)).unwrap();
        let text = std::fs::read_to_string(path(&home)).unwrap();
        std::fs::write(path(&home), text.replace("off", "auto")).unwrap();
        assert!(g.load(&home).unwrap().ignored);

        // A crash part way through a save leaves rules that check out:
        // both MACs are on disk while the file is replaced.
        let mut g = Guard::new(key.clone());
        g.save(&home, &with_mode(Mode::Off)).unwrap();
        let n = g.seen;
        let off_record = std::fs::read(mac_path(&home)).unwrap();
        let auto_text = format::agents_text(&with_mode(Mode::Auto));
        let mut both = record(n + 1, &mac(&key, n + 1, &auto_text));
        both.extend_from_slice(&off_record);
        std::fs::write(mac_path(&home), &both).unwrap();
        let r = Guard::new(key.clone()).load(&home).unwrap();
        assert!(!r.ignored);
        assert_eq!(r.file.default_mode, Mode::Off);
        std::fs::write(path(&home), &auto_text).unwrap();
        let r = Guard::new(key).load(&home).unwrap();
        assert!(!r.ignored);
        assert_eq!(r.file.default_mode, Mode::Auto);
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
