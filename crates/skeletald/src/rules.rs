//! Home rules (`agents.skel.kdl`, SPEC-001 section 7) and finding the repo
//! a caller is in.
//!
//! The rules file grants home values to repos, so an agent that could edit
//! it could grant itself anything. skeletald keeps a keyed MAC of the file
//! in its state, under a key only the unlocked device has. If the file
//! changes behind its back, the rules count as empty (no grants, mode ask)
//! until you approve again from your terminal.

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

fn mac(key: &Key, text: &str) -> [u8; 32] {
    *blake3::keyed_hash(key.as_bytes(), text.as_bytes()).as_bytes()
}

pub fn load(home: &Home, key: &Key) -> Result<Rules, RpcError> {
    let Some(bytes) = home.read(&path(home)).map_err(io)? else {
        return Ok(Rules {
            file: empty(),
            ignored: false,
        });
    };
    let text = String::from_utf8(bytes).unwrap_or_default();
    let stored = home.read(&mac_path(home)).map_err(io)?;
    let ok = stored.is_some_and(|m| m.len() == 32 && bool::from(m.ct_eq(&mac(key, &text))));
    if !ok {
        return Ok(Rules {
            file: empty(),
            ignored: true,
        });
    }
    match format::parse(&text).map(|p| p.file) {
        Ok(SkelFile::Agents(a)) => Ok(Rules {
            file: a,
            ignored: false,
        }),
        _ => Ok(Rules {
            file: empty(),
            ignored: true,
        }),
    }
}

pub fn save(home: &Home, key: &Key, file: &AgentsFile) -> Result<(), RpcError> {
    let text = format::agents_text(file);
    // Check it parses back before it replaces anything.
    match format::parse(&text).map(|p| p.file) {
        Ok(SkelFile::Agents(_)) => {}
        _ => return Err(rpc(Code::Internal, "couldn't write valid home rules")),
    }
    home.write(&mac_path(home), &mac(key, &text)).map_err(io)?;
    home.write(&path(home), text.as_bytes()).map_err(io)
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
