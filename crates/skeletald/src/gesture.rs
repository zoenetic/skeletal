//! Which requests need a fresh gesture in skeletald's own prompt, and what
//! that prompt says (SPEC-003 V1, SPEC-004 C-Q1 and W1, M2 PR 5).
//!
//! Any program can pose as a terminal (`script -qc`), so "a terminal asked"
//! isn't enough for anything that shows a value, deletes, or changes what
//! agents get. Those ask in a window skeletald draws and only it can
//! answer (see [`crate::prompt`]). `skel --yes` never skips this.
//!
//! The prompt is shown with no lock held, so a prompt left open never
//! stops other callers, or a lock.

use std::path::Path;
use std::sync::Mutex;

use skel_core::format::{AgentsFile, HomeGrant, RepoRule};
use skel_core::policy::Class;
use skel_proto::RpcError;
use skel_proto::error::Code;
use skel_proto::methods::*;
use skel_proto::prompt::{Choice, Kind, Show};
use skel_proto::rpc::Request;

use crate::keyholder::Keyholder;
use crate::peer::Peer;
use crate::prompt::{NoAnswer, Prompter};
use crate::vault::rpc;

/// What a request needs before it runs.
#[derive(Debug, Clone, PartialEq)]
pub enum Need {
    Nothing,
    /// Ask; on `remember`, keep the answer (piped gets).
    /// `grants`: for `rules.allow`, exactly what the prompt showed, which
    /// is what gets saved.
    Ask {
        show: Box<Show>,
        remember: Option<Remember>,
        grants: Option<Vec<HomeGrant>>,
        /// An agent's run: what a yes covers.
        agent: Option<Box<AgentOk>>,
        /// `rules.accept`: exactly the rules whose changes the prompt
        /// showed, which is what goes in force.
        rules: Option<Box<AgentsFile>>,
    },
}

/// BLAKE3 context for [`command_hash`] (X-6: one context per use).
pub const COMMAND_CONTEXT: &str = "skeletal/ask-command/v1";

/// What an Ask-mode OK is pinned to: the exact argv and the names it was
/// shown with (sorted), each length-prefixed so no two inputs hash alike.
/// A repo that changes its `want`s asks again.
pub fn command_hash(argv: &[String], names: &[String]) -> [u8; 32] {
    let mut h = blake3::Hasher::new_derive_key(COMMAND_CONTEXT);
    let mut names = names.to_vec();
    names.sort();
    for list in [argv, &names[..]] {
        h.update(&(list.len() as u64).to_le_bytes());
        for a in list {
            h.update(&(a.len() as u64).to_le_bytes());
            h.update(a.as_bytes());
        }
    }
    *h.finalize().as_bytes()
}

/// argv as a shell would need it typed, so what you approve reads as what
/// runs: plain words stay bare, anything else is single-quoted.
pub fn shell_line(argv: &[String]) -> String {
    argv.iter()
        .map(|a| {
            let plain = !a.is_empty()
                && a.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_-./=:,+@%".contains(&b));
            if plain {
                a.clone()
            } else {
                format!("'{}'", a.replace('\'', "'\\''"))
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// What an agent's `run.prepare` would ask (R2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AskState {
    /// Nothing to ask: Auto with nothing sensitive, or refused anyway
    /// (then `run.prepare` says why).
    NotAsked,
    /// It would ask, and you already OK'd it.
    Approved,
    Needed(Asks),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Asks {
    /// The repo's `want`s, which the command would get.
    pub names: Vec<String>,
    /// Ask mode: this command, not OK'd within the hour.
    pub command: bool,
    /// A new or changed MCP server command.
    pub mcp: bool,
    /// Sensitive vaults (id, name) this agent session hasn't OK'd.
    pub sensitive: Vec<(String, String)>,
}

/// What a yes to an agent's run covers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentOk {
    pub dir: std::path::PathBuf,
    /// [`command_hash`] of what was shown: "Once" counts for this request,
    /// "For 1 hour" for the hour.
    pub command: [u8; 32],
    /// The MCP server command to keep in home rules, with the names shown.
    pub mcp: Option<(Vec<String>, Vec<String>)>,
    /// The session and sensitive vaults it OK'd.
    pub sensitive: Option<((i32, u64), Vec<String>)>,
}

/// What a piped get's answer can be kept as.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Remember {
    /// "Until locked", for a program we can see but can't name by a file.
    UntilLocked(Piped),
    /// "Always", in home rules: this program may read this item's path.
    Always(crate::peer::Program, String),
}

/// The prompt for a piped get, with the choices `remember` allows.
fn piped_ask(peer: &Peer, dir: &Path, path: String, remember: Option<Remember>) -> Need {
    let who = cut(peer.parent.as_deref().unwrap_or("A program"), 100);
    let detail = match &remember {
        // "Always" is for this file: say which.
        Some(Remember::Always(p, _)) => format!(
            "{} in {}",
            folder_text(Path::new(&p.path)),
            folder_text(dir)
        ),
        _ => format!("In {}", folder_text(dir)),
    };
    let choices = match &remember {
        Some(Remember::Always(..)) => vec![
            choice("deny", "Deny"),
            choice("once", "Once"),
            primary("always", "Always"),
        ],
        Some(Remember::UntilLocked(_)) => vec![
            choice("deny", "Deny"),
            choice("once", "Once"),
            primary("lock", "Until locked"),
        ],
        None => vec![choice("deny", "Deny"), primary("once", "Once")],
    };
    Need::Ask {
        show: Box::new(Show {
            kind: Kind::Approve,
            title: format!("{who} wants a value"),
            detail: Some(cut(&detail, skel_proto::prompt::MAX_DETAIL)),
            ..confirm(peer, "", None, vec![path], choices)
        }),
        remember,
        grants: None,
        agent: None,
        rules: None,
    }
}

/// A piped `item.get` approved until lock: which program, from where, for
/// which item.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Piped {
    pub program: String,
    pub folder: String,
    pub path: String,
}

fn choice(id: &str, label: &str) -> Choice {
    Choice {
        id: id.into(),
        label: label.into(),
        primary: false,
        danger: false,
    }
}

fn primary(id: &str, label: &str) -> Choice {
    Choice {
        primary: true,
        ..choice(id, label)
    }
}

fn danger(id: &str, label: &str) -> Choice {
    Choice {
        danger: true,
        ..choice(id, label)
    }
}

/// `~/rnd/scrape` rather than `/home/oz/rnd/scrape`.
fn folder_text(dir: &Path) -> String {
    let d = dir.display().to_string();
    match std::env::var("HOME") {
        Ok(home) if !home.is_empty() => match d.strip_prefix(&home) {
            Some(rest) if rest.is_empty() || rest.starts_with('/') => format!("~{rest}"),
            _ => d,
        },
        _ => d,
    }
}

/// At most `n` bytes, cut at a character, marked with `…` when cut.
fn cut(s: &str, n: usize) -> String {
    if s.len() <= n {
        return s.to_owned();
    }
    let mut end = n.saturating_sub('…'.len_utf8());
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &s[..end])
}

/// Who is asking, as skeletald saw it: never what the client says.
fn from(peer: &Peer) -> String {
    let me = peer.exe.rsplit('/').next().unwrap_or("a program");
    match &peer.parent {
        Some(p) => cut(
            &format!("{me}, started by {p}"),
            skel_proto::prompt::MAX_FROM,
        ),
        None => cut(me, skel_proto::prompt::MAX_FROM),
    }
}

fn confirm(
    peer: &Peer,
    title: &str,
    detail: Option<String>,
    names: Vec<String>,
    choices: Vec<Choice>,
) -> Show {
    Show {
        version: 0,
        id: String::new(),
        kind: Kind::Confirm,
        title: title.into(),
        detail,
        command: None,
        names,
        from: from(peer),
        choices,
    }
}

/// The popup (M3, Oz's Q1): the shortcut, a search and Enter are the
/// gesture for a copy, so a copy asks nothing more. Still asks for a
/// sensitive vault, and for Show. An item edited outside Skeletal (F3)
/// isn't handed out at all until a write confirms it.
fn popup_get(kh: &Mutex<Keyholder>, peer: &Peer, p: ItemGetParams) -> Result<Need, RpcError> {
    let ask = |show| {
        Ok(Need::Ask {
            show: Box::new(show),
            remember: None,
            grants: None,
            agent: None,
            rules: None,
        })
    };
    match p.to {
        GetTo::Pipe => Err(rpc(
            Code::Refused,
            "the popup copies or shows values; it can't take them",
        )),
        GetTo::Screen => ask(confirm(
            peer,
            "Show this value?",
            None,
            vec![p.path],
            vec![choice("cancel", "Cancel"), primary("show", "Show")],
        )),
        GetTo::Clipboard => {
            let (vname, _, _) = crate::vault::split_path(&p.path)?;
            let sensitive = kh
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_sensitive(&vname)
                .unwrap_or(true);
            if !sensitive {
                return Ok(Need::Nothing);
            }
            ask(confirm(
                peer,
                "Copy this value?",
                Some("The clipboard is cleared after 30 seconds".into()),
                vec![p.path],
                vec![choice("cancel", "Cancel"), primary("copy", "Copy")],
            ))
        }
    }
}

/// Refusing here, not skipping the ask, means an unlock between this
/// check and the request can't let it through unasked.
fn locked_err() -> RpcError {
    rpc(Code::Locked, "Skeletal is locked").fix("run `skel unlock`")
}

/// Decides what `req` needs. Reads the keyholder briefly for piped gets;
/// while locked, anything that would ask fails as locked instead.
/// `skel_exe`: the real skel; Ask mode only shows commands it sent, since
/// it runs exactly what it asked about.
pub fn need(
    kh: &Mutex<Keyholder>,
    peer: &Peer,
    req: &Request,
    skel_exe: &str,
) -> Result<Need, RpcError> {
    let cwd = || {
        crate::rules::caller_cwd(peer.pid)
            .ok_or_else(|| rpc(Code::Internal, "can't see the caller's folder"))
    };
    let locked = || kh.lock().unwrap_or_else(|e| e.into_inner()).is_locked();
    let ask = |show| {
        Ok(Need::Ask {
            show: Box::new(show),
            remember: None,
            grants: None,
            agent: None,
            rules: None,
        })
    };
    match req.method.as_str() {
        ItemGet::NAME if peer.class == Class::Popup => {
            let p: ItemGetParams = req.params()?;
            if locked() {
                return Err(locked_err());
            }
            popup_get(kh, peer, p)
        }
        ItemPut::NAME if peer.class == Class::Popup => {
            let p: ItemPutParams = req.params()?;
            if locked() {
                return Err(locked_err());
            }
            let (vname, _, _) = crate::vault::split_path(&p.path)?;
            let sensitive = {
                let mut kh = kh.lock().unwrap_or_else(|e| e.into_inner());
                // A change the popup may not make is refused before
                // anyone is asked. The sealed values' names are in the
                // fd: the server checks them, and all of this again,
                // when it saves.
                crate::server::popup_put_ok(&mut kh, &p, &[])?;
                kh.is_sensitive(&vname).unwrap_or(true)
            };
            if sensitive {
                ask(confirm(
                    peer,
                    "Save this change?",
                    None,
                    vec![p.path],
                    vec![choice("cancel", "Cancel"), primary("save", "Save")],
                ))
            } else {
                Ok(Need::Nothing)
            }
        }
        ItemGet::NAME => {
            let p: ItemGetParams = req.params()?;
            if locked() {
                return Err(locked_err());
            }
            match p.to {
                GetTo::Screen => ask(confirm(
                    peer,
                    "Show this value on screen?",
                    None,
                    vec![p.path],
                    vec![choice("cancel", "Cancel"), primary("show", "Show")],
                )),
                GetTo::Clipboard => ask(confirm(
                    peer,
                    "Copy this value?",
                    Some("The clipboard is cleared after 30 seconds".into()),
                    vec![p.path],
                    vec![choice("cancel", "Cancel"), primary("copy", "Copy")],
                )),
                GetTo::Pipe => {
                    let dir = cwd()?;
                    // Only a program we can see may be approved until lock:
                    // an unreadable parent would make every such caller
                    // share one answer.
                    let program = match (&peer.parent_exe, &peer.parent_argv) {
                        (Some(exe), Some(argv)) => Some(format!("{exe}\0{}", argv.join("\0"))),
                        _ => None,
                    };
                    let piped = Piped {
                        program: program.clone().unwrap_or_default(),
                        folder: dir.display().to_string(),
                        path: p.path.clone(),
                    };
                    let (vname, _, _) = crate::vault::split_path(&p.path)?;
                    {
                        let mut k = kh.lock().unwrap_or_else(|e| e.into_inner());
                        if k.piped_ok(&dir, &piped, program.is_some(), None)? {
                            return Ok(Need::Nothing);
                        }
                        // A sensitive vault asks every time (W1).
                        if k.is_sensitive(&vname).unwrap_or(true) {
                            drop(k);
                            return Ok(piped_ask(peer, &dir, p.path, None));
                        }
                    }
                    // Hashing the program's file can take a moment: not
                    // under the lock.
                    let named = program.as_ref().and_then(|_| peer.program());
                    let mut k = kh.lock().unwrap_or_else(|e| e.into_inner());
                    if named.is_some() && k.piped_ok(&dir, &piped, true, named.as_ref())? {
                        return Ok(Need::Nothing);
                    }
                    // "Always" goes in home rules, which take no new
                    // answer while edits wait to be accepted.
                    let named = named.filter(|_| k.rules_settled().unwrap_or(false));
                    drop(k);
                    let remember = match (named, program) {
                        (Some(n), _) => Some(Remember::Always(n, p.path.clone())),
                        (None, Some(_)) => Some(Remember::UntilLocked(piped)),
                        (None, None) => None,
                    };
                    Ok(piped_ask(peer, &dir, p.path, remember))
                }
            }
        }
        ItemDelete::NAME => {
            let p: PathParams = req.params()?;
            if locked() {
                return Err(locked_err());
            }
            ask(confirm(
                peer,
                "Delete this item?",
                Some("Its values stay in history".into()),
                vec![p.path],
                vec![choice("cancel", "Cancel"), danger("delete", "Delete")],
            ))
        }
        ItemPurge::NAME => {
            let p: PathParams = req.params()?;
            if locked() {
                return Err(locked_err());
            }
            ask(confirm(
                peer,
                "Purge every old version?",
                Some("From history and backups. This can't be undone".into()),
                vec![p.path],
                vec![choice("cancel", "Cancel"), danger("purge", "Purge")],
            ))
        }
        BackupRestore::NAME => {
            let p: BackupRestoreParams = req.params()?;
            if locked() {
                return Err(locked_err());
            }
            ask(confirm(
                peer,
                &format!("Restore this vault as it was on {}?", p.day),
                Some("Newer values stay in history".into()),
                vec![p.vault],
                vec![choice("cancel", "Cancel"), primary("restore", "Restore")],
            ))
        }
        RulesAllow::NAME => {
            let p: RulesAllowParams = req.params()?;
            if p.names.len() > skel_proto::prompt::MAX_NAMES {
                return Err(rpc(Code::Invalid, "too many names at once"));
            }
            if p.names.iter().any(|n| !skel_core::format::is_env_name(n)) {
                return Err(rpc(Code::Invalid, "those aren't all variable names"));
            }
            if locked() {
                return Err(locked_err());
            }
            // Refused now, not after you've said yes.
            kh.lock()
                .unwrap_or_else(|e| e.into_inner())
                .rules_writable()?;
            let dir = allow_folder(p.folder.as_deref(), cwd)?;
            // Say where each value would come from: the same names from
            // another vault must not read the same.
            let found = kh.lock().unwrap_or_else(|e| e.into_inner()).resolve_allow(
                &dir,
                &p.names,
                p.vault.as_deref(),
            )?;
            Ok(Need::Ask {
                show: Box::new(allow_show(peer, &dir, &found)),
                remember: None,
                grants: Some(found.into_iter().map(|(g, _)| g).collect()),
                agent: None,
                rules: None,
            })
        }
        HookAllow::NAME => {
            let _: Empty = req.params()?;
            if locked() {
                return Err(locked_err());
            }
            // Refused now, not after you've said yes.
            kh.lock()
                .unwrap_or_else(|e| e.into_inner())
                .rules_writable()?;
            let dir = cwd()?;
            let found = kh
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .hook_allow_plan(&dir)?;
            if found.len() > skel_proto::prompt::MAX_NAMES {
                return Err(rpc(
                    Code::Invalid,
                    format!("{} values are more than one prompt can show", found.len()),
                ));
            }
            Ok(Need::Ask {
                show: Box::new(hook_show(peer, &dir, &found)),
                remember: None,
                grants: Some(found.into_iter().map(|(g, _)| g).collect()),
                agent: None,
                rules: None,
            })
        }
        RulesMode::NAME => {
            let p: RulesModeParams = req.params()?;
            if locked() {
                return Err(locked_err());
            }
            // Refused now, not after you've said yes.
            kh.lock()
                .unwrap_or_else(|e| e.into_inner())
                .rules_writable()?;
            let (title, detail) = if p.default {
                (
                    format!("Set agents to {} by default?", mode_name(&p.mode)),
                    "For repos without a mode of their own".to_owned(),
                )
            } else {
                (
                    format!("Set agents in this repo to {}?", mode_name(&p.mode)),
                    format!("In {}", folder_text(&cwd()?)),
                )
            };
            ask(Show {
                kind: Kind::Approve,
                detail: Some(detail),
                ..confirm(
                    peer,
                    &title,
                    None,
                    vec![],
                    vec![choice("cancel", "Cancel"), primary("set", "Set")],
                )
            })
        }
        VaultSensitive::NAME => {
            let p: VaultSensitiveParams = req.params()?;
            if locked() {
                return Err(locked_err());
            }
            // Refused now, not after you've said yes.
            kh.lock()
                .unwrap_or_else(|e| e.into_inner())
                .rules_writable()?;
            let show = if p.on {
                confirm(
                    peer,
                    "Mark this vault sensitive?",
                    Some("Agents then need your OK once per session".into()),
                    vec![p.vault],
                    vec![choice("cancel", "Cancel"), primary("mark", "Mark")],
                )
            } else {
                confirm(
                    peer,
                    "Stop treating this vault as sensitive?",
                    Some("Agents in Auto mode then get its values without asking".into()),
                    vec![p.vault],
                    vec![choice("cancel", "Cancel"), danger("unmark", "Stop")],
                )
            };
            ask(Show {
                kind: Kind::Approve,
                ..show
            })
        }
        RulesAccept::NAME => {
            if locked() {
                return Err(locked_err());
            }
            let mut k = kh.lock().unwrap_or_else(|e| e.into_inner());
            let Some((now, edited)) = k.rules_pending()? else {
                return Err(rpc(
                    Code::NotFound,
                    "agents.skel.kdl has no changes to accept",
                ));
            };
            let names = k.vault_names()?;
            drop(k);
            let changes = rules_changes(&now, &edited, &names);
            // Nothing is accepted unseen: every change, each in full.
            if let Some(long) = changes
                .iter()
                .find(|c| c.len() > skel_proto::prompt::MAX_NAME)
            {
                return Err(rpc(
                    Code::Invalid,
                    format!(
                        "a change is too long to show in full: {}",
                        cut(long, skel_proto::prompt::MAX_NAME)
                    ),
                )
                .fix("shorten it, or run `skel agents discard`"));
            }
            if changes.len() > skel_proto::prompt::MAX_NAMES {
                return Err(rpc(
                    Code::Invalid,
                    format!(
                        "{} changes are more than one prompt can show",
                        changes.len()
                    ),
                )
                .fix(
                    "make some with `skel allow` or `skel agents mode`, or `skel agents discard`",
                ));
            }
            Ok(Need::Ask {
                show: Box::new(accept_show(peer, changes)),
                remember: None,
                grants: None,
                agent: None,
                rules: Some(Box::new(edited)),
            })
        }
        RunPrepare::NAME if peer.class == skel_core::policy::Class::Agent => {
            let p: RunPrepareParams = req.params()?;
            if locked() {
                return Ok(Need::Nothing);
            }
            run_need(kh, peer, &cwd()?, p, skel_exe)
        }
        _ => Ok(Need::Nothing),
    }
}

/// The folder `rules.allow` is for: the caller's, or for `skel want
/// approve` the root of the repo at a named folder. Plain absolute paths
/// only (no `..`), and the root is what's shown and saved.
pub(crate) fn allow_folder(
    folder: Option<&str>,
    cwd: impl FnOnce() -> Result<std::path::PathBuf, RpcError>,
) -> Result<std::path::PathBuf, RpcError> {
    use std::path::Component;
    let Some(f) = folder else {
        return cwd();
    };
    let p = Path::new(f);
    if !p.is_absolute()
        || p.components()
            .any(|c| !matches!(c, Component::RootDir | Component::Normal(_)))
    {
        return Err(rpc(
            Code::Invalid,
            "the repo's folder must be a plain absolute path",
        ));
    }
    let repo = crate::rules::find_repo(p)?
        .ok_or_else(|| rpc(Code::NotFound, "no skeletal.kdl in or above that folder"))?;
    Ok(repo.root)
}

/// `rules.allow`'s prompt: each name with the item it would come from.
fn allow_show(peer: &Peer, dir: &Path, found: &[(HomeGrant, String)]) -> Show {
    Show {
        kind: Kind::Approve,
        detail: Some(format!("In {}", folder_text(dir))),
        ..confirm(
            peer,
            "Let this repo use these home values?",
            None,
            found
                .iter()
                .map(|(g, from)| format!("{} from {from}", g.env))
                .collect(),
            vec![choice("deny", "Deny"), primary("allow", "Allow")],
        )
    }
}

/// `hook.allow`'s prompt: each name with the item it would come from.
fn hook_show(peer: &Peer, dir: &Path, found: &[(HomeGrant, String)]) -> Show {
    Show {
        kind: Kind::Approve,
        detail: Some(format!("In {}", folder_text(dir))),
        ..confirm(
            peer,
            "Load these in your shell here?",
            None,
            found
                .iter()
                .map(|(g, from)| format!("{} from {from}", g.env))
                .collect(),
            vec![choice("deny", "Deny"), primary("allow", "Allow")],
        )
    }
}

/// `rules.accept`'s prompt: each change, one per line.
fn accept_show(peer: &Peer, changes: Vec<String>) -> Show {
    let detail = if changes.is_empty() {
        "Only the layout changed".to_owned()
    } else {
        "Changed outside Skeletal".to_owned()
    };
    Show {
        kind: Kind::Approve,
        detail: Some(detail),
        ..confirm(
            peer,
            "Accept these changes to agent rules?",
            None,
            changes,
            vec![choice("cancel", "Cancel"), primary("accept", "Accept")],
        )
    }
}

/// What going from `now` to `edited` changes, as the prompt says it,
/// never shortened: a line too long to show is refused, not cut.
/// `names`: vault names by id. Rules are matched by remote and folder,
/// as they are when applied.
pub(crate) fn rules_changes(
    now: &AgentsFile,
    edited: &AgentsFile,
    names: &std::collections::HashMap<String, String>,
) -> Vec<String> {
    let mut out = Vec::new();
    let mode_text = |m: Option<skel_core::format::Mode>| match m {
        Some(m) => mode_name(m.as_str()),
        None => "the default",
    };
    if now.default_mode != edited.default_mode {
        out.push(format!(
            "Default: {} to {}",
            mode_name(now.default_mode.as_str()),
            mode_name(edited.default_mode.as_str())
        ));
    }
    let vault = |id: &String| {
        names
            .get(id)
            .cloned()
            .unwrap_or_else(|| "a vault that's gone".to_owned())
    };
    for v in &edited.sensitive {
        if !now.sensitive.contains(v) {
            out.push(format!("{} becomes sensitive", vault(v)));
        }
    }
    for v in &now.sensitive {
        if !edited.sensitive.contains(v) {
            out.push(format!("{} is no longer sensitive", vault(v)));
        }
    }
    let key = |r: &RepoRule| (r.remote.clone(), r.path.clone());
    let mut keys: Vec<(String, Option<String>)> = Vec::new();
    for r in now.repos.iter().chain(&edited.repos) {
        if !keys.contains(&key(r)) {
            keys.push(key(r));
        }
    }
    let blank = |remote: &str, path: &Option<String>| RepoRule {
        remote: remote.to_owned(),
        path: path.clone(),
        ..RepoRule::default()
    };
    for (remote, path) in keys {
        let find = |f: &AgentsFile| {
            f.repos
                .iter()
                .find(|r| r.remote == remote && r.path == path)
                .cloned()
                .unwrap_or_else(|| blank(&remote, &path))
        };
        let (a, b) = (find(now), find(edited));
        let label = match &path {
            Some(p) => format!("{} ({remote})", folder_text(Path::new(p))),
            None => remote.clone(),
        };
        let mut line = |what: String| out.push(format!("{label}: {what}"));
        if a.mode != b.mode {
            line(format!("{} to {}", mode_text(a.mode), mode_text(b.mode)));
        }
        let from = |g: &HomeGrant| {
            names
                .get(&g.vault_id)
                .cloned()
                .unwrap_or_else(|| "a vault that's gone".to_owned())
        };
        for g in &b.allow_home {
            if !a.allow_home.contains(g) {
                line(format!("+ {} from {}", g.env, from(g)));
            }
        }
        for g in &a.allow_home {
            if !b.allow_home.contains(g) {
                line(format!("- {} from {}", g.env, from(g)));
            }
        }
        for g in &b.shell {
            if !a.shell.contains(g) {
                line(format!("+ shell {} from {}", g.env, from(g)));
            }
        }
        for g in &a.shell {
            if !b.shell.contains(g) {
                line(format!("- shell {} from {}", g.env, from(g)));
            }
        }
        for p in &b.allow {
            if !a.allow.contains(p) {
                line(format!("+ {}", p.as_str()));
            }
        }
        for p in &a.allow {
            if !b.allow.contains(p) {
                line(format!("- {}", p.as_str()));
            }
        }
        let server = |m: &skel_core::format::McpServer| match m.wants.as_slice() {
            [] => format!("MCP server {}", shell_line(&m.argv)),
            w => format!("MCP server {} with {}", shell_line(&m.argv), w.join(", ")),
        };
        for m in &b.mcp {
            if !a.mcp.contains(m) {
                line(format!("+ {}", server(m)));
            }
        }
        for m in &a.mcp {
            if !b.mcp.contains(m) {
                line(format!("- {}", server(m)));
            }
        }
    }
    // Programs are matched by path and file hash, as they are when
    // applied; the hash is shown short so a changed file reads as another
    // program.
    let mut progs: Vec<(&str, &str)> = Vec::new();
    for p in now.programs.iter().chain(&edited.programs) {
        if !progs.contains(&(p.path.as_str(), p.hash.as_str())) {
            progs.push((&p.path, &p.hash));
        }
    }
    for (path, hash) in progs {
        let gets = |f: &AgentsFile| {
            f.programs
                .iter()
                .find(|p| p.path == path && p.hash == hash)
                .map(|p| p.gets.clone())
                .unwrap_or_default()
        };
        let (a, b) = (gets(now), gets(edited));
        let label = format!(
            "{} ({})",
            folder_text(Path::new(path)),
            hash.get(..8).unwrap_or(hash)
        );
        let item = |g: &skel_core::format::ProgramGet| format!("{}/{}", vault(&g.vault_id), g.item);
        for g in &b {
            if !a.contains(g) {
                out.push(format!("{label}: + get {}", item(g)));
            }
        }
        for g in &a {
            if !b.contains(g) {
                out.push(format!("{label}: - get {}", item(g)));
            }
        }
    }
    out
}

/// An agent's `run.prepare` in `dir`: in Ask mode, only the real skel,
/// and a prompt unless you OK'd this within the hour.
pub(crate) fn run_need(
    kh: &Mutex<Keyholder>,
    peer: &Peer,
    dir: &Path,
    p: RunPrepareParams,
    skel_exe: &str,
) -> Result<Need, RpcError> {
    let refs: Vec<(String, String)> = p.refs.into_iter().map(|r| (r.name, r.path)).collect();
    let state = kh.lock().unwrap_or_else(|e| e.into_inner()).ask_state(
        dir,
        &refs,
        &p.argv,
        peer.session,
        peer.mcp,
    )?;
    if state == AskState::NotAsked {
        return Ok(Need::Nothing);
    }
    // Any program can talk to the socket and name one command, then run
    // another. Only skel runs what it named, so whatever asks, only skel
    // gets values: asking now, or after you said yes.
    if skel_exe.is_empty() || peer.exe != skel_exe {
        return Err(rpc(
            Code::Refused,
            "only `skel run` can ask for values here",
        ));
    }
    let AskState::Needed(asks) = state else {
        return Ok(Need::Nothing);
    };
    let sensitive = if asks.sensitive.is_empty() {
        None
    } else {
        let session = peer
            .session
            .ok_or_else(|| rpc(Code::Refused, "can't tell which agent session this is"))?;
        Some((
            session,
            asks.sensitive.iter().map(|(id, _)| id.clone()).collect(),
        ))
    };
    let command = command_hash(&p.argv, &asks.names);
    Ok(Need::Ask {
        show: Box::new(run_show(peer, dir, &p.argv, &asks)),
        remember: None,
        grants: None,
        agent: Some(Box::new(AgentOk {
            dir: dir.to_path_buf(),
            command,
            mcp: asks.mcp.then(|| (p.argv.clone(), asks.names.clone())),
            sensitive,
        })),
        rules: None,
    })
}

/// An agent's run prompt: the command, verbatim, the names it would get,
/// and any sensitive vault they come from.
pub(crate) fn run_show(peer: &Peer, dir: &Path, argv: &[String], asks: &Asks) -> Show {
    let who = cut(peer.agent.as_deref().unwrap_or("An agent"), 80);
    let (title, choices) = if asks.command {
        (
            format!("{who} wants to run this"),
            vec![
                choice("deny", "Deny"),
                choice("once", "Once"),
                primary("hour", "For 1 hour"),
            ],
        )
    } else if asks.mcp {
        (
            format!("{who} wants to start this MCP server"),
            vec![choice("deny", "Deny"), primary("allow", "Allow")],
        )
    } else {
        (
            format!("{who} wants a sensitive vault"),
            vec![choice("deny", "Deny"), primary("allow", "Allow")],
        )
    };
    let vaults: Vec<&str> = asks.sensitive.iter().map(|(_, n)| n.as_str()).collect();
    let uses = match vaults.as_slice() {
        [] => String::new(),
        [one] => format!(". Uses {one}, a sensitive vault"),
        [rest @ .., last] => format!(". Uses {} and {last}, sensitive vaults", rest.join(", ")),
    };
    // The vaults are what this asks about: the folder gives way first.
    let room = skel_proto::prompt::MAX_DETAIL.saturating_sub(uses.len() + 3);
    let detail = format!("In {}{uses}", cut(&folder_text(dir), room.max(16)));
    Show {
        kind: Kind::Approve,
        title,
        detail: Some(cut(&detail, skel_proto::prompt::MAX_DETAIL)),
        command: Some(shell_line(argv)),
        ..confirm(peer, "", None, asks.names.clone(), choices)
    }
}

/// The mode as the prompt shows it. Unknown modes are refused later by
/// `rules.mode` itself; here they only need to be drawable.
fn mode_name(mode: &str) -> &'static str {
    match mode {
        "ask" => "Ask",
        "auto" => "Auto",
        "off" => "Off",
        _ => "an unknown mode",
    }
}

/// Shows `show` and turns anything but a yes into a refusal. The first
/// choice is always the "no"; every other is a yes. Returns the choice.
pub fn ask(prompter: &dyn Prompter, show: Show) -> Result<String, RpcError> {
    let no = show
        .choices
        .first()
        .map(|c| c.id.clone())
        .unwrap_or_default();
    match prompter.ask(show) {
        Ok(c) if c != no => Ok(c),
        Ok(_) | Err(NoAnswer::Dismissed) => Err(rpc(Code::Refused, "not approved")),
        Err(NoAnswer::Unavailable(why)) => Err(rpc(
            Code::Refused,
            format!("this needs your OK in Skeletal's own window, which couldn't open ({why})"),
        )
        .fix("run it again from your desktop session; `skeletald` started in a terminal shows the window's errors")),
        Err(NoAnswer::Invalid(why)) => Err(rpc(
            Code::Invalid,
            format!("can't show that in a prompt: {why}"),
        )),
        Err(e @ NoAnswer::Mismatch(_)) => {
            eprintln!("skeletald: {e}");
            Err(rpc(Code::Refused, "not approved"))
        }
    }
}

/// "Accept these changes" for one vault item: what changed, by name.
pub fn accept_item_show(peer: &Peer, path: &str, changes: Vec<String>) -> Show {
    Show {
        kind: Kind::Approve,
        detail: Some("Changed outside Skeletal. Skeletal will trust it as the file has it.".into()),
        ..confirm(
            peer,
            &format!("Accept these changes to {path}?"),
            None,
            changes,
            vec![choice("cancel", "Cancel"), primary("accept", "Accept")],
        )
    }
}

/// Renaming from the editor (E4, V3: the lsp class writes only after a
/// gesture). `refs` names the items whose refs follow.
pub fn rename_show(peer: &Peer, from: &str, to: &str, refs: Vec<String>) -> Show {
    confirm(
        peer,
        &cut(
            &format!("Rename {from} to {to}?"),
            skel_proto::prompt::MAX_TITLE,
        ),
        Some(if refs.is_empty() {
            "Its values are sealed again under the new name.".into()
        } else {
            "Its values are sealed again under the new name, and these refs follow:".into()
        }),
        refs,
        vec![choice("cancel", "Cancel"), primary("rename", "Rename")],
    )
}

/// The editor's "Set value…": skeletald's own hidden entry for one field
/// (SPEC-005, V3). The value never passes through the editor.
pub fn entry_show(peer: &Peer, path: &str, replacing: bool) -> Show {
    Show {
        version: 0,
        id: String::new(),
        kind: Kind::Entry,
        title: cut(
            &if replacing {
                format!("New value for {path}")
            } else {
                format!("Value for {path}")
            },
            skel_proto::prompt::MAX_TITLE,
        ),
        detail: None,
        command: None,
        names: Vec::new(),
        from: from(peer),
        choices: vec![choice("cancel", "Cancel"), primary("save", "Save")],
    }
}

/// The editor's "Generate now" on a field that already holds a value:
/// replacing it takes an OK (E3).
pub fn replace_show(peer: &Peer, path: &str) -> Show {
    confirm(
        peer,
        &cut(
            &format!("Replace the value of {path}?"),
            skel_proto::prompt::MAX_TITLE,
        ),
        Some("The old value stays in its history.".into()),
        Vec::new(),
        vec![choice("cancel", "Cancel"), primary("replace", "Replace")],
    )
}

/// Asks for a value. `Ok(None)` when you cancelled or closed the window;
/// an error when it couldn't ask (no window, a bad answer).
pub fn ask_value(
    prompter: &dyn Prompter,
    show: Show,
) -> Result<Option<zeroize::Zeroizing<Vec<u8>>>, RpcError> {
    match prompter.ask_value(show) {
        Ok(Some(v)) if !v.is_empty() => Ok(Some(v)),
        Ok(_) | Err(NoAnswer::Dismissed) => Ok(None),
        Err(e) => Err(not_asked(e)),
    }
}

/// Asks a yes or no. `Ok(true)` only for the `yes` choice; `Ok(false)` for
/// anything else or a closed window; an error when it couldn't ask.
pub fn ask_yes(prompter: &dyn Prompter, show: Show, yes: &str) -> Result<bool, RpcError> {
    match prompter.ask(show) {
        Ok(c) => Ok(c == yes),
        Err(NoAnswer::Dismissed) => Ok(false),
        Err(e) => Err(not_asked(e)),
    }
}

/// A prompt that never got an answer from you.
fn not_asked(e: NoAnswer) -> RpcError {
    match e {
        NoAnswer::Invalid(why) => rpc(Code::Invalid, format!("can't show that in a prompt: {why}")),
        NoAnswer::Mismatch(_) => {
            eprintln!("skeletald: {e}");
            rpc(Code::Refused, "the prompt's answer didn't match")
        }
        NoAnswer::Unavailable(why) => rpc(
            Code::Refused,
            format!("Skeletal's own window couldn't open ({why})"),
        )
        .fix("run it again from your desktop session"),
        NoAnswer::Dismissed => rpc(Code::Refused, "not approved"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::home::Home;
    use crate::keyholder::Config;
    use skel_chip::Argon2Params;

    /// Every prompt this module builds is one the window will draw, even
    /// with the longest names it may carry.
    #[test]
    fn every_prompt_is_drawable() {
        let dir = std::env::temp_dir().join(format!("skel-gesture-{}", std::process::id()));
        let kh = Mutex::new(Keyholder::new(Config {
            home: Home::new(&dir),
            argon2: Argon2Params::INSECURE_TEST,
        }));
        kh.lock()
            .unwrap()
            .init("personal", b"correct horse")
            .unwrap();
        let (a, _b) = std::os::unix::net::UnixStream::pair().unwrap();
        let mut peer = crate::peer::inspect(&a, "", &Default::default()).unwrap();
        let long = format!("personal/{}", "x".repeat(100));
        let req = |m: &str, p: serde_json::Value| Request::new(1, m, &p, 0);
        let path = serde_json::json!({ "path": long });
        let requests = [
            req(
                ItemGet::NAME,
                serde_json::json!({ "path": long, "to": "screen" }),
            ),
            req(
                ItemGet::NAME,
                serde_json::json!({ "path": long, "to": "clipboard" }),
            ),
            req(ItemGet::NAME, path.clone()),
            req(ItemDelete::NAME, path.clone()),
            req(ItemPurge::NAME, path),
            req(
                BackupRestore::NAME,
                serde_json::json!({ "vault": "personal", "day": "2026-12-08" }),
            ),
            req(RulesMode::NAME, serde_json::json!({ "mode": "auto" })),
            req(
                VaultSensitive::NAME,
                serde_json::json!({ "vault": "personal", "on": true }),
            ),
            req(
                VaultSensitive::NAME,
                serde_json::json!({ "vault": "personal", "on": false }),
            ),
            req(
                RulesMode::NAME,
                serde_json::json!({ "mode": "off", "default": true }),
            ),
        ];
        // A parent with a very long command line still fits.
        peer.parent = Some(format!("bash {}", "y".repeat(300)));
        for r in &requests {
            let Need::Ask { mut show, .. } = need(&kh, &peer, r, "").unwrap() else {
                panic!("{} should ask", r.method);
            };
            show.version = skel_proto::prompt::VERSION;
            show.id = "x".into();
            assert_eq!(show.check(), Ok(()), "{}", r.method);
        }
        // A parent we can't read: no "Until locked", nothing remembered.
        let mut hidden = crate::peer::inspect(&a, "", &Default::default()).unwrap();
        hidden.parent = None;
        hidden.parent_exe = None;
        hidden.parent_argv = None;
        let pipe = req(ItemGet::NAME, serde_json::json!({ "path": "personal/x" }));
        let Need::Ask { show, remember, .. } = need(&kh, &hidden, &pipe, "").unwrap() else {
            panic!("a pipe outside a repo asks");
        };
        assert_eq!(remember, None);
        assert!(show.choices.iter().all(|c| c.id != "lock"));
        // A parent running a script file: "Always", for that file.
        let script = dir.join("deploy.sh");
        std::fs::write(&script, "sleep 30; true\n").unwrap();
        let (sh, kid) = crate::peer::script_parent(&dir, "deploy.sh");
        let mut named = crate::peer::inspect(&a, "", &Default::default()).unwrap();
        named.pid = kid;
        named.parent = Some("sh deploy.sh".into());
        named.parent_pid = Some(sh.id() as i32);
        named.parent_exe = Some(
            std::fs::read_link(format!("/proc/{}/exe", sh.id()))
                .unwrap()
                .display()
                .to_string(),
        );
        named.parent_argv = Some(vec!["sh".into(), "deploy.sh".into()]);
        let Need::Ask { show, remember, .. } = need(&kh, &named, &pipe, "").unwrap() else {
            panic!("asks");
        };
        let Some(Remember::Always(prog, item)) = remember else {
            panic!("{remember:?}");
        };
        assert_eq!(prog.path, script.canonicalize().unwrap().to_str().unwrap());
        assert_eq!(item, "personal/x");
        assert_eq!(show.choices.last().unwrap().id, "always");
        assert!(show.detail.as_deref().unwrap().contains("deploy.sh"));
        let mut s = show.clone();
        s.version = skel_proto::prompt::VERSION;
        s.id = "x".into();
        assert_eq!(s.check(), Ok(()), "always");
        // Not while home rules have edits waiting: "Until locked" then.
        let rules = kh.lock().unwrap().home().root().join("agents.skel.kdl");
        std::fs::write(&rules, "agents format=1\n\ndefault mode=\"off\"\n").unwrap();
        let Need::Ask { remember, .. } = need(&kh, &named, &pipe, "").unwrap() else {
            panic!("asks");
        };
        assert!(
            matches!(remember, Some(Remember::UntilLocked(_))),
            "{remember:?}"
        );
        std::fs::remove_file(&rules).unwrap();
        let mut sh = sh;
        let _ = sh.kill();
        let _ = sh.wait();
        let found: Vec<_> = (0..skel_proto::prompt::MAX_NAMES)
            .map(|i| {
                let g = HomeGrant {
                    env: format!("{}_{i}", "K".repeat(40)),
                    vault_id: "v".into(),
                };
                (g, format!("personal/{}", "x".repeat(60)))
            })
            .collect();
        let mut show = allow_show(&peer, Path::new("/tmp"), &found);
        show.version = skel_proto::prompt::VERSION;
        show.id = "x".into();
        assert_eq!(show.check(), Ok(()), "rules.allow");
        assert!(show.names[0].ends_with(&found[0].1), "says which vault");
        let mut agent = crate::peer::inspect(&a, "", &Default::default()).unwrap();
        agent.agent = Some("claude".repeat(30));
        let argv: Vec<String> = ["npm", "run", "it's \"odd\"", "a\nb"]
            .map(String::from)
            .to_vec();
        let mut show = run_show(
            &agent,
            Path::new("/tmp"),
            &argv,
            &Asks {
                names: vec!["OPENAI_API_KEY".into()],
                command: true,
                mcp: false,
                sensitive: vec![("v".into(), "x".repeat(60)); 3],
            },
        );
        show.version = skel_proto::prompt::VERSION;
        show.id = "x".into();
        assert_eq!(show.check(), Ok(()), "run.prepare");
        assert!(show.detail.as_deref().unwrap().contains("sensitive vaults"));
        for (mcp, title) in [(true, "MCP server"), (false, "sensitive vault")] {
            let asks = Asks {
                names: vec![],
                command: false,
                mcp,
                sensitive: vec![("v".into(), "prod".into())],
            };
            let mut show = run_show(&agent, Path::new("/tmp"), &argv, &asks);
            show.version = skel_proto::prompt::VERSION;
            show.id = "x".into();
            assert_eq!(show.check(), Ok(()), "{title}");
            assert!(show.title.contains(title), "{}", show.title);
            assert_eq!(show.choices.len(), 2, "no hour outside Ask mode");
            assert!(
                show.detail
                    .as_deref()
                    .unwrap()
                    .ends_with("Uses prod, a sensitive vault")
            );
        }
        assert_eq!(
            show.command.as_deref(),
            Some("npm run 'it'\\''s \"odd\"' 'a\nb'")
        );
        // Nothing else asks; nothing asks while locked.
        assert_eq!(
            need(&kh, &peer, &req(Status::NAME, serde_json::json!({})), "").unwrap(),
            Need::Nothing
        );
        // No edits to accept: nothing to show.
        let e = need(
            &kh,
            &peer,
            &req(RulesAccept::NAME, serde_json::json!({})),
            "",
        )
        .unwrap_err();
        assert_eq!(e.kind(), Some(Code::NotFound));
        // The most changes one prompt takes, each as long as it gets, draw.
        let long = (0..skel_proto::prompt::MAX_NAMES)
            .map(|i| {
                format!(
                    "/home/x/{}/{i} (github.com/{}): + {}_{i} from personal",
                    "d".repeat(90),
                    "o".repeat(60),
                    "K".repeat(60)
                )
            })
            .map(|l| l[..skel_proto::prompt::MAX_NAME].to_owned())
            .collect();
        let mut show = accept_show(&peer, long);
        show.version = skel_proto::prompt::VERSION;
        show.id = "x".into();
        assert_eq!(show.check(), Ok(()), "rules.accept");
        kh.lock().unwrap().lock();
        for r in requests
            .iter()
            .chain([&req(RulesAccept::NAME, serde_json::json!({}))])
        {
            let e = need(&kh, &peer, r, "").unwrap_err();
            assert_eq!(e.kind(), Some(Code::Locked), "{}", r.method);
        }
        let _ = std::fs::remove_dir_all(dir);
    }
}

#[cfg(test)]
mod command_tests {
    use super::*;

    #[test]
    fn rule_changes_read_plainly() {
        use skel_core::format::{FORMAT, Mode, Pattern};
        let rule = |mode, grants: &[&str], allow: &[&str]| RepoRule {
            remote: "github.com/oz/demo".into(),
            path: Some("/srv/demo".into()),
            mode,
            allow: allow.iter().map(|p| Pattern::parse(p).unwrap()).collect(),
            allow_home: grants
                .iter()
                .map(|g| HomeGrant {
                    env: g.to_string(),
                    vault_id: "vlt_1".into(),
                })
                .collect(),
            mcp: vec![],
            shell: vec![],
        };
        let file = |default, repos| AgentsFile {
            format: FORMAT,
            default_mode: default,
            sensitive: vec![],
            repos,
            programs: vec![],
        };
        let names = [("vlt_1".to_owned(), "personal".to_owned())].into();
        let now = file(Mode::Ask, vec![rule(Some(Mode::Off), &["A", "B"], &[])]);
        let edited = file(Mode::Auto, vec![rule(None, &["B", "C"], &["dev/*"])]);
        assert_eq!(
            rules_changes(&now, &edited, &names),
            [
                "Default: Ask to Auto",
                "/srv/demo (github.com/oz/demo): Off to the default",
                "/srv/demo (github.com/oz/demo): + C from personal",
                "/srv/demo (github.com/oz/demo): - A from personal",
                "/srv/demo (github.com/oz/demo): + dev/*",
            ]
        );
        // Sensitive flags and MCP servers read plainly too.
        let mut more = now.clone();
        more.sensitive.push("vlt_1".into());
        more.repos[0].mcp.push(skel_core::format::McpServer::new(
            &["npx".into(), "-y".into(), "@x/s".into()],
            &["B".into(), "A".into()],
        ));
        assert_eq!(
            rules_changes(&now, &more, &names),
            [
                "personal becomes sensitive",
                "/srv/demo (github.com/oz/demo): + MCP server npx -y @x/s with A, B",
            ]
        );
        assert_eq!(
            rules_changes(&more, &now, &names)[0],
            "personal is no longer sensitive"
        );
        // A rule for the same remote in another folder is another rule.
        let mut moved = now.clone();
        moved.repos[0].path = Some("/tmp/demo".into());
        let c = rules_changes(&now, &moved, &names);
        assert_eq!(c.len(), 6, "{c:?}");
        assert!(rules_changes(&now, &now, &names).is_empty());
        // Programs: by path and file hash.
        let get = |item: &str| skel_core::format::ProgramGet {
            item: item.into(),
            vault_id: "vlt_1".into(),
        };
        let prog = |hash: &str, gets| skel_core::format::ProgramRule {
            path: "/srv/bin/deploy.sh".into(),
            hash: hash.repeat(32),
            gets,
        };
        let mut p1 = now.clone();
        p1.programs.push(prog("ab", vec![get("openai")]));
        let mut p2 = now.clone();
        p2.programs.push(prog("cd", vec![get("openai"), get("db")]));
        assert_eq!(
            rules_changes(&p1, &p2, &names),
            [
                "/srv/bin/deploy.sh (abababab): - get personal/openai",
                "/srv/bin/deploy.sh (cdcdcdcd): + get personal/openai",
                "/srv/bin/deploy.sh (cdcdcdcd): + get personal/db",
            ]
        );
    }

    fn v(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn a_command_hash_is_the_exact_argv() {
        let h = |a: &[&str]| command_hash(&v(a), &[]);
        assert_eq!(h(&["npm", "test"]), h(&["npm", "test"]));
        assert_ne!(h(&["npm", "test"]), h(&["npm", "test", ""]));
        assert_ne!(h(&["npm", "test"]), h(&["npmtest"]));
        assert_ne!(h(&["a b"]), h(&["a", "b"]));
        assert_ne!(h(&["bash", "-c", "x"]), h(&["bash", "-c", "y"]));
        // The names shown are part of it, in any order.
        let n = |a: &[&str]| command_hash(&v(&["npm", "test"]), &v(a));
        assert_eq!(n(&["A", "B"]), n(&["B", "A"]));
        assert_ne!(n(&["A"]), n(&["A", "B"]));
        assert_ne!(n(&[]), h(&["npm", "test", ""]));
    }

    #[test]
    fn the_command_reads_as_typed() {
        assert_eq!(
            shell_line(&v(&["cargo", "test", "-p", "x"])),
            "cargo test -p x"
        );
        assert_eq!(shell_line(&v(&["echo", "a b", ""])), "echo 'a b' ''");
        assert_eq!(
            shell_line(&v(&["sh", "-c", "rm $X; ls"])),
            "sh -c 'rm $X; ls'"
        );
        assert_eq!(shell_line(&v(&["it's"])), "'it'\\''s'");
    }
}
