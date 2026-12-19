//! The shell hook (SPEC-004 CLI-4): `skel hook <shell>` prints a fixed
//! snippet for your rc file, and the snippet runs `skel __hook-env` at
//! each prompt.
//!
//! C1: the snippet is compiled in and holds nothing from a repo or a
//! vault, so `eval "$(skel hook bash)"` only ever runs our own code.
//! `__hook-env` writes NUL-separated records the snippet reads with the
//! shell's own `read` and sets with `export`: names and values are never
//! parsed as shell code.
//!
//! Its output is empty when nothing changed. Otherwise it is the whole
//! new state: `digest\0note\0` then `NAME\0value\0` for each value, and
//! the snippet unloads what it loaded before (putting back any value it
//! replaced), then loads these.

#![allow(clippy::print_stdout)]

use std::io::Write;
use std::path::Path;

use skel_proto::methods::*;
use skel_proto::secret;
use zeroize::Zeroizing;

use crate::exit;
use crate::service::{Fail, Result, call, connect};

const BASH: &str = include_str!("hook/bash.sh");
const ZSH: &str = include_str!("hook/zsh.sh");
const FISH: &str = include_str!("hook/fish.fish");

/// `skel hook <shell>`.
pub fn snippet(shell: &str) -> Result<()> {
    let text = match shell {
        "bash" => BASH,
        "zsh" => ZSH,
        "fish" => FISH,
        _ => {
            return Err(Fail::usage(format!(
                "no hook for {shell} yet; there's bash, zsh and fish"
            )));
        }
    };
    print!("{text}");
    Ok(())
}

/// Variables a shell reads for itself: its prompt, history, start-up,
/// function and module paths, and what it keeps up to date. The hook
/// never sets these, on top of the loader variables `skel run` never sets
/// (W6). Checked upper-cased.
pub fn shell_uses(name: &str) -> bool {
    const PREFIXES: &[&str] = &["BASH", "ZSH", "ZLE_", "FISH_", "PROMPT", "RPROMPT", "COMP_"];
    const NAMES: &[&str] = &[
        "PS0",
        "PS1",
        "PS2",
        "PS3",
        "PS4",
        "PSVAR",
        "RPS1",
        "RPS2",
        "SPROMPT",
        "HISTFILE",
        "HISTSIZE",
        "HISTFILESIZE",
        "HISTCONTROL",
        "HISTIGNORE",
        "HISTTIMEFORMAT",
        "HISTCMD",
        "HISTCHARS",
        "SAVEHIST",
        "EPOCHSECONDS",
        "EPOCHREALTIME",
        "FPATH",
        "MODULE_PATH",
        "MAIL",
        "MAILPATH",
        "MAILCHECK",
        "NULLCMD",
        "READNULLCMD",
        "TMOUT",
        "POSTEDIT",
        "WORDCHARS",
        "KEYTIMEOUT",
        "FUNCNEST",
        "GLOBIGNORE",
        "EXECIGNORE",
        "FIGNORE",
        "INPUTRC",
        "TIMEFORMAT",
        "TIMEFMT",
        "REPORTTIME",
        "OPTERR",
        "OPTIND",
        "OPTARG",
        "POSIXLY_CORRECT",
        "SHLVL",
        "PWD",
        "OLDPWD",
        "LINENO",
        "RANDOM",
        "SRANDOM",
        "SECONDS",
        "UID",
        "EUID",
        "PPID",
        "GROUPS",
        "HOSTNAME",
        "HOSTTYPE",
        "MACHTYPE",
        "OSTYPE",
        "COLUMNS",
        "LINES",
        "TERM",
        "USER",
        "LOGNAME",
        "CMD_DURATION",
        "CDPATH",
        "MANPATH",
    ];
    let upper = name.to_ascii_uppercase();
    PREFIXES.iter().any(|p| upper.starts_with(p)) || NAMES.contains(&upper.as_str())
}

/// The names the hook sets: `[A-Z_][A-Z0-9_]*` (C1), not a loader
/// variable, not one the shell uses itself.
pub fn loadable(name: &str) -> bool {
    let mut b = name.bytes();
    matches!(b.next(), Some(c) if c.is_ascii_uppercase() || c == b'_')
        && b.all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == b'_')
        && !skel_core::format::is_loader_env(name)
        && !shell_uses(name)
}

/// What one prompt should end up with.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct State {
    pub digest: String,
    pub note: String,
    /// Values are wiped when dropped.
    pub pairs: Vec<(String, Zeroizing<String>)>,
}

impl State {
    /// The records the snippet reads.
    pub fn encode(&self) -> Zeroizing<Vec<u8>> {
        let parts = [self.digest.as_str(), self.note.as_str()]
            .into_iter()
            .chain(
                self.pairs
                    .iter()
                    .flat_map(|(n, v)| [n.as_str(), v.as_str()]),
            );
        // Sized up front, so no value is left behind in a reallocation.
        let len = parts.clone().map(|p| p.len() + 1).sum();
        let mut out = Zeroizing::new(Vec::with_capacity(len));
        for p in parts {
            out.extend_from_slice(p.as_bytes());
            out.push(0);
        }
        out
    }
}

/// Is there a `skeletal.kdl` here or above?
fn in_repo(cwd: &Path) -> bool {
    cwd.ancestors().any(|d| d.join("skeletal.kdl").is_file())
}

/// `skel __hook-env --have DIGEST`: prints nothing when nothing changed,
/// else the new state. Never fails loudly: a problem is a note, shown
/// once, and nothing loaded.
pub fn env(have: &str) -> u8 {
    let state = match resolve(have) {
        Ok(Some(s)) => s,
        Ok(None) => return exit::OK,
        Err(f) => {
            let digest = format!("err:{}:{}", f.id, f.message);
            if digest == have {
                return exit::OK;
            }
            State {
                digest,
                note: match &f.fix {
                    Some(fix) => format!("{} ({fix})", f.message),
                    None => f.message.clone(),
                },
                pairs: vec![],
            }
        }
    };
    let mut out = std::io::stdout().lock();
    let _ = out.write_all(&state.encode());
    let _ = out.flush();
    exit::OK
}

fn resolve(have: &str) -> Result<Option<State>> {
    // Not in a repo: nothing to ask skeletald, only something to unload.
    let cwd = std::env::current_dir().ok();
    if !cwd.as_deref().is_some_and(in_repo) {
        return Ok((!have.is_empty()).then(State::default));
    }
    let mut c = connect()?;
    let (r, got) = call::<EnvResolve>(
        &mut c,
        &EnvResolveParams {
            have: have.to_owned(),
        },
        &[],
    )?;
    if r.digest == have {
        return Ok(None);
    }
    let raw = match (r.values, got.into_iter().next()) {
        (Some(_), Some(v)) => v,
        (Some(_), None) => {
            return Err(Fail::new(
                "SKEL-E411",
                exit::SERVICE,
                "skeletald promised values but sent none",
            ));
        }
        (None, _) => Zeroizing::new(Vec::new()),
    };
    let decoded = if raw.is_empty() {
        vec![]
    } else {
        secret::decode_pairs(&raw).ok_or_else(|| {
            Fail::new(
                "SKEL-E411",
                exit::SERVICE,
                "skeletald sent values skel can't read",
            )
        })?
    };
    drop(raw);
    let mut pairs = Vec::new();
    let mut skipped = Vec::new();
    for (n, v) in decoded {
        match std::str::from_utf8(&v) {
            Ok(text) if loadable(&n) => pairs.push((n, Zeroizing::new(text.to_owned()))),
            _ => skipped.push(n),
        }
    }
    let note = note(&r, &skipped);
    Ok(Some(State {
        digest: r.digest,
        note,
        pairs,
    }))
}

/// One line on what didn't load, and what to do about it.
fn note(r: &EnvResolveResult, skipped: &[String]) -> String {
    let mut parts = Vec::new();
    if r.locked {
        parts.push("Skeletal is locked, so nothing here is loaded".to_owned());
    }
    if !r.waiting.is_empty() {
        parts.push(format!(
            "{} not loaded yet: `skel allow` to load",
            r.waiting.join(", ")
        ));
    }
    if !r.sensitive.is_empty() {
        parts.push(format!(
            "{} from a sensitive vault: use `skel run`",
            r.sensitive.join(", ")
        ));
    }
    if !r.unreadable.is_empty() {
        parts.push(format!(
            "{} couldn't be read: check `skel ls`, or `skel deny`",
            r.unreadable.join(", ")
        ));
    }
    if !skipped.is_empty() {
        parts.push(format!(
            "{} can't be set by the shell hook: use `skel run`",
            skipped.join(", ")
        ));
    }
    parts.join("; ")
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn names_the_hook_sets() {
        for ok in [
            "OPENAI_API_KEY",
            "_X",
            "A1",
            "STRIPE_KEY",
            "PSQL_PASSWORD",
            "HISTORIAN_TOKEN",
            "EPOCH_API_KEY",
        ] {
            assert!(loadable(ok), "{ok}");
        }
        for bad in [
            "openai",
            "Path",
            "1A",
            "",
            "A-B",
            "PATH",
            "LD_PRELOAD",
            "PS1",
            "PROMPT_COMMAND",
            "BASH_ENV",
            "FPATH",
            "NULLCMD",
            "FISH_FUNCTION_PATH",
            "HISTFILE",
            "PWD",
            "A B",
            "A=B",
        ] {
            assert!(!loadable(bad), "{bad}");
        }
    }

    #[test]
    fn records() {
        let s = State {
            digest: "d".into(),
            note: String::new(),
            pairs: vec![
                ("A".into(), Zeroizing::new("x\ny".into())),
                ("B".into(), Zeroizing::new(String::new())),
            ],
        };
        assert_eq!(&s.encode()[..], b"d\0\0A\0x\ny\0B\0\0");
    }

    #[test]
    fn notes_say_what_to_do() {
        let r = EnvResolveResult {
            waiting: vec!["A".into(), "B".into()],
            sensitive: vec!["C".into()],
            unreadable: vec!["D".into()],
            ..EnvResolveResult::default()
        };
        assert_eq!(
            note(&r, &["path".into()]),
            "A, B not loaded yet: `skel allow` to load; C from a sensitive vault: use `skel run`; D couldn't be read: check `skel ls`, or `skel deny`; path can't be set by the shell hook: use `skel run`"
        );
    }
}
