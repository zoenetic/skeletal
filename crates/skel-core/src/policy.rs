//! Who is calling (ADR-003 Q6, SPEC-003 section 3), decided from facts the
//! key holder reads about the caller's process and its ancestors, never from
//! what the client says.
//!
//! M1 knows three classes. `Agent` wins over everything (V8): if any
//! ancestor is a known coding agent, or carries an agent marker in its
//! environment, the caller is an agent. Markers can only make a caller an
//! agent, never less of one. `Terminal` is the installed `skel` binary.
//! Everything else is `Other`.
//!
//! Known limit (documented, T7): an agent that launches a process outside
//! its own tree (e.g. through a systemd user unit) and strips its markers
//! isn't seen as an agent. The sandbox in M2 closes that.

/// What the key holder read about one process.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Proc {
    /// `/proc/<pid>/exe`.
    pub exe: String,
    /// The first few `cmdline` arguments.
    pub args: Vec<String>,
    /// The environment had an agent marker (see [`AGENT_ENV`]).
    pub agent_env: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    Terminal,
    Agent,
    Other,
}

/// Agent programs by executable or script name.
pub const AGENT_NAMES: &[&str] = &[
    "claude",
    "codex",
    "aider",
    "gemini",
    "goose",
    "opencode",
    "cursor-agent",
    "amp",
    "crush",
    "qwen",
    "copilot",
];

/// Path fragments of agents that run under node or python.
pub const AGENT_PATHS: &[&str] = &[
    "@anthropic-ai/claude-code",
    "@openai/codex",
    "@google/gemini-cli",
    "@sourcegraph/amp",
    "opencode-ai",
    "aider-chat",
];

/// Environment variables agents set for their children, plus our own
/// `SKELETAL_AGENT` for marking any program as an agent.
pub const AGENT_ENV: &[&str] = &[
    "CLAUDECODE",
    "CLAUDE_CODE_ENTRYPOINT",
    "CODEX_SANDBOX",
    "GEMINI_CLI",
    "SKELETAL_AGENT",
];

fn base(path: &str) -> &str {
    let b = path.rsplit('/').next().unwrap_or(path);
    b.split_once('.').map_or(b, |(stem, _)| stem)
}

pub fn is_agent(p: &Proc) -> bool {
    p.agent_env
        || AGENT_NAMES.contains(&base(&p.exe))
        || p.args
            .iter()
            .take(2)
            .any(|a| AGENT_NAMES.contains(&base(a)) || AGENT_PATHS.iter().any(|m| a.contains(m)))
}

/// `caller` is the connecting process, `ancestors` its parents up to init.
pub fn classify(caller: &Proc, ancestors: &[Proc], skel_exe: &str) -> Class {
    if is_agent(caller) || ancestors.iter().any(is_agent) {
        Class::Agent
    } else if caller.exe == skel_exe {
        Class::Terminal
    } else {
        Class::Other
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(exe: &str, args: &[&str]) -> Proc {
        Proc {
            exe: exe.into(),
            args: args.iter().map(|s| (*s).into()).collect(),
            agent_env: false,
        }
    }

    const SKEL: &str = "/usr/bin/skel";

    #[test]
    fn classes() {
        let shell = p("/usr/bin/bash", &["bash"]);
        let skel = p(SKEL, &["skel", "get", "x"]);
        assert_eq!(
            classify(&skel, std::slice::from_ref(&shell), SKEL),
            Class::Terminal
        );
        assert_eq!(
            classify(
                &p("/usr/bin/python3", &["python3", "x.py"]),
                std::slice::from_ref(&shell),
                SKEL
            ),
            Class::Other
        );

        // Claude Code under node, two levels up.
        let claude = p(
            "/usr/bin/node",
            &[
                "node",
                "/usr/lib/node_modules/@anthropic-ai/claude-code/cli.js",
            ],
        );
        assert_eq!(
            classify(&skel, &[shell.clone(), claude, shell.clone()], SKEL),
            Class::Agent
        );
        // A native agent binary.
        assert_eq!(
            classify(&skel, &[p("/home/oz/.local/bin/claude", &["claude"])], SKEL),
            Class::Agent
        );
        assert_eq!(
            classify(&skel, &[p("/usr/bin/aider", &["aider"])], SKEL),
            Class::Agent
        );
        // The marker in the environment.
        let mut marked = shell.clone();
        marked.agent_env = true;
        assert_eq!(classify(&skel, &[marked], SKEL), Class::Agent);
        // A program merely named like a file doesn't count.
        assert_eq!(
            classify(
                &p("/usr/bin/vim", &["vim", "notes/claude-ideas.md"]),
                &[],
                SKEL
            ),
            Class::Other
        );
    }
}

/// What `skel run` may hand out (R2, Oz 21 Nov). Pure: the key holder
/// gathers the facts, this decides.
pub mod run {
    use super::Class;
    use crate::format::{HomeGrant, Mode};

    /// A value `skel run` would put in the child's environment.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Source {
        /// `want "NAME"` approved for this repo: the home item exported as
        /// NAME in `vault_id`.
        Want { name: String, vault_id: String },
        /// `-e NAME=vault/item#field` from your own terminal.
        Explicit { name: String, path: String },
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Decision {
        Serve {
            sources: Vec<Source>,
            scrub: bool,
        },
        /// The repo wants these and you haven't approved them yet.
        NeedsGrant(Vec<String>),
        Refused(String),
    }

    #[derive(Debug, Clone)]
    pub struct Facts<'a> {
        pub class: Class,
        /// The repo's `want`s (empty outside a repo).
        pub wants: &'a [String],
        /// Approved `allow-home` grants for this repo.
        pub grants: &'a [HomeGrant],
        /// The repo's agent mode from home rules.
        pub mode: Mode,
        /// `-e NAME=path` given on the command line.
        pub explicit: &'a [(String, String)],
    }

    pub fn decide(f: &Facts<'_>) -> Decision {
        let mut sources = Vec::new();
        let mut missing = Vec::new();
        for w in f.wants {
            match f.grants.iter().find(|g| g.env == *w) {
                Some(g) => sources.push(Source::Want {
                    name: w.clone(),
                    vault_id: g.vault_id.clone(),
                }),
                None => missing.push(w.clone()),
            }
        }
        match f.class {
            Class::Terminal => {
                if !missing.is_empty() {
                    return Decision::NeedsGrant(missing);
                }
                for (name, path) in f.explicit {
                    sources.push(Source::Explicit {
                        name: name.clone(),
                        path: path.clone(),
                    });
                }
                Decision::Serve {
                    sources,
                    scrub: false,
                }
            }
            Class::Agent => {
                match f.mode {
                    Mode::Off => Decision::Refused("agent access is off for this repo".into()),
                    // Ask needs a prompt skeletald draws (M2); until then it
                    // refuses rather than handing values out unasked.
                    Mode::Ask => Decision::Refused(
                        "this repo's agent mode is ask, and asking isn't built yet".into(),
                    ),
                    Mode::Auto => {
                        if !f.explicit.is_empty() {
                            return Decision::Refused("agents can't name extra values with -e; add a `want` and approve it".into());
                        }
                        if !missing.is_empty() {
                            // A want can't be granted from an agent session.
                            return Decision::Refused(format!(
                                "not approved for this repo yet: {}",
                                missing.join(", ")
                            ));
                        }
                        Decision::Serve {
                            sources,
                            scrub: true,
                        }
                    }
                }
            }
            Class::Other => Decision::Refused("only the skel command can run things".into()),
        }
    }

    /// `git@github.com:oz/x.git`, `https://github.com/oz/x` and
    /// `ssh://git@github.com/oz/x.git` all become `github.com/oz/x`.
    pub fn normalize_remote(url: &str) -> Option<String> {
        let u = url.trim();
        let rest = if let Some((scheme, rest)) = u.split_once("://") {
            if !matches!(scheme, "https" | "http" | "ssh" | "git") {
                return None;
            }
            let rest = rest.split_once('@').map_or(rest, |(_, r)| r);
            // Drop a port.
            match rest.split_once('/') {
                Some((host, path)) => format!("{}/{path}", host.split(':').next().unwrap_or(host)),
                None => return None,
            }
        } else {
            let rest = u.split_once('@').map_or(u, |(_, r)| r);
            let (host, path) = rest.split_once(':')?;
            format!("{host}/{path}")
        };
        let rest = rest.trim_end_matches('/');
        let rest = rest.strip_suffix(".git").unwrap_or(rest);
        let host_path = rest.to_ascii_lowercase();
        (host_path.contains('/') && !host_path.contains("..")).then_some(host_path)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn grant(env: &str) -> HomeGrant {
            HomeGrant {
                env: env.into(),
                vault_id: "vlt_x".into(),
            }
        }

        #[test]
        fn scope() {
            let wants = vec!["OPENAI_API_KEY".to_owned(), "GH_TOKEN".to_owned()];
            let grants = vec![grant("OPENAI_API_KEY")];
            let explicit = vec![("DB".to_owned(), "personal/db".to_owned())];
            let mut f = Facts {
                class: Class::Terminal,
                wants: &wants,
                grants: &grants,
                mode: Mode::Auto,
                explicit: &explicit,
            };
            assert_eq!(decide(&f), Decision::NeedsGrant(vec!["GH_TOKEN".into()]));
            f.class = Class::Agent;
            assert!(matches!(decide(&f), Decision::Refused(_)));
            let grants = vec![grant("OPENAI_API_KEY"), grant("GH_TOKEN")];
            f.grants = &grants;
            // Agents can't add -e refs.
            assert!(matches!(decide(&f), Decision::Refused(_)));
            f.explicit = &[];
            match decide(&f) {
                Decision::Serve { sources, scrub } => {
                    assert!(scrub);
                    assert_eq!(sources.len(), 2);
                }
                d => panic!("{d:?}"),
            }
            f.mode = Mode::Off;
            assert!(matches!(decide(&f), Decision::Refused(_)));
            f.mode = Mode::Ask;
            assert!(matches!(decide(&f), Decision::Refused(_)));
            f.class = Class::Terminal;
            f.explicit = &explicit;
            match decide(&f) {
                Decision::Serve { sources, scrub } => {
                    assert!(!scrub);
                    assert_eq!(sources.len(), 3);
                }
                d => panic!("{d:?}"),
            }
            f.class = Class::Other;
            assert!(matches!(decide(&f), Decision::Refused(_)));
        }

        #[test]
        fn remotes() {
            for u in [
                "git@github.com:Oz/Skeletal.git",
                "https://github.com/oz/skeletal",
                "ssh://git@github.com:22/oz/skeletal.git",
                "https://github.com/oz/skeletal.git/",
            ] {
                assert_eq!(
                    normalize_remote(u).as_deref(),
                    Some("github.com/oz/skeletal"),
                    "{u}"
                );
            }
            assert_eq!(normalize_remote("file:///tmp/x"), None);
            assert_eq!(normalize_remote("/tmp/x"), None);
        }
    }
}
