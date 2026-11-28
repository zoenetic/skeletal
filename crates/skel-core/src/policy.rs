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
