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
//! `Terminal` also needs positive evidence: the caller's `/proc` entries
//! were readable, it is the installed `skel` (never an empty path), and it
//! still has a parent other than init or a user service manager (a double
//! fork or `setsid` leaves it orphaned, and that makes it `Other`).
//!
//! Known limit (documented, T7; Oz chose the honest label, security review
//! H4): a same-user agent that deliberately escapes its own process tree
//! and strips its markers (a systemd user unit, or a new session under a
//! fresh pty such as `script`) can still look like a terminal. Detection
//! keeps careless agents out; the sandbox rung is the real wall.

/// What the key holder read about one process.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Proc {
    /// `/proc/<pid>/exe`.
    pub exe: String,
    /// The first few `cmdline` arguments.
    pub args: Vec<String>,
    /// The environment had an agent marker (see [`AGENT_ENV`]).
    pub agent_env: bool,
    /// `exe`, `cmdline` or `environ` couldn't be read (say, the process
    /// made itself non-dumpable). Such a caller is never `Terminal`.
    pub unreadable: bool,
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

/// How many `cmdline` arguments are looked at (interpreter flags can push
/// the agent's script well past `argv[1]`).
pub const MAX_ARGS: usize = 8;

pub fn is_agent(p: &Proc) -> bool {
    let args = &p.args[..p.args.len().min(MAX_ARGS)];
    // Names count as the program (`argv[0]`, `argv[1]`) or a module after
    // `-m`; a later plain argument named `claude.md` is just a file.
    let named = |i: usize, a: &String| {
        (i < 2 || args.get(i.wrapping_sub(1)).is_some_and(|prev| prev == "-m"))
            && AGENT_NAMES.contains(&base(a))
    };
    // Paths count only up to the script: `argv[0]`, interpreter flags, and
    // the first plain argument after them. A later argument is data, so
    // `skel get aider-chat/key` isn't an agent.
    let script = args
        .iter()
        .skip(1)
        .position(|a| !a.starts_with('-'))
        .map_or(args.len(), |i| i + 2);
    p.agent_env
        || AGENT_NAMES.contains(&base(&p.exe))
        || args
            .iter()
            .enumerate()
            .any(|(i, a)| named(i, a) || (i < script && AGENT_PATHS.iter().any(|m| a.contains(m))))
}

/// `caller` is the connecting process, `ancestors` its parents up to init.
/// `orphaned`: the caller's parent is init or a user service manager.
pub fn classify(caller: &Proc, ancestors: &[Proc], skel_exe: &str, orphaned: bool) -> Class {
    if is_agent(caller) || ancestors.iter().any(is_agent) {
        Class::Agent
    } else if !skel_exe.is_empty() && caller.exe == skel_exe && !caller.unreadable && !orphaned {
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
            unreadable: false,
        }
    }

    const SKEL: &str = "/usr/bin/skel";

    #[test]
    fn classes() {
        let shell = p("/usr/bin/bash", &["bash"]);
        let skel = p(SKEL, &["skel", "get", "x"]);
        assert_eq!(
            classify(&skel, std::slice::from_ref(&shell), SKEL, false),
            Class::Terminal
        );
        assert_eq!(
            classify(
                &p("/usr/bin/python3", &["python3", "x.py"]),
                std::slice::from_ref(&shell),
                SKEL,
                false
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
            classify(&skel, &[shell.clone(), claude, shell.clone()], SKEL, false),
            Class::Agent
        );
        // A native agent binary.
        assert_eq!(
            classify(
                &skel,
                &[p("/home/oz/.local/bin/claude", &["claude"])],
                SKEL,
                false
            ),
            Class::Agent
        );
        assert_eq!(
            classify(&skel, &[p("/usr/bin/aider", &["aider"])], SKEL, false),
            Class::Agent
        );
        // The marker in the environment.
        let mut marked = shell.clone();
        marked.agent_env = true;
        assert_eq!(classify(&skel, &[marked], SKEL, false), Class::Agent);
        // A program merely named like a file doesn't count.
        assert_eq!(
            classify(
                &p("/usr/bin/vim", &["vim", "notes/claude-ideas.md"]),
                &[],
                SKEL,
                false
            ),
            Class::Other
        );
    }

    #[test]
    fn terminal_needs_positive_evidence() {
        let shell = p("/usr/bin/bash", &["bash"]);
        let skel = p(SKEL, &["skel", "get", "x"]);
        let up = std::slice::from_ref(&shell);
        // Orphaned (double fork, setsid): not a terminal.
        assert_eq!(classify(&skel, &[], SKEL, true), Class::Other);
        // Unreadable caller: not a terminal.
        let hidden = Proc {
            unreadable: true,
            ..skel.clone()
        };
        assert_eq!(classify(&hidden, up, SKEL, false), Class::Other);
        // skel not found next to skeletald: nobody is a terminal, and an
        // unreadable exe ("") never matches.
        let blank = p("", &[]);
        assert_eq!(classify(&blank, up, "", false), Class::Other);
        assert_eq!(classify(&skel, up, "", false), Class::Other);
    }

    #[test]
    fn agents_behind_interpreter_flags() {
        let skel = p(SKEL, &["skel", "get", "x"]);
        let node = p(
            "/usr/bin/node",
            &[
                "node",
                "--enable-source-maps",
                "--max-old-space-size=4096",
                "/usr/lib/node_modules/@anthropic-ai/claude-code/cli.js",
            ],
        );
        assert_eq!(classify(&skel, &[node], SKEL, false), Class::Agent);
        let py = p("/usr/bin/python3", &["python3", "-u", "-m", "aider"]);
        assert_eq!(classify(&skel, &[py], SKEL, false), Class::Agent);
        // A file argument named like an agent is still just a file.
        let cat = p("/usr/bin/cat", &["cat", "-n", "claude.md"]);
        assert_eq!(classify(&skel, &[cat], SKEL, false), Class::Terminal);
        // Item paths that look like agent packages are data, not a script.
        for args in [
            &["skel", "get", "aider-chat/key"][..],
            &["skel", "set", "work/opencode-ai", "--from-file", "x"],
        ] {
            let me = p(SKEL, args);
            assert_eq!(classify(&me, &[], SKEL, false), Class::Terminal, "{args:?}");
        }
    }
}
