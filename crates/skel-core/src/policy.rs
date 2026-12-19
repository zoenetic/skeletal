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
    /// The environment sets the dynamic loader's injection variables
    /// (see [`LOADER_ENV`]): someone else's code may be running in it.
    pub loader_env: bool,
    /// `exe` is installed by root: the file and every folder above it
    /// are root's, and no other user can replace it. Copying a program
    /// to `/tmp` under a trusted name doesn't pass.
    pub root_installed: bool,
}

/// Variables that load other code into a program: the dynamic loader's,
/// and the graphics and toolkit ones a GUI program reads. Best effort: the
/// real guard is that a root-installed compositor started the popup, and
/// it sets none of these (NixOS's cosmic-comp wrapper only adds
/// `XDG_DATA_DIRS` and `PATH`).
pub const LOADER_ENV: &[&str] = &[
    "LD_PRELOAD",
    "LD_AUDIT",
    "LD_LIBRARY_PATH",
    "LD_DEBUG_OUTPUT",
    "GCONV_PATH",
    "GTK_MODULES",
    "VK_ICD_FILENAMES",
    "VK_DRIVER_FILES",
    "VK_ADD_DRIVER_FILES",
    "VK_LAYER_PATH",
    "VK_ADD_LAYER_PATH",
    "VK_INSTANCE_LAYERS",
    "__EGL_VENDOR_LIBRARY_FILENAMES",
    "__EGL_VENDOR_LIBRARY_DIRS",
    "LIBGL_DRIVERS_PATH",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    Terminal,
    Agent,
    /// One of Skeletal's own desktop helpers (the panel applet), started
    /// from its installed path. Sees state and can lock; never values.
    Helper,
    /// The language server (`skel-lsp`), started from its installed path
    /// by an editor. Gets file metadata only, never values (V3).
    Lsp,
    /// Skeletal's search popup, from its installed path, started by the
    /// desktop's own shortcut handler (see [`POPUP_LAUNCHERS`]). Lists
    /// items, copies on Enter, saves one item's existing fields (M3, Q1).
    Popup,
    Other,
}

/// Installed paths of Skeletal's desktop helpers, by role.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Helpers {
    pub applet: Vec<String>,
    pub popup: Vec<String>,
    /// The language server, `skel-lsp`.
    pub lsp: Vec<String>,
}

/// Programs that start the popup when you press its shortcut, by
/// executable's file name, exactly. COSMIC runs shortcut commands itself,
/// through `/bin/sh -c`, which execs the command, so the popup's parent
/// is the compositor. Started any other way (a terminal, a script), the
/// popup is nobody special and gets no values. Nix wraps programs, so
/// the real binary is `.NAME-wrapped`.
pub const POPUP_LAUNCHERS: &[&str] = &["cosmic-comp", ".cosmic-comp-wrapped"];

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

/// An agent, or a child of one (agents mark their children's environment).
pub fn is_agent(p: &Proc) -> bool {
    p.agent_env || is_agent_program(p)
}

/// The agent program itself, by name or script path, not a process that
/// only inherited an agent's environment.
pub fn is_agent_program(p: &Proc) -> bool {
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
    AGENT_NAMES.contains(&base(&p.exe))
        || args
            .iter()
            .enumerate()
            .any(|(i, a)| named(i, a) || (i < script && AGENT_PATHS.iter().any(|m| a.contains(m))))
}

/// `caller` is the connecting process, `ancestors` its parents up to init.
/// `orphaned`: the caller's parent is init or a user service manager.
/// `helpers`: installed paths of Skeletal's desktop helpers and its
/// language server (`skel-lsp`, which gets its own class).
pub fn classify(
    caller: &Proc,
    ancestors: &[Proc],
    skel_exe: &str,
    helpers: &Helpers,
    orphaned: bool,
) -> Class {
    let is = |paths: &[String]| {
        !caller.unreadable && !orphaned && paths.iter().any(|h| !h.is_empty() && *h == caller.exe)
    };
    // The compositor, installed by root: a copy of a shell named
    // `cosmic-comp` in a user's folder doesn't count.
    let launched = ancestors.first().is_some_and(|p| {
        !p.unreadable
            && p.root_installed
            && POPUP_LAUNCHERS.contains(&p.exe.rsplit('/').next().unwrap_or(""))
    });
    if is_agent(caller) || ancestors.iter().any(is_agent) {
        Class::Agent
    } else if !skel_exe.is_empty() && caller.exe == skel_exe && !caller.unreadable && !orphaned {
        Class::Terminal
    } else if is(&helpers.popup) && launched && !caller.loader_env {
        Class::Popup
    } else if is(&helpers.applet) {
        Class::Helper
    } else if is(&helpers.lsp) {
        Class::Lsp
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
            loader_env: false,
            // Fixtures under /tmp or /home stand for files a user made.
            root_installed: !exe.starts_with("/tmp/") && !exe.starts_with("/home/"),
            unreadable: false,
        }
    }

    const SKEL: &str = "/usr/bin/skel";

    #[test]
    fn the_popup_counts_only_when_the_desktop_started_it() {
        let helpers = Helpers {
            applet: vec!["/opt/skel/skel-applet".to_string()],
            popup: vec!["/opt/skel/skel-popup".to_string()],
            lsp: vec![],
        };
        let popup = p("/opt/skel/skel-popup", &["skel-popup"]);
        let comp = p("/usr/bin/cosmic-comp", &["cosmic-comp"]);
        let shell = p("/usr/bin/bash", &["bash"]);
        let c = |me: &Proc, up: &[Proc], orphaned| classify(me, up, SKEL, &helpers, orphaned);
        // Pressed the shortcut: COSMIC's sh execs it, so the parent is the
        // compositor.
        assert_eq!(c(&popup, std::slice::from_ref(&comp), false), Class::Popup);
        // Run from a terminal or a script: nobody special.
        assert_eq!(
            c(&popup, &[shell.clone(), comp.clone()], false),
            Class::Other
        );
        assert_eq!(c(&popup, &[], true), Class::Other);
        // The applet's path doesn't make a popup, or the reverse.
        let applet = p("/opt/skel/skel-applet", &["skel-applet"]);
        assert_eq!(
            c(&applet, std::slice::from_ref(&comp), false),
            Class::Helper
        );
        let fake = p("/tmp/skel-popup", &["skel-popup"]);
        assert_eq!(c(&fake, std::slice::from_ref(&comp), false), Class::Other);
        // A compositor we can't read proves nothing.
        let mut hidden = comp.clone();
        hidden.unreadable = true;
        assert_eq!(c(&popup, &[hidden], false), Class::Other);
        // A shell copied to a user's folder and named like the
        // compositor isn't it, nor is a lookalike name.
        let copy = p("/tmp/cosmic-comp", &["cosmic-comp"]);
        assert_eq!(c(&popup, std::slice::from_ref(&copy), false), Class::Other);
        let near = p("/usr/bin/cosmic-comp.x", &["cosmic-comp.x"]);
        assert_eq!(c(&popup, std::slice::from_ref(&near), false), Class::Other);
        // Nix's wrapped compositor is.
        let nix = p(
            "/nix/store/abc-cosmic-comp/bin/.cosmic-comp-wrapped",
            &["cosmic-comp"],
        );
        assert_eq!(c(&popup, std::slice::from_ref(&nix), false), Class::Popup);
        // A popup with someone's library preloaded runs their code.
        let mut loaded = popup.clone();
        loaded.loader_env = true;
        assert_eq!(c(&loaded, std::slice::from_ref(&comp), false), Class::Other);
        // An agent above it still wins.
        let agent = p("/usr/bin/claude", &["claude"]);
        assert_eq!(c(&popup, &[comp, agent], false), Class::Agent);
    }

    #[test]
    fn helpers_are_known_by_path() {
        let helpers = Helpers {
            applet: vec!["/usr/libexec/skel-applet".to_string()],
            popup: vec![],
            lsp: vec!["/usr/libexec/skel-lsp".to_string()],
        };
        let applet = p("/usr/libexec/skel-applet", &["skel-applet"]);
        let panel = p("/usr/bin/cosmic-panel", &["cosmic-panel"]);
        let c = |me: &Proc, up: &[Proc]| classify(me, up, SKEL, &helpers, false);
        assert_eq!(c(&applet, std::slice::from_ref(&panel)), Class::Helper);
        // The same name elsewhere is nobody special.
        let fake = p("/tmp/skel-applet", &["skel-applet"]);
        assert_eq!(c(&fake, std::slice::from_ref(&panel)), Class::Other);
        // Started by an agent, it's the agent.
        let agent = p("/usr/bin/claude", &["claude"]);
        assert_eq!(c(&applet, std::slice::from_ref(&agent)), Class::Agent);
        // The language server has its own class, from its installed path.
        let lsp = p("/usr/libexec/skel-lsp", &["skel-lsp"]);
        let editor = p("/usr/bin/nvim", &["nvim"]);
        assert_eq!(c(&lsp, std::slice::from_ref(&editor)), Class::Lsp);
        assert_eq!(c(&lsp, std::slice::from_ref(&agent)), Class::Agent);
        let fake = p("/tmp/skel-lsp", &["skel-lsp"]);
        assert_eq!(c(&fake, std::slice::from_ref(&editor)), Class::Other);
        let mut hidden = applet.clone();
        hidden.unreadable = true;
        assert_eq!(c(&hidden, std::slice::from_ref(&panel)), Class::Other);
        // Cut loose from whoever started it (an agent can double-fork),
        // it's nobody special either. The real one is cosmic-panel's child.
        assert_eq!(classify(&applet, &[], SKEL, &helpers, true), Class::Other);
    }

    #[test]
    fn classes() {
        let shell = p("/usr/bin/bash", &["bash"]);
        let skel = p(SKEL, &["skel", "get", "x"]);
        assert_eq!(
            classify(
                &skel,
                std::slice::from_ref(&shell),
                SKEL,
                &Helpers::default(),
                false
            ),
            Class::Terminal
        );
        assert_eq!(
            classify(
                &p("/usr/bin/python3", &["python3", "x.py"]),
                std::slice::from_ref(&shell),
                SKEL,
                &Helpers::default(),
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
            classify(
                &skel,
                &[shell.clone(), claude, shell.clone()],
                SKEL,
                &Helpers::default(),
                false
            ),
            Class::Agent
        );
        // A native agent binary.
        assert_eq!(
            classify(
                &skel,
                &[p("/home/oz/.local/bin/claude", &["claude"])],
                SKEL,
                &Helpers::default(),
                false
            ),
            Class::Agent
        );
        assert_eq!(
            classify(
                &skel,
                &[p("/usr/bin/aider", &["aider"])],
                SKEL,
                &Helpers::default(),
                false
            ),
            Class::Agent
        );
        // The marker in the environment.
        let mut marked = shell.clone();
        marked.agent_env = true;
        assert_eq!(
            classify(&skel, &[marked], SKEL, &Helpers::default(), false),
            Class::Agent
        );
        // A program merely named like a file doesn't count.
        assert_eq!(
            classify(
                &p("/usr/bin/vim", &["vim", "notes/claude-ideas.md"]),
                &[],
                SKEL,
                &Helpers::default(),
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
        assert_eq!(
            classify(&skel, &[], SKEL, &Helpers::default(), true),
            Class::Other
        );
        // Unreadable caller: not a terminal.
        let hidden = Proc {
            unreadable: true,
            ..skel.clone()
        };
        assert_eq!(
            classify(&hidden, up, SKEL, &Helpers::default(), false),
            Class::Other
        );
        // skel not found next to skeletald: nobody is a terminal, and an
        // unreadable exe ("") never matches.
        let blank = p("", &[]);
        assert_eq!(
            classify(&blank, up, "", &Helpers::default(), false),
            Class::Other
        );
        assert_eq!(
            classify(&skel, up, "", &Helpers::default(), false),
            Class::Other
        );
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
        assert_eq!(
            classify(&skel, &[node], SKEL, &Helpers::default(), false),
            Class::Agent
        );
        let py = p("/usr/bin/python3", &["python3", "-u", "-m", "aider"]);
        assert_eq!(
            classify(&skel, &[py], SKEL, &Helpers::default(), false),
            Class::Agent
        );
        // A file argument named like an agent is still just a file.
        let cat = p("/usr/bin/cat", &["cat", "-n", "claude.md"]);
        assert_eq!(
            classify(&skel, &[cat], SKEL, &Helpers::default(), false),
            Class::Terminal
        );
        // Item paths that look like agent packages are data, not a script.
        for args in [
            &["skel", "get", "aider-chat/key"][..],
            &["skel", "set", "work/opencode-ai", "--from-file", "x"],
        ] {
            let me = p(SKEL, args);
            assert_eq!(
                classify(&me, &[], SKEL, &Helpers::default(), false),
                Class::Terminal,
                "{args:?}"
            );
        }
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
        /// Ask mode: would serve, once you OK this command in skeletald's
        /// own window (KH-5).
        NeedsAsk,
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
        /// In Ask mode: you OK'd this command (just now, or within the
        /// hour you allowed).
        pub asked: bool,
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
                if f.mode == Mode::Off {
                    return Decision::Refused("agent access is off for this repo".into());
                }
                if !f.explicit.is_empty() {
                    return Decision::Refused(
                        "agents can't name extra values with -e; add a `want` and approve it"
                            .into(),
                    );
                }
                if !missing.is_empty() {
                    // A want can't be granted from an agent session.
                    return Decision::Refused(format!(
                        "not approved for this repo yet: {}",
                        missing.join(", ")
                    ));
                }
                if f.mode == Mode::Ask && !f.asked {
                    return Decision::NeedsAsk;
                }
                Decision::Serve {
                    sources,
                    scrub: true,
                }
            }
            Class::Helper | Class::Lsp | Class::Popup | Class::Other => {
                Decision::Refused("only the skel command can run things".into())
            }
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
                asked: false,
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
            // Ask: the same checks, then your OK.
            f.mode = Mode::Ask;
            assert_eq!(decide(&f), Decision::NeedsAsk);
            f.asked = true;
            assert!(matches!(decide(&f), Decision::Serve { scrub: true, .. }));
            f.explicit = &explicit;
            assert!(
                matches!(decide(&f), Decision::Refused(_)),
                "no -e, asked or not"
            );
            f.explicit = &[];
            f.mode = Mode::Off;
            assert!(
                matches!(decide(&f), Decision::Refused(_)),
                "off beats asked"
            );
            f.asked = false;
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
