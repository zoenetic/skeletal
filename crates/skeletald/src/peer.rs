//! Who is on the other end of a connection (SPEC-003 sections 1 and 3, T7).
//!
//! The kernel tells us the peer's uid and pid (SO_PEERCRED). We take a
//! pidfd at once, read the process and its ancestors from `/proc`, then
//! check the process's start time again, so a pid that died and was reused
//! halfway through can't borrow another process's class.

use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;

use rustix::process::{PidfdFlags, pidfd_open};
use skel_core::policy::{self, AGENT_ENV, Class, Proc};

#[derive(Debug)]
pub struct Peer {
    pub uid: u32,
    pub pid: i32,
    pub exe: String,
    pub class: Class,
    /// The program that started the caller (`bash deploy.sh`), as
    /// [`skel_core::audit::short_command`] gives it; None if unreadable.
    /// Read once here, while the caller is known to be alive.
    pub parent: Option<String>,
    /// The parent's executable path and its whole (capped) command line,
    /// when readable: what a piped get's "Until locked" is tied to, so
    /// `bash -c 'one thing'` doesn't approve `bash -c 'another'`.
    pub parent_exe: Option<String>,
    pub parent_argv: Option<Vec<String>>,
    /// The parent's pid, when readable: for naming it as a [`Program`].
    pub parent_pid: Option<i32>,
    /// The agent the caller runs under (itself or its nearest agent
    /// ancestor), as a short command, for prompts.
    pub agent: Option<String>,
    /// The agent session the caller belongs to: the outermost agent
    /// process above it, as (pid, start time), so a restarted agent is a
    /// new session. Sensitive vaults ask once per session (R2).
    pub session: Option<(i32, u64)>,
    /// Started straight by the agent program, not through a shell: how
    /// agents start MCP servers from their config (`skel run -- server`).
    pub mcp: bool,
    /// Held for the connection's life (T7).
    _pidfd: Option<OwnedFd>,
}

const MAX_DEPTH: usize = 64;

/// `(ppid, start time)` from `/proc/<pid>/stat`.
fn stat(pid: i32) -> Option<(i32, u64)> {
    let s = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // The command name may hold spaces and parentheses; fields resume
    // after the last ')'.
    let rest = &s[s.rfind(')')? + 2..];
    let f: Vec<&str> = rest.split(' ').collect();
    // rest starts at field 3 (state): ppid is field 4, starttime field 22.
    Some((f.get(1)?.parse().ok()?, f.get(19)?.parse().ok()?))
}

fn read_proc(pid: i32) -> Proc {
    let exe = std::fs::read_link(format!("/proc/{pid}/exe"))
        .map(|p| p.to_string_lossy().into_owned())
        .ok();
    let args = std::fs::read(format!("/proc/{pid}/cmdline")).ok().map(|b| {
        // Each argument ends in a NUL; the last one isn't a separator.
        b.strip_suffix(&[0])
            .unwrap_or(&b)
            .split(|c| *c == 0)
            .take(policy::MAX_ARGS)
            .map(|a| String::from_utf8_lossy(a).into_owned())
            .collect::<Vec<_>>()
    });
    let env = std::fs::read(format!("/proc/{pid}/environ")).ok();
    let agent_env = env.as_ref().is_some_and(|env| {
        env.split(|c| *c == 0).any(|kv| {
            let (k, v) = kv.split_at(kv.iter().position(|c| *c == b'=').unwrap_or(kv.len()));
            v.len() > 1 && AGENT_ENV.iter().any(|a| a.as_bytes() == k)
        })
    });
    let loader_env = env.as_ref().is_some_and(|env| {
        env.split(|c| *c == 0).any(|kv| {
            let (k, v) = kv.split_at(kv.iter().position(|c| *c == b'=').unwrap_or(kv.len()));
            v.len() > 1 && policy::LOADER_ENV.iter().any(|a| a.as_bytes() == k)
        })
    });
    let root_installed = exe
        .as_deref()
        .is_some_and(|path| root_installed(&format!("/proc/{pid}/exe"), path));
    // Ancestors owned by root (sshd, login) are normally unreadable, so
    // this only stops the *caller* from being a terminal.
    let unreadable = exe.is_none() || args.is_none() || env.is_none();
    Proc {
        exe: exe.unwrap_or_default(),
        args: args.unwrap_or_default(),
        agent_env,
        unreadable,
        loader_env,
        root_installed,
    }
}

/// Whether the program a process runs is root's: the running file
/// (`running`, `/proc/<pid>/exe`) and every folder above `path` belong to
/// root, and none lets another user swap entries. A sticky folder only
/// its group may write to (like `/nix/store`) passes; one anybody may
/// write to (like `/tmp`) doesn't, since a hard link to a root program
/// can be put there under any name.
fn root_installed(running: &str, path: &str) -> bool {
    use std::os::unix::fs::MetadataExt;
    let root_only = |m: &std::fs::Metadata, dir: bool| root_only(m.uid(), m.mode(), dir);
    let Ok(file) = std::fs::metadata(running) else {
        return false;
    };
    // Gone or replaced since it started: not what was installed.
    let same =
        std::fs::metadata(path).is_ok_and(|m| m.ino() == file.ino() && m.dev() == file.dev());
    if !same || !root_only(&file, false) {
        return false;
    }
    std::path::Path::new(path)
        .ancestors()
        .skip(1)
        .all(|d| std::fs::symlink_metadata(d).is_ok_and(|m| m.is_dir() && root_only(&m, true)))
}

/// Owned by root, and no one else can change it. A folder only a group
/// can write to passes if it's sticky (`/nix/store` is `1775 root:nixbld`):
/// group members can add files there but not replace root's.
fn root_only(uid: u32, mode: u32, dir: bool) -> bool {
    uid == 0 && (mode & 0o022 == 0 || (dir && mode & 0o1000 != 0 && mode & 0o002 == 0))
}

/// A parent that adopts orphans: init, or a user service manager.
fn adopts_orphans(ppid: i32) -> bool {
    ppid <= 1
        || std::fs::read_link(format!("/proc/{ppid}/exe"))
            .is_ok_and(|p| p.file_name().is_some_and(|n| n == "systemd"))
}

/// The agent session (the outermost agent process, by pid and start
/// time) and whether the caller was started straight by the agent
/// program, as agents start MCP servers. `ids` lines up with `ancestors`.
fn agent_facts(
    caller: &Proc,
    me: (i32, u64),
    ancestors: &[Proc],
    ids: &[Option<(i32, u64)>],
) -> (Option<(i32, u64)>, bool) {
    let top = ancestors
        .iter()
        .zip(ids)
        .rev()
        .find(|(p, _)| policy::is_agent(p));
    let session = match top {
        Some((_, id)) => *id,
        None => policy::is_agent(caller).then_some(me),
    };
    let mcp = session.is_some()
        && !policy::is_agent_program(caller)
        && ancestors.first().is_some_and(policy::is_agent_program);
    (session, mcp)
}

/// Whether this process was started from an agent's session: it, or a
/// process it descends from, looks like an agent ([`policy::is_agent`]).
/// skeletald won't start there: it would keep the agent's environment,
/// such as a `SKELETAL_HOME` the agent chose, and serve your later
/// `skel` calls from it.
pub fn started_by_agent() -> bool {
    under_agent(std::process::id() as i32)
}

/// Whether `pid` or a process it descends from looks like an agent, by the
/// same rules as [`started_by_agent`].
pub fn under_agent(pid: i32) -> bool {
    let my_uid = rustix::process::getuid().as_raw();
    let mut cur = pid;
    for _ in 0..MAX_DEPTH {
        let p = read_proc(cur);
        if p.unreadable {
            // Another user's process (sshd, login, a setuid program) is
            // where the session began: nothing above it is the agent's.
            if matches!(uid_of(cur), Some(u) if u != my_uid) {
                return false;
            }
            // One of ours we can't read made itself non-dumpable (or runs
            // with file capabilities), so its environment and any agent
            // marker in it are hidden.
            let ppid = stat(cur).map(|(pp, _)| pp);
            return hidden_is_agent(&p, ppid);
        }
        if policy::is_agent(&p) {
            return true;
        }
        match stat(cur) {
            Some((ppid, _)) if ppid > 1 => cur = ppid,
            _ => return false,
        }
    }
    false
}

/// For an unreadable process of ours: whether to treat it as an agent.
/// Only the user's service manager (`systemd --user`, whose parent is
/// init, and which some systems make non-dumpable) passes: at the top of
/// your processes, with `--user` on its command line and no agent's name.
/// Anything else hidden part-way up may be an agent that hid itself, so
/// it counts as one: start skeletald from that service manager instead.
/// Known gap: an agent that daemonises to init, goes non-dumpable and
/// passes `--user` in its own argv passes too (a label, not a wall: D21).
fn hidden_is_agent(p: &Proc, ppid: Option<i32>) -> bool {
    p.args.is_empty()
        || policy::is_agent_program(p)
        || ppid != Some(1)
        || !p.args.iter().any(|a| a == "--user")
}

/// The real uid of `pid`, from `/proc/<pid>/status`, which anyone may
/// read (the folder's owner turns to root for a non-dumpable process).
fn uid_of(pid: i32) -> Option<u32> {
    let s = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    s.lines()
        .find_map(|l| l.strip_prefix("Uid:"))?
        .split_whitespace()
        .next()?
        .parse()
        .ok()
}

/// Reads the peer of `stream` and decides its class.
pub fn inspect(
    stream: &UnixStream,
    skel_exe: &str,
    helpers: &policy::Helpers,
) -> std::io::Result<Peer> {
    let cred = rustix::net::sockopt::socket_peercred(stream)?;
    let pid = cred.pid.as_raw_nonzero().get();
    // Known gap: a pid reused before this pidfd_open can't be caught here.
    // SO_PEERPIDFD (Linux 6.5) closes it, but needs a raw getsockopt that
    // rustix doesn't wrap yet and this crate forbids unsafe code.
    let pidfd = pidfd_open(cred.pid, PidfdFlags::empty()).ok();
    let (ppid, start) = stat(pid).ok_or_else(|| std::io::Error::other("the caller went away"))?;
    let orphaned = adopts_orphans(ppid);
    let caller = read_proc(pid);
    let mut ancestors = Vec::new();
    let mut ids = Vec::new();
    let mut cur = pid;
    for _ in 0..MAX_DEPTH {
        let Some((ppid, _)) = stat(cur) else { break };
        if ppid <= 1 {
            break;
        }
        // The id must name the process just read: a pid reused between
        // the reads gives no id, so it can't be anyone's session.
        let before = stat(ppid).map(|(_, s)| s);
        ancestors.push(read_proc(ppid));
        let after = stat(ppid).map(|(_, s)| s);
        ids.push(before.filter(|s| after == Some(*s)).map(|s| (ppid, s)));
        cur = ppid;
    }
    // Same process still? (pid reuse check)
    if stat(pid).map(|s| s.1) != Some(start) {
        return Err(std::io::Error::other("the caller went away"));
    }
    let class = policy::classify(&caller, &ancestors, skel_exe, helpers, orphaned);
    let (session, mcp) = agent_facts(&caller, (pid, start), &ancestors, &ids);
    let up = ancestors.first().filter(|p| !p.unreadable);
    Ok(Peer {
        uid: cred.uid.as_raw(),
        pid,
        exe: caller.exe.clone(),
        class,
        parent: up.and_then(|p| skel_core::audit::short_command(&p.args)),
        parent_exe: up.map(|p| p.exe.clone()),
        parent_argv: up.map(|p| p.args.clone()),
        parent_pid: up.map(|_| ppid),
        agent: std::iter::once(&caller)
            .chain(&ancestors)
            .find(|p| policy::is_agent(p))
            .and_then(|p| skel_core::audit::short_command(&p.args)),
        session,
        mcp,
        _pidfd: pidfd,
    })
}

/// A program named by the file it runs (V8): for a script, the script
/// and not its interpreter, so OK'ing one Python script doesn't OK every
/// one. What a piped get's "Always" is kept for, in home rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Program {
    /// Absolute, with symlinks resolved.
    pub path: String,
    /// BLAKE3 of the file, as 64 lowercase hex digits.
    pub hash: String,
}

/// Interpreters: they're named by the script they run.
const INTERPRETERS: &[&str] = &[
    "sh", "bash", "dash", "zsh", "ksh", "mksh", "fish", "python", "pypy", "perl", "ruby", "node",
    "nodejs", "lua", "php",
];

/// Where installed programs live. Anything there may be a general tool
/// (`awk`, `find`, `busybox`, `gdb`…), and no list of those is complete,
/// so a program from here is never named by itself: only your own
/// programs are.
const SYSTEM_DIRS: &[&str] = &[
    "/usr/",
    "/bin/",
    "/sbin/",
    "/lib",
    "/opt/",
    "/nix/",
    "/snap/",
    "/var/lib/flatpak/",
    "/gnu/store/",
    "/app/",
];

/// Shells, whose options are flags (`-e`, `-eu`, `+x`) and `-c` means code.
const SHELLS: &[&str] = &["sh", "bash", "dash", "zsh", "ksh", "mksh", "fish"];

/// Programs that run whatever they're told, so naming them names nothing:
/// launchers, task runners and package runners.
const LAUNCHERS: &[&str] = &[
    "env", "xargs", "sudo", "doas", "su", "nohup", "nice", "ionice", "timeout", "time", "watch",
    "strace", "ltrace", "script", "parallel", "flock", "setsid", "stdbuf", "chronic", "make",
    "just", "task", "npm", "npx", "pnpm", "pnpx", "yarn", "bun", "bunx", "deno", "uv", "uvx",
    "poetry", "pipx", "cargo", "go", "java", "dotnet", "docker", "podman", "kubectl", "ssh",
    "tmux", "screen", "vim", "nvim", "vi", "emacs", "code", "git",
];

/// Biggest file hashed to name a program.
const MAX_PROGRAM: u64 = 256 * 1024 * 1024;

/// `python3.12` → `python`: the name without a version.
fn bare(exe: &str) -> &str {
    let name = exe.rsplit('/').next().unwrap_or(exe);
    name.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.')
}

/// What names a parent that runs `argv` from `exe`.
#[derive(Debug, PartialEq, Eq)]
enum Runs<'a> {
    /// The program file itself.
    Itself,
    /// A script file, as written on its command line.
    Script(&'a str),
    /// Nothing stable: an interactive shell, inline code (`bash -c`,
    /// `python -c`, `node -e`), a module (`python -m`), code from stdin,
    /// or a launcher that runs whatever it's given.
    Nothing,
}

fn runs<'a>(exe: &str, argv: &'a [String]) -> Runs<'a> {
    let name = bare(exe);
    if name.is_empty() || LAUNCHERS.contains(&name) {
        return Runs::Nothing;
    }
    if !INTERPRETERS.contains(&name) {
        if SYSTEM_DIRS.iter().any(|d| exe.starts_with(d)) {
            return Runs::Nothing;
        }
        return Runs::Itself;
    }
    let shell = SHELLS.contains(&name);
    for a in argv.iter().skip(1) {
        if a == "-" || a == "--" {
            return Runs::Nothing;
        }
        if shell && (a.starts_with('-') || a.starts_with('+')) {
            // `-o opt` takes a value we'd misread; `-c` (alone or in a
            // cluster like `-ec`) is code; `-s` reads stdin; `-i` is
            // interactive.
            let flags = &a[1..];
            if flags.is_empty()
                || flags.starts_with('-')
                || flags.contains(['c', 'o', 's', 'i', 'O'])
            {
                return Runs::Nothing;
            }
            continue;
        }
        // Other interpreters: the script must come first, as a shebang
        // line runs it. Any option (`-c`, `-m`, `-e`, `-W x`) names
        // nothing we can check.
        if a.starts_with('-') {
            return Runs::Nothing;
        }
        return Runs::Script(a);
    }
    Runs::Nothing
}

/// BLAKE3 of an open regular file no bigger than [`MAX_PROGRAM`].
fn hash_file(f: std::fs::File) -> Option<String> {
    let meta = f.metadata().ok()?;
    if !meta.is_file() || meta.len() > MAX_PROGRAM {
        return None;
    }
    let mut h = blake3::Hasher::new();
    let mut f = std::io::Read::take(f, MAX_PROGRAM + 1);
    let mut buf = vec![0u8; 64 * 1024];
    let mut n = 0u64;
    loop {
        match std::io::Read::read(&mut f, &mut buf) {
            Ok(0) => break,
            Ok(k) => {
                h.update(&buf[..k]);
                n += k as u64;
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return None,
        }
    }
    if n > MAX_PROGRAM {
        return None;
    }
    Some(h.finalize().to_hex().to_string())
}

impl Peer {
    /// The program that started the caller, named by its file (V8), or
    /// None when nothing stable names it. Hashes the file, so only call it
    /// when the answer matters. A label, not a proof (H4): a script can be
    /// swapped right after it's hashed.
    pub fn program(&self) -> Option<Program> {
        let pid = self.parent_pid?;
        // Still the caller's parent? If it died, its pid could be anyone's.
        if stat(self.pid)?.0 != pid {
            return None;
        }
        program_of(pid, self.parent_exe.as_ref()?, self.parent_argv.as_ref()?)
    }
}

/// `pid` named by its file, if it still runs `exe` with `argv` as read
/// when it connected: one that `exec`ed something else since gets no name,
/// so the label and the hashed file can't differ.
fn program_of(pid: i32, exe: &str, argv: &[String]) -> Option<Program> {
    let (path, file) = match runs(exe, argv) {
        Runs::Nothing => return None,
        // The running image, even if the file was replaced since.
        Runs::Itself => (
            exe.to_owned(),
            std::fs::File::open(format!("/proc/{pid}/exe")).ok()?,
        ),
        Runs::Script(s) => {
            let cwd = std::fs::read_link(format!("/proc/{pid}/cwd")).ok()?;
            let real = std::fs::canonicalize(cwd.join(s)).ok()?;
            let file = std::fs::File::open(&real).ok()?;
            (real.to_str()?.to_owned(), file)
        }
    };
    let now = read_proc(pid);
    if now.unreadable || now.exe != exe || now.args != argv {
        return None;
    }
    if !path.starts_with('/') || path.chars().any(char::is_control) {
        return None;
    }
    Some(Program {
        path,
        hash: hash_file(file)?,
    })
}

/// Test helper: `sh <script>` started in `dir`, whose child (`sleep`) is
/// the caller. Returns the shell and the sleep's pid.
#[cfg(test)]
pub(crate) fn script_parent(dir: &std::path::Path, script: &str) -> (std::process::Child, i32) {
    let mut sh = std::process::Command::new("sh")
        .arg(script)
        .current_dir(dir)
        .spawn()
        .unwrap();
    let id = sh.id();
    for _ in 0..200 {
        if let Ok(c) = std::fs::read_to_string(format!("/proc/{id}/task/{id}/children"))
            && let Some(kid) = c.split_whitespace().next()
        {
            return (sh, kid.parse().unwrap());
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let _ = sh.kill();
    let _ = sh.wait();
    panic!("the script's child never started");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_process_under_an_agent_knows_it() {
        const MODE: &str = "SKEL_TEST_STARTED_BY";
        if let Ok(want) = std::env::var(MODE) {
            if let Some(expect) = want.strip_prefix("hide:") {
                // A non-dumpable parent of ours, with no marker in its
                // environment.
                rustix::process::set_dumpable_behavior(
                    rustix::process::DumpableBehavior::NotDumpable,
                )
                .unwrap();
                let st = std::process::Command::new(std::env::current_exe().unwrap())
                    .args(["--exact", "peer::tests::a_process_under_an_agent_knows_it"])
                    .env(MODE, expect)
                    .status()
                    .unwrap();
                assert!(st.success());
                return;
            }
            assert_eq!(started_by_agent().to_string(), want);
            return;
        }
        // This test binary again, with an agent's marker in its own
        // environment: it must see it.
        let exe = std::env::current_exe().unwrap();
        let st = std::process::Command::new(exe)
            .args(["--exact", "peer::tests::a_process_under_an_agent_knows_it"])
            .env(MODE, "true")
            .env("CLAUDECODE", "1")
            .status()
            .unwrap();
        assert!(st.success());
        // Root reads every process, non-dumpable or not: nothing is hidden.
        if rustix::process::getuid().is_root() {
            return;
        }
        let hidden = |program: &std::path::Path, expect: bool| {
            let st = std::process::Command::new(program)
                .args(["--exact", "peer::tests::a_process_under_an_agent_knows_it"])
                .env(MODE, format!("hide:{expect}"))
                .env_remove("CLAUDECODE")
                .status()
                .unwrap();
            assert!(st.success());
        };
        // A hidden parent part-way up, even with a plain name, may be an
        // agent that hid itself.
        hidden(&std::env::current_exe().unwrap(), true);
        // A hidden parent named like an agent is one.
        // Next to the test binary (the target folder, not a shared /tmp),
        // removed however the test ends.
        struct Gone(std::path::PathBuf);
        impl Drop for Gone {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let exe = std::env::current_exe().unwrap();
        let d = Gone(
            exe.parent()
                .unwrap()
                .join(format!("skel-agent-test-{}", std::process::id())),
        );
        std::fs::create_dir(&d.0).unwrap();
        let claude = d.0.join("claude");
        std::os::unix::fs::symlink(&exe, &claude).unwrap();
        hidden(&claude, true);
    }

    #[test]
    fn only_the_user_manager_may_be_hidden() {
        let p = |args: &[&str]| Proc {
            exe: String::new(),
            args: args.iter().map(|a| (*a).into()).collect(),
            agent_env: false,
            loader_env: false,
            root_installed: false,
            unreadable: true,
        };
        let manager = p(&["/run/current-system/systemd/lib/systemd/systemd", "--user"]);
        assert!(!hidden_is_agent(&manager, Some(1)));
        // The same, part-way up: it could be anyone.
        assert!(hidden_is_agent(&manager, Some(4242)));
        assert!(hidden_is_agent(&manager, None));
        // Named like an agent, or with no command line to judge.
        assert!(hidden_is_agent(&p(&["claude"]), Some(1)));
        assert!(hidden_is_agent(&p(&[]), Some(1)));
        // A daemonised process at the top that isn't a user manager.
        assert!(hidden_is_agent(&p(&["/home/me/bin/tool"]), Some(1)));
    }

    #[test]
    fn programs_are_named_by_what_they_run() {
        let r = |exe: &str, argv: &[&str]| {
            let argv: Vec<String> = argv.iter().map(|a| a.to_string()).collect();
            format!("{:?}", runs(exe, &argv))
        };
        // Scripts, not their interpreter.
        assert_eq!(
            r("/usr/bin/bash", &["bash", "deploy.sh"]),
            "Script(\"deploy.sh\")"
        );
        assert_eq!(
            r("/usr/bin/bash", &["/bin/bash", "-eu", "/srv/d.sh", "x"]),
            "Script(\"/srv/d.sh\")"
        );
        assert_eq!(
            r("/usr/bin/python3.12", &["python3", "fetch.py"]),
            "Script(\"fetch.py\")"
        );
        assert_eq!(
            r("/usr/bin/node", &["node", "/srv/a.js", "--flag"]),
            "Script(\"/srv/a.js\")"
        );
        // Inline code, modules, stdin and interactive shells: nothing.
        for argv in [
            &["bash"][..],
            &["-bash"],
            &["bash", "-c", "skel get x"],
            &["bash", "-ec", "skel get x"],
            &["bash", "-o", "errexit", "x.sh"],
            &["bash", "-s"],
            &["bash", "-i"],
            &["bash", "--login"],
            &["bash", "-"],
        ] {
            assert_eq!(r("/usr/bin/bash", argv), "Nothing", "{argv:?}");
        }
        for argv in [
            &["python3", "-c", "x"][..],
            &["python3", "-m", "tool"],
            &["python3", "-u", "x.py"],
            &["python3"],
        ] {
            assert_eq!(r("/usr/bin/python3", argv), "Nothing", "{argv:?}");
        }
        assert_eq!(r("/usr/bin/node", &["node", "-e", "x"]), "Nothing");
        // Launchers run anything: nothing. Other programs: themselves.
        assert_eq!(r("/usr/bin/env", &["env", "x"]), "Nothing");
        assert_eq!(r("/usr/bin/make", &["make", "deploy"]), "Nothing");
        assert_eq!(r("/usr/bin/npx", &["npx", "thing"]), "Nothing");
        assert_eq!(r("/home/oz/bin/deployer", &["deployer", "-v"]), "Itself");
        // Installed programs may run anything given to them: nothing.
        for exe in [
            "/usr/bin/awk",
            "/usr/bin/find",
            "/bin/busybox",
            "/nix/store/x-gawk/bin/gawk",
            "/opt/pwsh/pwsh",
        ] {
            assert_eq!(r(exe, &["x", "-f", "a"]), "Nothing", "{exe}");
        }
        // Versioned interpreters are still interpreters.
        assert_eq!(
            r("/usr/bin/pypy3.10", &["pypy3", "a.py"]),
            "Script(\"a.py\")"
        );
        assert_eq!(
            r("/usr/bin/nodejs", &["nodejs", "a.js"]),
            "Script(\"a.js\")"
        );
    }

    #[test]
    fn a_running_program_is_named_by_its_file() {
        let dir = std::env::temp_dir().join(format!("skel-named-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        let script = dir.join("sub/deploy.sh");
        std::fs::write(&script, "sleep 30; true\n").unwrap();
        std::os::unix::fs::symlink(&script, dir.join("link.sh")).unwrap();
        let real = script.canonicalize().unwrap();
        let want = blake3::hash(b"sleep 30; true\n").to_hex().to_string();
        // A relative script, and one through a symlink, are named by the
        // real file, resolved against the parent's folder.
        for arg in ["sub/deploy.sh", "link.sh"] {
            let mut sh = std::process::Command::new("sh")
                .arg(arg)
                .current_dir(&dir)
                .spawn()
                .unwrap();
            let pid = sh.id() as i32;
            let mut p = read_proc(pid);
            for _ in 0..500 {
                if p.args.get(1).map(String::as_str) == Some(arg) {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
                p = read_proc(pid);
            }
            let got = program_of(pid, &p.exe, &p.args).unwrap();
            assert_eq!(got.path, real.to_str().unwrap());
            assert_eq!(got.hash, want);
            let _ = sh.kill();
            let _ = sh.wait();
        }
        // A program of your own is named by its running image.
        let mine = dir.join("mytool");
        // A copy of `sh` from PATH (the Nix build has no /bin, and its
        // `sleep` is a multi-call binary that goes by its own name, so a
        // renamed copy just exits). A shell doesn't care what it's called.
        let shell = std::env::var_os("PATH")
            .and_then(|p| {
                std::env::split_paths(&p)
                    .map(|d| d.join("sh"))
                    .find(|f| f.is_file())
            })
            .expect("sh on PATH");
        std::fs::copy(&shell, &mine).unwrap();
        // Another test's fork can briefly hold the new file open for
        // writing ("text file busy"): try again.
        let mut c = (0..100)
            .find_map(|_| {
                match std::process::Command::new(&mine)
                    .args(["-c", "sleep 30; true"])
                    .spawn()
                {
                    Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy => {
                        std::thread::sleep(std::time::Duration::from_millis(20));
                        None
                    }
                    r => Some(r.unwrap()),
                }
            })
            .expect("text file stayed busy");
        let pid = c.id() as i32;
        let mut p = read_proc(pid);
        // Wait (generously: the suite runs in parallel) for the exec.
        for _ in 0..500 {
            // Mid-exec the new exe shows before its argv does.
            if p.exe == mine.to_str().unwrap() && p.args.get(1).map(String::as_str) == Some("-c") {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
            p = read_proc(pid);
        }
        let got = program_of(pid, &p.exe, &p.args)
            .unwrap_or_else(|| panic!("not named: {:?} {:?} {}", p.exe, p.args, p.unreadable));
        assert_eq!(got.path, mine.to_str().unwrap());
        let bytes = std::fs::read(&mine).unwrap();
        assert_eq!(got.hash, blake3::hash(&bytes).to_hex().to_string());
        // What it ran when it connected must be what it runs now.
        let other = vec!["mytool".to_owned(), "-c".to_owned(), "true".to_owned()];
        assert_eq!(program_of(pid, &p.exe, &other), None);
        let _ = c.kill();
        let _ = c.wait();
        // Gone: nothing.
        assert_eq!(program_of(pid, &p.exe, &p.args), None);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn hashes_regular_files_only() {
        let dir = std::env::temp_dir().join(format!("skel-prog-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("a.sh");
        std::fs::write(&f, b"echo hi\n").unwrap();
        let h = hash_file(std::fs::File::open(&f).unwrap()).unwrap();
        assert!(skel_core::format::is_hash_hex(&h));
        assert_eq!(h, blake3::hash(b"echo hi\n").to_hex().to_string());
        assert_eq!(hash_file(std::fs::File::open(&dir).unwrap()), None);
        // Too big to hash (sparse, so cheap): no name.
        let big = dir.join("big");
        let file = std::fs::File::create(&big).unwrap();
        file.set_len(MAX_PROGRAM + 1).unwrap();
        assert_eq!(hash_file(std::fs::File::open(&big).unwrap()), None);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn sees_itself() {
        let (a, _b) = UnixStream::pair().unwrap();
        let me = std::env::current_exe()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let p = inspect(&a, &me, &Default::default()).unwrap();
        assert_eq!(p.pid as u32, std::process::id());
        assert_eq!(p.uid, rustix::process::getuid().as_raw());
        // Run under an agent or not, the class is one of these two.
        assert!(
            matches!(p.class, Class::Terminal | Class::Agent),
            "{:?}",
            p.class
        );
        assert!(stat(p.pid).is_some());
    }

    #[test]
    fn sessions_and_mcp_servers() {
        let proc_ = |exe: &str, args: &[&str], env: bool| Proc {
            exe: exe.into(),
            args: args.iter().map(|a| a.to_string()).collect(),
            agent_env: env,
            loader_env: false,
            root_installed: false,
            unreadable: false,
        };
        let skel = proc_("/usr/bin/skel", &["skel", "run", "--", "srv"], true);
        let claude = proc_("/usr/bin/claude", &["claude"], false);
        let bash = proc_("/usr/bin/bash", &["bash", "-c", "skel run -- x"], true);
        let term = proc_("/usr/bin/bash", &["bash"], false);
        let me = (50, 5);
        // claude -> skel: an MCP server, in claude's session.
        let (s, mcp) = agent_facts(
            &skel,
            me,
            &[claude.clone(), term.clone()],
            &[Some((10, 1)), Some((2, 0))],
        );
        assert_eq!(s, Some((10, 1)));
        assert!(mcp);
        // claude -> bash -> skel: a command, same session.
        let (s, mcp) = agent_facts(
            &skel,
            me,
            &[bash.clone(), claude.clone(), term.clone()],
            &[Some((20, 3)), Some((10, 1)), Some((2, 0))],
        );
        assert_eq!(s, Some((10, 1)));
        assert!(!mcp);
        // An agent inside an agent shares the outer one's session.
        let (s, _) = agent_facts(
            &skel,
            me,
            &[
                bash,
                claude.clone(),
                proc_("/usr/bin/node", &["node", "x"], true),
                claude,
            ],
            &[Some((20, 3)), Some((10, 1)), Some((8, 0)), Some((7, 0))],
        );
        assert_eq!(s, Some((7, 0)));
        // No agent anywhere: no session, not an MCP server.
        let plain = proc_("/usr/bin/skel", &["skel", "run"], false);
        assert_eq!(
            agent_facts(&plain, me, &[term], &[Some((2, 0))]),
            (None, false)
        );
    }

    #[test]
    fn root_installed_programs() {
        use std::os::unix::fs::MetadataExt;
        // Who may change a file or folder, by owner and mode.
        assert!(super::root_only(0, 0o100755, false));
        assert!(super::root_only(0, 0o40755, true));
        assert!(!super::root_only(1000, 0o100755, false), "not root's");
        assert!(!super::root_only(0, 0o100775, false), "group can write");
        assert!(!super::root_only(0, 0o100757, false), "anyone can write");
        // Sticky and group-writable (/nix/store) passes for a folder;
        // sticky and world-writable (/tmp) doesn't.
        assert!(super::root_only(0, 0o41775, true));
        assert!(!super::root_only(0, 0o41777, true));
        assert!(
            !super::root_only(0, 0o101775, false),
            "sticky means nothing on a file"
        );

        // A copy in a temp folder isn't root-installed, whoever owns it.
        let me = std::env::current_exe().unwrap();
        let dir = std::env::temp_dir().join(format!("skel-root-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("cosmic-comp");
        std::fs::copy(&me, &f).unwrap();
        let f = f.to_string_lossy().into_owned();
        assert!(!super::root_installed(&f, &f));
        // A path that isn't the running file doesn't count.
        let me = me.to_string_lossy().into_owned();
        assert!(!super::root_installed(&me, &f));
        std::fs::remove_dir_all(&dir).unwrap();

        // A system program, where this host has a plain one that's root's
        // all the way up. A build sandbox's /usr/bin/env is a link into a
        // store laid out by the builder, so it's skipped there.
        let env = "/usr/bin/env";
        let plain = std::fs::symlink_metadata(env).is_ok_and(|m| m.is_file());
        let roots = std::path::Path::new(env)
            .ancestors()
            .enumerate()
            .all(|(i, d)| {
                std::fs::symlink_metadata(d)
                    .is_ok_and(|m| super::root_only(m.uid(), m.mode(), i > 0))
            });
        if plain && roots {
            assert!(super::root_installed(env, env));
        }
    }
}
