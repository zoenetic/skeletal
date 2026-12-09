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
    /// The agent the caller runs under (itself or its nearest agent
    /// ancestor), as a short command, for prompts.
    pub agent: Option<String>,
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
        b.split(|c| *c == 0)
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
    // Ancestors owned by root (sshd, login) are normally unreadable, so
    // this only stops the *caller* from being a terminal.
    let unreadable = exe.is_none() || args.is_none() || env.is_none();
    Proc {
        exe: exe.unwrap_or_default(),
        args: args.unwrap_or_default(),
        agent_env,
        unreadable,
    }
}

/// A parent that adopts orphans: init, or a user service manager.
fn adopts_orphans(ppid: i32) -> bool {
    ppid <= 1
        || std::fs::read_link(format!("/proc/{ppid}/exe"))
            .is_ok_and(|p| p.file_name().is_some_and(|n| n == "systemd"))
}

/// Reads the peer of `stream` and decides its class.
pub fn inspect(
    stream: &UnixStream,
    skel_exe: &str,
    helper_exes: &[String],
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
    let mut cur = pid;
    for _ in 0..MAX_DEPTH {
        let Some((ppid, _)) = stat(cur) else { break };
        if ppid <= 1 {
            break;
        }
        ancestors.push(read_proc(ppid));
        cur = ppid;
    }
    // Same process still? (pid reuse check)
    if stat(pid).map(|s| s.1) != Some(start) {
        return Err(std::io::Error::other("the caller went away"));
    }
    let class = policy::classify(&caller, &ancestors, skel_exe, helper_exes, orphaned);
    let up = ancestors.first().filter(|p| !p.unreadable);
    Ok(Peer {
        uid: cred.uid.as_raw(),
        pid,
        exe: caller.exe.clone(),
        class,
        parent: up.and_then(|p| skel_core::audit::short_command(&p.args)),
        parent_exe: up.map(|p| p.exe.clone()),
        parent_argv: up.map(|p| p.args.clone()),
        agent: std::iter::once(&caller)
            .chain(&ancestors)
            .find(|p| policy::is_agent(p))
            .and_then(|p| skel_core::audit::short_command(&p.args)),
        _pidfd: pidfd,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sees_itself() {
        let (a, _b) = UnixStream::pair().unwrap();
        let me = std::env::current_exe()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let p = inspect(&a, &me, &[]).unwrap();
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
}
