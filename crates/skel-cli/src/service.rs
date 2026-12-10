//! Talking to skeletald: connect (starting it if needed), errors and exit
//! codes (SPEC-004 section 5), hidden prompts.

use std::io::{IsTerminal, Read, Write};
use std::os::fd::AsFd;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use skel_proto::methods::Method;
use skel_proto::{Client, Code, RpcError, secret};
use zeroize::Zeroizing;

use crate::exit;

/// A failed command: what to print and which exit code.
#[derive(Debug)]
pub struct Fail {
    pub id: String,
    pub message: String,
    pub fix: Option<String>,
    pub code: u8,
}

impl Fail {
    pub fn new(id: &str, code: u8, message: impl Into<String>) -> Fail {
        Fail {
            id: id.to_owned(),
            message: message.into(),
            fix: None,
            code,
        }
    }

    pub fn fix(mut self, fix: impl Into<String>) -> Fail {
        self.fix = Some(fix.into());
        self
    }

    pub fn usage(message: impl Into<String>) -> Fail {
        Fail::new("SKEL-E402", exit::USAGE, message)
    }

    pub fn print(&self, json: bool) {
        if json {
            let v = serde_json::json!({"error": {"id": self.id, "message": self.message, "fix": self.fix}});
            eprintln!("{v}");
            return;
        }
        eprintln!("error[{}]: {}", self.id, self.message);
        if let Some(f) = &self.fix {
            eprintln!("  fix: {f}");
        }
    }
}

impl From<RpcError> for Fail {
    fn from(e: RpcError) -> Fail {
        let code = match e.kind() {
            Some(Code::Locked) => exit::LOCKED,
            Some(Code::Refused | Code::NeedsApproval | Code::BadSecret) => exit::REFUSED,
            Some(Code::NotFound) => exit::NOT_FOUND,
            Some(Code::Conflict) => exit::CONFLICT,
            Some(Code::Version | Code::NoHello) => exit::SERVICE,
            _ => exit::CHECK_FAILED,
        };
        Fail {
            id: e.data.skel.clone(),
            message: e.data.message.clone(),
            fix: e.data.fix.clone(),
            code,
        }
    }
}

pub type Result<T> = std::result::Result<T, Fail>;

/// Values that came back by fd.
pub type Values = Vec<Zeroizing<Vec<u8>>>;

/// Always the socket under `XDG_RUNTIME_DIR`: no override, so an agent or
/// a `.envrc` can't point `skel` (and the unlock password) elsewhere.
fn socket() -> Option<PathBuf> {
    skel_proto::paths::socket()
}

/// Connects and checks the listener runs as this user (`SO_PEERCRED`), so
/// a socket planted by someone else never sees a password or a value.
fn connect_checked(path: &std::path::Path) -> std::io::Result<Client> {
    let stream = std::os::unix::net::UnixStream::connect(path)?;
    let peer = rustix::net::sockopt::socket_peercred(&stream)?;
    if peer.uid != rustix::process::getuid() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "the socket belongs to another user",
        ));
    }
    Ok(Client::from_stream(stream))
}

/// Starts skeletald from next to this binary when nothing is listening
/// (until systemd socket activation is set up by the packages).
fn start_service() -> Result<std::process::Child> {
    let exe = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join("skeletald")));
    let Some(exe) = exe.filter(|p| p.exists()) else {
        return Err(Fail::new(
            "SKEL-E410",
            exit::SERVICE,
            "skeletald isn't running and isn't installed next to skel",
        )
        .fix("start it with `systemctl --user start skeletald`"));
    };
    // Its own process group, so closing this terminal doesn't take it down.
    let mut cmd = std::process::Command::new(exe);
    // The key holder outlives this shell: it shouldn't load libraries or
    // locale and charset modules a project's environment (a `.envrc`)
    // pointed the loader or libc at.
    for (k, _) in std::env::vars_os() {
        if loader_var(k.as_encoded_bytes()) {
            cmd.env_remove(k);
        }
    }
    std::os::unix::process::CommandExt::process_group(&mut cmd, 0)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map_err(|e| {
            Fail::new(
                "SKEL-E410",
                exit::SERVICE,
                format!("couldn't start skeletald: {e}"),
            )
        })
}

/// Variables that make the loader or libc load other code or files: the
/// ones glibc itself ignores for setuid programs. The rest of the
/// environment stays, since the desktop helpers skeletald starts need it
/// (on Nix, fonts and icons are found through it).
fn loader_var(k: &[u8]) -> bool {
    k.starts_with(b"LD_")
        || k.starts_with(b"MALLOC_")
        || matches!(
            k,
            b"GCONV_PATH"
                | b"GETCONF_DIR"
                | b"GLIBC_TUNABLES"
                | b"HOSTALIASES"
                | b"LOCALDOMAIN"
                | b"LOCPATH"
                | b"NIS_PATH"
                | b"NLSPATH"
                | b"RESOLV_HOST_CONF"
                | b"RES_OPTIONS"
                | b"TZDIR"
        )
}

pub fn connect() -> Result<Client> {
    let path = socket().ok_or_else(|| {
        Fail::new("SKEL-E410", exit::SERVICE, "XDG_RUNTIME_DIR isn't set")
            .fix("log in to a desktop session, or set XDG_RUNTIME_DIR")
    })?;
    let mut client = match connect_checked(&path) {
        Ok(c) => c,
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            return Err(Fail::new(
                "SKEL-E410",
                exit::SERVICE,
                format!("refusing {}: it belongs to another user", path.display()),
            ));
        }
        Err(_) => {
            let mut daemon = start_service()?;
            let deadline = Instant::now() + Duration::from_secs(3);
            loop {
                if let Ok(c) = connect_checked(&path) {
                    break c;
                }
                // It refused to start (from an agent's session, say), or
                // another copy already holds the socket and this one quit.
                // It quit: refused to start here, or failed. (Or another
                // copy holds the socket now, which the next try finds.)
                if let Ok(Some(st)) = daemon.try_wait()
                    && connect_checked(&path).is_err()
                {
                    return Err(if st.code() == Some(skel_proto::EXIT_UNDER_AGENT) {
                        Fail::new(
                            "SKEL-E410",
                            exit::SERVICE,
                            "skeletald isn't running and won't start from an agent's session",
                        )
                        .fix("start it from your own terminal with `skeletald &`, or `systemctl --user start skeletald`")
                    } else {
                        Fail::new(
                            "SKEL-E410",
                            exit::SERVICE,
                            format!("skeletald exited at start ({st})"),
                        )
                        .fix("run `skeletald` in a terminal to see why")
                    });
                }
                if Instant::now() > deadline {
                    return Err(
                        Fail::new("SKEL-E410", exit::SERVICE, "skeletald didn't start")
                            .fix("run `skeletald` in a terminal to see why"),
                    );
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    };
    client
        .hello("skel", env!("CARGO_PKG_VERSION"))
        .map_err(Fail::from)?;
    Ok(client)
}

/// Calls `M` with values passed by sealed memfd.
pub fn call<M: Method>(
    c: &mut Client,
    params: &M::Params,
    secrets: &[&[u8]],
) -> Result<(M::Result, Values)> {
    let fds: Vec<_> = secrets
        .iter()
        .map(|s| secret::to_fd(s))
        .collect::<std::io::Result<_>>()
        .map_err(|e| {
            Fail::new(
                "SKEL-E411",
                exit::SERVICE,
                format!("couldn't pass the value: {e}"),
            )
        })?;
    let borrowed: Vec<_> = fds.iter().map(|f| f.as_fd()).collect();
    let (r, got) = c.call::<M>(params, &borrowed)?;
    let mut out = Vec::new();
    for fd in got {
        out.push(secret::from_fd(&fd).map_err(|e| {
            Fail::new(
                "SKEL-E411",
                exit::SERVICE,
                format!("couldn't read the value: {e}"),
            )
        })?);
    }
    Ok((r, out))
}

/// The terminal, for prompts and for showing recovery words.
pub fn open_tty() -> Result<std::fs::File> {
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .map_err(|_| Fail::usage("no terminal to ask on").fix("pass the value with --stdin"))
}

/// Puts the terminal back however the prompt ends, even on a panic.
struct Restore<'a> {
    tty: &'a std::fs::File,
    old: rustix::termios::Termios,
}

impl Drop for Restore<'_> {
    fn drop(&mut self) {
        let _ =
            rustix::termios::tcsetattr(self.tty, rustix::termios::OptionalActions::Now, &self.old);
    }
}

/// The longest line a hidden prompt takes; the buffer never regrows, so
/// no un-wiped copy of a partial password is left behind.
const MAX_PROMPT: usize = 4096;

/// Reads a line from the terminal without echo. Ctrl-C and Ctrl-D cancel;
/// the terminal is restored either way.
pub fn prompt_hidden(label: &str) -> Result<Zeroizing<String>> {
    use rustix::termios::{LocalModes, OptionalActions, tcgetattr, tcsetattr};
    let tty = open_tty()?;
    let old = tcgetattr(&tty)
        .map_err(|_| Fail::usage("no terminal to ask on").fix("pass the value with --stdin"))?;
    let mut quiet = old.clone();
    quiet.local_modes.remove(LocalModes::ECHO);
    quiet.local_modes.insert(LocalModes::ECHONL);
    // Ctrl-C arrives as a byte, so it cancels here instead of killing the
    // process with echo still off.
    quiet.local_modes.remove(LocalModes::ISIG);
    (&tty)
        .write_all(label.as_bytes())
        .map_err(|e| Fail::usage(format!("couldn't write to the terminal: {e}")))?;
    let _restore = Restore {
        tty: &tty,
        old: old.clone(),
    };
    tcsetattr(&tty, OptionalActions::Now, &quiet)
        .map_err(|e| Fail::usage(format!("couldn't turn off echo, so not asking: {e}")))?;
    let mut buf = [0u8; 1];
    let mut bytes = Zeroizing::new(Vec::with_capacity(MAX_PROMPT));
    let cancelled = || Fail::new("SKEL-E420", exit::REFUSED, "cancelled");
    loop {
        match (&tty).read(&mut buf) {
            // Ctrl-D, or the terminal went away: never a finished line.
            Ok(0) => return Err(cancelled()),
            Ok(_) if buf[0] == b'\n' || buf[0] == b'\r' => break,
            Ok(_) if buf[0] == 0x03 || buf[0] == 0x04 => {
                let _ = (&tty).write_all(b"\n");
                return Err(cancelled());
            }
            Ok(_) if bytes.len() >= MAX_PROMPT => {
                return Err(Fail::usage("that's too long for a prompt").fix("use --stdin"));
            }
            Ok(_) => bytes.push(buf[0]),
            Err(e) => return Err(Fail::usage(format!("couldn't read from the terminal: {e}"))),
        }
    }
    let mut line = Zeroizing::new(String::with_capacity(bytes.len()));
    line.push_str(std::str::from_utf8(&bytes).map_err(|_| Fail::usage("that wasn't UTF-8"))?);
    Ok(line)
}

/// Reads all of stdin (for `--stdin`). One trailing newline is dropped.
/// Reads into one buffer sized for the largest value, so it never regrows
/// and leaves partial copies behind.
pub fn read_stdin() -> Result<Zeroizing<Vec<u8>>> {
    let max = skel_core::crypto::seal::MAX_PLAINTEXT + 2;
    let mut v = Zeroizing::new(Vec::with_capacity(max + 1));
    std::io::stdin()
        .take(max as u64 + 1)
        .read_to_end(&mut v)
        .map_err(|e| Fail::usage(format!("couldn't read stdin: {e}")))?;
    if v.len() > max {
        return Err(Fail::usage("that value is over 1 MiB"));
    }
    if v.last() == Some(&b'\n') {
        v.pop();
        if v.last() == Some(&b'\r') {
            v.pop();
        }
    }
    Ok(v)
}

pub fn ask_yes(question: &str, default_yes: bool) -> bool {
    if !std::io::stdin().is_terminal() {
        return false;
    }
    eprint!(
        "{question} {} ",
        if default_yes { "[Y/n]" } else { "[y/N]" }
    );
    let mut s = String::new();
    if std::io::stdin().read_line(&mut s).is_err() {
        return false;
    }
    match s.trim().to_lowercase().as_str() {
        "" => default_yes,
        "y" | "yes" => true,
        _ => false,
    }
}

pub fn new_password() -> Result<Zeroizing<String>> {
    let a = prompt_hidden("New unlock password: ")?;
    if a.chars().count() < 8 {
        return Err(Fail::usage("the password needs at least 8 characters"));
    }
    let b = prompt_hidden("Again: ")?;
    if a != b {
        return Err(Fail::usage("the passwords don't match"));
    }
    Ok(a)
}

#[cfg(test)]
mod tests {
    #[test]
    fn loader_variables_are_dropped() {
        for k in [
            "LD_PRELOAD",
            "LD_LIBRARY_PATH",
            "LD_AUDIT",
            "GCONV_PATH",
            "MALLOC_CHECK_",
        ] {
            assert!(super::loader_var(k.as_bytes()), "{k}");
        }
        for k in [
            "HOME",
            "PATH",
            "WAYLAND_DISPLAY",
            "SKELETAL_HOME",
            "XDG_DATA_DIRS",
        ] {
            assert!(!super::loader_var(k.as_bytes()), "{k}");
        }
    }
}
