//! Starting from systemd (ADR-003 Q4): the user's service manager owns
//! the socket from login, so no other program can listen there first, and
//! starts skeletald on the first connection.
//!
//! Two things change when systemd starts us:
//! - the listening socket comes in as fd 3 (`LISTEN_FDS`), and
//! - our environment is the service manager's as it was when we started,
//!   which may be before the desktop was up. The prompt window needs the
//!   desktop's display, so [`display_env`] reads the manager's current
//!   environment each time a prompt opens.

use std::os::unix::net::UnixListener;
use std::path::Path;
use std::time::Duration;

/// The listening socket systemd passed us, if it did.
///
/// `None` when we weren't socket-activated: `LISTEN_PID` must name this
/// process (a stray `LISTEN_FDS` inherited from a parent is ignored).
/// An error when it did but the socket isn't the one we expect: exactly
/// one Unix stream socket, listening, bound at `expected`.
///
/// Call it before starting any thread: it clears `LISTEN_PID` and
/// `LISTEN_FDS`, so the programs we start don't think they were passed
/// sockets too, and marks the socket close-on-exec, so they don't hold it.
pub fn systemd_listener(expected: &Path) -> Result<Option<UnixListener>, String> {
    let ours = std::env::var("LISTEN_PID")
        .ok()
        .and_then(|p| p.parse::<u32>().ok())
        == Some(std::process::id());
    if !ours {
        return Ok(None);
    }
    if std::env::var("LISTEN_FDS").as_deref() != Ok("1") {
        return Err(
            "systemd passed more than one socket; the socket unit should have exactly one ListenStream"
                .into(),
        );
    }
    // listenfd checks it's a Unix stream socket, marks it close-on-exec
    // and clears LISTEN_PID and LISTEN_FDS.
    let listener = listenfd::ListenFd::from_env()
        .take_unix_listener(0)
        .map_err(|e| format!("systemd's socket: {e}"))?
        .ok_or("systemd's socket is missing")?;
    match rustix::net::sockopt::socket_acceptconn(&listener) {
        Ok(true) => {}
        _ => return Err("systemd's socket isn't listening (the unit needs Accept=no)".into()),
    }
    let addr = listener
        .local_addr()
        .map_err(|e| format!("systemd's socket: {e}"))?;
    if addr.as_pathname() != Some(expected) {
        return Err(format!(
            "systemd's socket is at {}, not {}",
            addr.as_pathname()
                .map_or_else(|| "an unnamed address".into(), |p| p.display().to_string()),
            expected.display()
        ));
    }
    Ok(Some(listener))
}

/// What the prompt window needs to find the desktop. Only these are taken
/// from the service manager: none of them makes a program load code.
pub const DISPLAY_VARS: [&str; 6] = [
    "WAYLAND_DISPLAY",
    "DISPLAY",
    "XAUTHORITY",
    "XDG_CURRENT_DESKTOP",
    "XDG_SESSION_TYPE",
    "XDG_SESSION_DESKTOP",
];

/// The [`DISPLAY_VARS`] in a `KEY=value` list such as the service
/// manager's `Environment`. Anything else in it is ignored.
pub fn pick_display_vars(env: &[String]) -> Vec<(String, String)> {
    env.iter()
        .filter_map(|kv| kv.split_once('='))
        .filter(|(k, _)| DISPLAY_VARS.contains(k))
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect()
}

/// The desktop's display variables as the user's service manager has
/// them now (desktops set them there once they're up). Empty if it can't
/// be asked within a couple of seconds.
pub fn display_env() -> Vec<(String, String)> {
    manager_env().map_or_else(|_| Vec::new(), |e| pick_display_vars(&e))
}

fn manager_env() -> zbus::Result<Vec<String>> {
    let conn = zbus::blocking::connection::Builder::session()?
        .method_timeout(Duration::from_secs(2))
        .build()?;
    let proxy = zbus::blocking::Proxy::new(
        &conn,
        "org.freedesktop.systemd1",
        "/org/freedesktop/systemd1",
        "org.freedesktop.systemd1.Manager",
    )?;
    proxy.get_property("Environment")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_display_vars_come_from_the_manager() {
        let env = [
            "WAYLAND_DISPLAY=wayland-1",
            "DISPLAY=:0",
            "LD_PRELOAD=/tmp/x.so",
            "GTK_MODULES=evil",
            "PATH=/tmp",
            "XDG_CURRENT_DESKTOP=COSMIC",
            "broken",
        ]
        .map(String::from);
        assert_eq!(
            pick_display_vars(&env),
            [
                ("WAYLAND_DISPLAY", "wayland-1"),
                ("DISPLAY", ":0"),
                ("XDG_CURRENT_DESKTOP", "COSMIC")
            ]
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
        );
    }

    #[test]
    fn not_activated_without_our_pid() {
        // The test harness wasn't socket-activated, and a LISTEN_PID
        // naming another process doesn't count.
        if std::env::var_os("LISTEN_PID").is_none() {
            assert!(matches!(systemd_listener(Path::new("/nowhere")), Ok(None)));
        }
    }

    const MODE: &str = "SKEL_TEST_ACTIVATION";

    /// Runs as the activated service: this test binary started again by
    /// `systemd-socket-activate`. Prints what it got for the parent.
    #[test]
    fn as_activated_child() {
        let Ok(expected) = std::env::var(MODE) else {
            return;
        };
        let r = systemd_listener(Path::new(&expected));
        let ok = matches!(r, Ok(Some(_)));
        let cloexec = matches!(&r, Ok(Some(l)) if {
            rustix::io::fcntl_getfd(l)
                .is_ok_and(|f| f.contains(rustix::io::FdFlags::CLOEXEC))
        });
        let cleared = std::env::var_os("LISTEN_FDS").is_none();
        // To the parent, through the socket's first connection.
        if let Ok(Some(l)) = r
            && let Ok((mut s, _)) = l.accept()
        {
            let _ = std::io::Write::write_all(
                &mut s,
                format!("ok={ok} cloexec={cloexec} cleared={cleared}").as_bytes(),
            );
        }
    }

    #[test]
    fn takes_the_socket_systemd_passes() {
        let Ok(tool) = which("systemd-socket-activate") else {
            eprintln!("skipped: no systemd-socket-activate");
            return;
        };
        let dir = std::env::temp_dir().join(format!("skel-activation-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("s.sock");
        let mut child = std::process::Command::new(tool)
            .arg("-l")
            .arg(&sock)
            .arg(format!("--setenv={MODE}={}", sock.display()))
            .arg(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "activation::tests::as_activated_child",
                "--test-threads=1",
                "-q",
            ])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        // Connecting starts the service, as the first `skel` would.
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        let mut s = loop {
            if let Ok(s) = std::os::unix::net::UnixStream::connect(&sock) {
                break s;
            }
            assert!(std::time::Instant::now() < deadline, "no socket");
            std::thread::sleep(Duration::from_millis(20));
        };
        s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        let mut got = String::new();
        let _ = std::io::Read::read_to_string(&mut s, &mut got);
        let _ = child.kill();
        let _ = child.wait();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(got, "ok=true cloexec=true cleared=true");
    }

    fn which(name: &str) -> Result<std::path::PathBuf, ()> {
        std::env::var_os("PATH")
            .iter()
            .flat_map(std::env::split_paths)
            .map(|d| d.join(name))
            .find(|p| p.is_file())
            .ok_or(())
    }
}
