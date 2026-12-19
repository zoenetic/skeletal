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

/// What the prompt window needs to find the desktop, taken from the
/// service manager. Not `XAUTHORITY`: it can't be checked, so our own
/// stays.
pub const DISPLAY_VARS: [&str; 5] = [
    "WAYLAND_DISPLAY",
    "DISPLAY",
    "XDG_CURRENT_DESKTOP",
    "XDG_SESSION_TYPE",
    "XDG_SESSION_DESKTOP",
];

/// The [`DISPLAY_VARS`] in a `KEY=value` list such as the service
/// manager's `Environment`, keeping a display only if `display_ok` says
/// it's a real one. Anything else in the list is ignored.
///
/// Any of your programs (an agent too) can change the manager's
/// environment with `systemctl --user set-environment`, so a display is
/// taken only by name, never as a path, and only if [`display_ok`] finds
/// a desktop listening there that isn't under an agent. Otherwise the
/// prompt keeps the display skeletald started with.
pub fn pick_display_vars(
    env: &[String],
    display_ok: impl Fn(&str, &str) -> bool,
) -> Vec<(String, String)> {
    env.iter()
        .filter_map(|kv| kv.split_once('='))
        .filter(|(k, _)| DISPLAY_VARS.contains(k))
        .filter(|(k, v)| match *k {
            "WAYLAND_DISPLAY" | "DISPLAY" => display_ok(k, v),
            _ => true,
        })
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect()
}

/// The socket a display name points at: a bare Wayland name under
/// `runtime` (the user's `XDG_RUNTIME_DIR`), or X's `:N` (or `:N.S`).
/// `None` for anything else: paths, `..`, remote X displays.
pub fn display_socket(key: &str, value: &str, runtime: &Path) -> Option<std::path::PathBuf> {
    match key {
        "WAYLAND_DISPLAY" => {
            let ok = !value.is_empty()
                && value != "."
                && value != ".."
                && value
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b));
            ok.then(|| runtime.join(value))
        }
        "DISPLAY" => {
            let n = value.strip_prefix(':')?;
            let n = n.split_once('.').map_or(n, |(d, screen)| {
                if !screen.is_empty() && screen.bytes().all(|b| b.is_ascii_digit()) {
                    d
                } else {
                    ""
                }
            });
            (!n.is_empty() && n.len() <= 4 && n.bytes().all(|b| b.is_ascii_digit()))
                .then(|| std::path::PathBuf::from(format!("/tmp/.X11-unix/X{n}")))
        }
        _ => None,
    }
}

/// Whether a desktop we'd trust listens at the display: the socket
/// answers, the program behind it is this user's (or root's, for X), and
/// it isn't under an agent ([`crate::peer::under_agent`]: a label, not a
/// wall).
fn display_ok(key: &str, value: &str) -> bool {
    std::env::var_os("XDG_RUNTIME_DIR").is_some_and(|r| display_ok_in(Path::new(&r), key, value))
}

fn display_ok_in(runtime: &Path, key: &str, value: &str) -> bool {
    let Some(path) = display_socket(key, value, runtime) else {
        return false;
    };
    let Ok(stream) = std::os::unix::net::UnixStream::connect(&path) else {
        return false;
    };
    let Ok(peer) = rustix::net::sockopt::socket_peercred(&stream) else {
        return false;
    };
    let uid = peer.uid.as_raw();
    let mine = uid == rustix::process::getuid().as_raw();
    (mine || (key == "DISPLAY" && uid == 0))
        && !crate::peer::under_agent(peer.pid.as_raw_nonzero().get())
}

/// The desktop's display variables as the user's service manager has
/// them now (desktops set them there once they're up), for when
/// skeletald's own display is missing or gone (it started before the
/// desktop, or the compositor restarted). While its own display still
/// answers, that one is kept, so a running skeletald's prompt can't be
/// moved elsewhere through the manager. Empty if it can't be asked
/// within a couple of seconds.
pub fn display_env() -> Vec<(String, String)> {
    // The whole lookup, checking each display's socket too: a socket that
    // never accepts can hold a blocking connect forever.
    let lookup = || {
        if own_display_answers() {
            return Ok(Vec::new());
        }
        manager_env().map(|e| pick_display_vars(&e, display_ok))
    };
    match within(LOOKUP_TIMEOUT, lookup) {
        Some(Ok(vars)) => vars,
        Some(Err(e)) => {
            eprintln!(
                "skeletald: couldn't ask the service manager for the desktop's display ({e}); the prompt uses skeletald's own"
            );
            Vec::new()
        }
        None => {
            eprintln!(
                "skeletald: finding the desktop's display took over {}s; the prompt uses skeletald's own",
                LOOKUP_TIMEOUT.as_secs()
            );
            Vec::new()
        }
    }
}

/// Whether the display skeletald started with is still there.
fn own_display_answers() -> bool {
    ["WAYLAND_DISPLAY", "DISPLAY"]
        .iter()
        .any(|k| std::env::var(k).is_ok_and(|v| display_ok(k, &v)))
}

/// The longest a prompt waits to learn the desktop's display.
pub const LOOKUP_TIMEOUT: Duration = Duration::from_secs(2);

/// Runs `f` on its own thread and gives up waiting after `limit`
/// (connecting to a hung bus isn't covered by a method timeout). A
/// thread that's given up on finishes in the background.
fn within<T: Send + 'static>(limit: Duration, f: impl FnOnce() -> T + Send + 'static) -> Option<T> {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(f());
    });
    rx.recv_timeout(limit).ok()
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
    use std::io::Write;

    #[test]
    fn only_display_vars_come_from_the_manager() {
        let env = [
            "WAYLAND_DISPLAY=wayland-1",
            "DISPLAY=:0",
            "XAUTHORITY=/tmp/fake",
            "LD_PRELOAD=/tmp/x.so",
            "GTK_MODULES=evil",
            "PATH=/tmp",
            "XDG_CURRENT_DESKTOP=COSMIC",
            "broken",
        ]
        .map(String::from);
        assert_eq!(
            pick_display_vars(&env, |_, _| true),
            [
                ("WAYLAND_DISPLAY", "wayland-1"),
                ("DISPLAY", ":0"),
                ("XDG_CURRENT_DESKTOP", "COSMIC")
            ]
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
        );
        // A display that fails the check is left out; the rest stay.
        assert_eq!(
            pick_display_vars(&env, |_, _| false),
            [("XDG_CURRENT_DESKTOP", "COSMIC")].map(|(k, v)| (k.to_owned(), v.to_owned()))
        );
    }

    #[test]
    fn displays_are_names_not_paths() {
        let run = Path::new("/run/user/1000");
        let w = |v| display_socket("WAYLAND_DISPLAY", v, run);
        assert_eq!(w("wayland-1"), Some(run.join("wayland-1")));
        for bad in ["/tmp/evil.sock", "../x", "..", ".", "", "a/b", "wayland 1"] {
            assert_eq!(w(bad), None, "{bad}");
        }
        let x = |v| display_socket("DISPLAY", v, run);
        assert_eq!(x(":0"), Some("/tmp/.X11-unix/X0".into()));
        assert_eq!(x(":1.0"), Some("/tmp/.X11-unix/X1".into()));
        for bad in [
            "", ":", "0", "host:0", ":0.", ":a", ":/tmp/x", ":0/../x", ":12345",
        ] {
            assert_eq!(x(bad), None, "{bad}");
        }
        assert_eq!(display_socket("XAUTHORITY", "/tmp/x", run), None);
    }

    #[test]
    fn a_display_is_checked_at_its_socket() {
        let d = Private::new("display");
        let dir = &d.0;
        assert!(!display_ok_in(dir, "WAYLAND_DISPLAY", "wayland-test"));
        let l = std::os::unix::net::UnixListener::bind(dir.join("wayland-test")).unwrap();
        // Ours, so it passes unless this test itself runs under an agent.
        let want = !crate::peer::started_by_agent();
        assert_eq!(display_ok_in(dir, "WAYLAND_DISPLAY", "wayland-test"), want);
        assert!(!display_ok_in(
            dir,
            "WAYLAND_DISPLAY",
            &dir.join("wayland-test").display().to_string()
        ));
        assert!(!display_ok_in(dir, "DISPLAY", "remote:0"));
        drop(l);
    }

    #[test]
    fn a_hung_lookup_is_given_up_on() {
        let t = std::time::Instant::now();
        let r = within(Duration::from_millis(100), || {
            std::thread::sleep(Duration::from_secs(5));
            1
        });
        assert_eq!(r, None);
        assert!(t.elapsed() < Duration::from_secs(2));
        assert_eq!(within(Duration::from_secs(5), || 2), Some(2));
    }

    /// A fresh 0700 folder only this test made, removed when dropped.
    struct Private(std::path::PathBuf);

    impl Private {
        fn new(what: &str) -> Private {
            use std::os::unix::fs::DirBuilderExt;
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .subsec_nanos();
            let p =
                std::env::temp_dir().join(format!("skel-{what}-{}-{nanos}", std::process::id()));
            // `create`, not `create_dir_all`: fails if someone made it first.
            std::fs::DirBuilder::new().mode(0o700).create(&p).unwrap();
            Private(p)
        }
    }

    impl Drop for Private {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    const MODE: &str = "SKEL_TEST_ACTIVATION";

    /// Runs as the activated service: this test binary started again with
    /// `MODE` set to the path it expects. Prints one `RESULT:` line.
    #[test]
    fn as_activated_child() {
        let Ok(expected) = std::env::var(MODE) else {
            return;
        };
        let r = systemd_listener(Path::new(&expected));
        let cleared = std::env::var_os("LISTEN_FDS").is_none();
        let out = match &r {
            Ok(None) => "none".to_owned(),
            Ok(Some(l)) => {
                let cloexec = rustix::io::fcntl_getfd(l)
                    .is_ok_and(|f| f.contains(rustix::io::FdFlags::CLOEXEC));
                format!("ok cloexec={cloexec} cleared={cleared}")
            }
            Err(e) => format!("err {e}"),
        };
        let _ = writeln!(std::io::stdout(), "RESULT:{out}");
    }

    fn child_args() -> [&'static str; 5] {
        [
            "--exact",
            "activation::tests::as_activated_child",
            "--test-threads=1",
            "--nocapture",
            "-q",
        ]
    }

    fn result(out: &std::process::Output) -> String {
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .find_map(|l| l.strip_prefix("RESULT:"))
            .unwrap_or_else(|| panic!("no result: {}", String::from_utf8_lossy(&out.stderr)))
            .to_owned()
    }

    /// Runs the child under `systemd-socket-activate` listening on
    /// `listen`, expecting `expected`; connects to start it.
    fn activate(listen: &[&Path], expected: &Path) -> Option<String> {
        let tool = which("systemd-socket-activate")?;
        let mut cmd = std::process::Command::new(tool);
        for l in listen {
            cmd.arg("-l").arg(l);
        }
        let child = cmd
            .arg(format!("--setenv={MODE}={}", expected.display()))
            .arg(std::env::current_exe().unwrap())
            .args(child_args())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        // Connecting starts the service, as the first `skel` would.
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while std::os::unix::net::UnixStream::connect(listen[0]).is_err() {
            assert!(std::time::Instant::now() < deadline, "no socket");
            std::thread::sleep(Duration::from_millis(20));
        }
        Some(result(&child.wait_with_output().unwrap()))
    }

    #[test]
    fn takes_the_socket_systemd_passes() {
        let d = Private::new("activation");
        let sock = d.0.join("s.sock");
        let Some(got) = activate(&[&sock], &sock) else {
            eprintln!("skipped: no systemd-socket-activate");
            return;
        };
        assert_eq!(got, "ok cloexec=true cleared=true");
    }

    #[test]
    fn refuses_a_socket_somewhere_else() {
        let d = Private::new("activation");
        let sock = d.0.join("s.sock");
        let Some(got) = activate(&[&sock], &d.0.join("other.sock")) else {
            return;
        };
        assert!(got.starts_with("err systemd's socket is at"), "{got}");
    }

    #[test]
    fn refuses_two_sockets() {
        let d = Private::new("activation");
        let (a, b) = (d.0.join("a.sock"), d.0.join("b.sock"));
        let Some(got) = activate(&[&a, &b], &a) else {
            return;
        };
        assert!(
            got.starts_with("err systemd passed more than one socket"),
            "{got}"
        );
    }

    /// The child with `fd` as fd 3 and the given `LISTEN_PID` (`$$` is
    /// the child's own pid), through `sh`.
    fn with_fd3(fd: std::os::fd::OwnedFd, listen_pid: &str) -> String {
        let out = std::process::Command::new("sh")
            .arg("-c")
            .arg(format!(
                "LISTEN_PID={listen_pid} LISTEN_FDS=1 exec \"$0\" \"$@\" 3<&0 0</dev/null"
            ))
            .arg(std::env::current_exe().unwrap())
            .args(child_args())
            .env(MODE, "/nowhere/s.sock")
            .stdin(std::process::Stdio::from(fd))
            .output()
            .unwrap();
        result(&out)
    }

    #[test]
    fn refuses_a_socket_that_isnt_listening() {
        // A connected pair: a Unix stream socket, unnamed, not listening.
        let (a, _b) = std::os::unix::net::UnixStream::pair().unwrap();
        let got = with_fd3(a.into(), "$$");
        assert!(
            got.starts_with("err systemd's socket isn't listening"),
            "{got}"
        );
    }

    #[test]
    fn refuses_a_file_that_isnt_a_socket() {
        let f = std::fs::File::open("/dev/null").unwrap();
        let got = with_fd3(f.into(), "$$");
        assert!(got.starts_with("err systemd's socket:"), "{got}");
    }

    #[test]
    fn ignores_sockets_meant_for_another_process() {
        let (a, _b) = std::os::unix::net::UnixStream::pair().unwrap();
        assert_eq!(with_fd3(a.into(), "1"), "none");
        assert_eq!(
            with_fd3(std::fs::File::open("/dev/null").unwrap().into(), "x"),
            "none"
        );
    }

    fn which(name: &str) -> Option<std::path::PathBuf> {
        std::env::var_os("PATH")
            .iter()
            .flat_map(std::env::split_paths)
            .map(|d| d.join(name))
            .find(|p| p.is_file())
    }
}
