//! skeletald: listens on `$XDG_RUNTIME_DIR/skeletal/skeletald.sock`.

use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::sync::{Arc, Mutex};

use skel_chip::Argon2Params;
use skeletald::home::Home;
use skeletald::keyholder::{Config, Keyholder};
use skeletald::server::Server;
use skeletald::session;

fn fail(msg: &str) -> ! {
    eprintln!("skeletald: {msg}");
    std::process::exit(1)
}

/// Drops the keys on screen lock and suspend, in the background.
fn watch_session(keyholder: Arc<Mutex<Keyholder>>) {
    std::thread::spawn(move || {
        let drop_keys = |why: session::Reason| {
            let mut kh = keyholder.lock().unwrap_or_else(|e| e.into_inner());
            if kh.is_unlocked() {
                kh.lock();
                eprintln!("skeletald: locked ({})", why.as_str());
            }
        };
        let res = zbus::blocking::Connection::system()
            .and_then(|c| session::watch(&c, std::env::var("XDG_SESSION_ID").ok(), drop_keys));
        if let Err(e) = res {
            eprintln!(
                "skeletald: can't reach logind, so keys won't drop on screen lock or suspend: {e}"
            );
        }
    });
}

fn main() {
    // Nothing we create should be readable by anyone else.
    rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o077));
    let home = Home::from_env().unwrap_or_else(|| fail("can't find the home folder (set HOME)"));
    let socket = match std::env::args_os().nth(1) {
        Some(a) if a == "--socket" => std::env::args_os().nth(2).map(Into::into),
        Some(_) => fail("usage: skeletald [--socket PATH]"),
        None => skel_proto::paths::socket(),
    }
    .unwrap_or_else(|| fail("XDG_RUNTIME_DIR isn't set"));
    let dir = socket.parent().unwrap_or_else(|| fail("bad socket path"));
    skel_store::folder::make_dir(dir)
        .unwrap_or_else(|e| fail(&format!("can't create {}: {e}", dir.display())));
    let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
    // A stale socket from a previous run: only remove it if nobody answers.
    if socket.exists() {
        if std::os::unix::net::UnixStream::connect(&socket).is_ok() {
            fail("skeletald is already running");
        }
        let _ = std::fs::remove_file(&socket);
    }
    let listener = UnixListener::bind(&socket)
        .unwrap_or_else(|e| fail(&format!("can't listen on {}: {e}", socket.display())));
    let skel_exe = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join("skel")))
        .and_then(|p| std::fs::canonicalize(p).ok())
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|| {
            // Without it nobody can be a terminal caller: refuse to start
            // rather than run with an empty match.
            fail("can't find the skel binary next to skeletald")
        });
    let keyholder = Arc::new(Mutex::new(Keyholder::new(Config {
        home,
        argon2: Argon2Params::DEFAULT,
    })));
    watch_session(Arc::clone(&keyholder));
    let server = Server {
        keyholder,
        skel_exe,
        uid: rustix::process::getuid().as_raw(),
    };
    if let Err(e) = server.serve(listener) {
        fail(&e.to_string());
    }
}
