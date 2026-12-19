//! skeletald: listens on `$XDG_RUNTIME_DIR/skeletal/skeletald.sock`, or
//! takes that socket from systemd when `skeletald.socket` started it.

use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use skel_chip::Argon2Params;
use skeletald::home::Home;
use skeletald::keyholder::{Config, Keyholder};
use skeletald::prompt::{NoPrompter, ProcessPrompter, Prompter};
use skeletald::server::Server;
use skeletald::session;

fn fail(msg: &str) -> ! {
    eprintln!("skeletald: {msg}");
    std::process::exit(1)
}

/// Drops the keys on screen lock and suspend, in the background. If the
/// bus goes away it says so and reconnects, backing off up to 5 minutes.
fn watch_session(keyholder: Arc<Mutex<Keyholder>>, pending: Arc<AtomicBool>) {
    std::thread::spawn(move || {
        let mut backoff = Duration::from_secs(5);
        loop {
            let drop_keys = |why: session::Reason| match session::drop_keys(
                &keyholder,
                &pending,
                session::DROP_WAIT,
            ) {
                Some(true) => eprintln!("skeletald: locked ({})", why.as_str()),
                Some(false) => {}
                None => eprintln!(
                    "skeletald: a request is still running; keys drop as soon as it ends ({})",
                    why.as_str()
                ),
            };
            let started = Instant::now();
            let res = zbus::blocking::Connection::system()
                .and_then(|c| session::watch(&c, std::env::var("XDG_SESSION_ID").ok(), drop_keys));
            if let Err(e) = res {
                eprintln!(
                    "skeletald: lost logind ({e}), so keys won't drop on screen lock or suspend until it's back; retrying in {}s",
                    backoff.as_secs()
                );
            }
            if started.elapsed() > Duration::from_secs(600) {
                backoff = Duration::from_secs(5);
            }
            std::thread::sleep(backoff);
            backoff = (backoff * 2).min(Duration::from_secs(300));
        }
    });
}

/// Makes the socket ourselves (started by `skel` or by hand).
fn listen(socket: &std::path::Path, dir: &std::path::Path) -> UnixListener {
    skel_store::folder::make_dir(dir)
        .unwrap_or_else(|e| fail(&format!("can't create {}: {e}", dir.display())));
    let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
    // A stale socket from a previous run: only remove it if nobody answers.
    if socket.exists() {
        if std::os::unix::net::UnixStream::connect(socket).is_ok() {
            fail("skeletald is already running");
        }
        let _ = std::fs::remove_file(socket);
    }
    UnixListener::bind(socket)
        .unwrap_or_else(|e| fail(&format!("can't listen on {}: {e}", socket.display())))
}

fn main() {
    // Checked first, while /proc/self is still ours to read as usual.
    if skeletald::peer::started_by_agent() {
        eprintln!(
            "skeletald: started from an agent's session; start it from your own terminal, or with `systemctl --user start skeletald`"
        );
        std::process::exit(skel_proto::EXIT_UNDER_AGENT);
    }
    // Same-user programs (an agent among them) can't ptrace us or read our
    // memory through /proc/<pid>/mem, and we never leave a core dump with
    // keys in it (security review L5). Yama's ptrace_scope=1 already stops
    // most of this; this also covers distros that ship 0.
    if let Err(e) =
        rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable)
    {
        fail(&format!(
            "can't stop other programs reading this one's memory ({e})"
        ));
    }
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
    // From systemd: the socket unit made the folder (0700) and the socket,
    // and holds them between runs, so there's nothing to clean up.
    let activated = skeletald::activation::systemd_listener(&socket)
        .unwrap_or_else(|e| fail(&format!("{e}; check skeletald.socket")));
    let from_systemd = activated.is_some();
    let listener = match activated {
        Some(l) => l,
        None => listen(&socket, dir),
    };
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
    // Refuse to start without an audit log rather than run unlogged.
    let audit = keyholder
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .audit_log()
        .unwrap_or_else(|e| fail(&format!("can't open the audit log: {e}")));
    let drop_pending = Arc::new(AtomicBool::new(false));
    watch_session(Arc::clone(&keyholder), Arc::clone(&drop_pending));
    // Skeletal's own prompts come from skel-prompt, installed next to us.
    let prompter: Arc<dyn Prompter> = match std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join("skel-prompt")))
        .filter(|p| p.exists())
    {
        Some(p) => {
            let mut p = ProcessPrompter::new(p);
            // Started by systemd, maybe before the desktop: find its
            // display each time a prompt opens.
            p.display_from_manager = from_systemd;
            Arc::new(p)
        }
        None => Arc::new(NoPrompter(
            "skel-prompt isn't installed next to skeletald".into(),
        )),
    };
    let refusals = Arc::new(skeletald::server::Refusals::default());
    {
        // Writes held-back failure counts even when no call comes in.
        let (audit, refusals) = (Arc::clone(&audit), Arc::clone(&refusals));
        std::thread::spawn(move || {
            loop {
                std::thread::sleep(std::time::Duration::from_secs(60));
                if let Err(e) = skeletald::server::flush_refusals(&audit, &refusals) {
                    eprintln!("skeletald: couldn't write the audit log: {e}");
                }
            }
        });
    }
    // The panel applet, the popup and the language server, installed
    // next to us.
    let beside = |name: &str| -> Vec<String> {
        std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.join(name)))
            .and_then(|p| p.canonicalize().ok())
            .map(|p| p.display().to_string())
            .into_iter()
            .collect()
    };
    let helpers = skel_core::policy::Helpers {
        applet: beside("skel-applet"),
        popup: beside("skel-popup"),
        lsp: beside("skel-lsp"),
    };
    let server = Server {
        keyholder,
        helpers,
        audit,
        prompter,
        refusals,
        drop_pending,
        skel_exe,
        uid: rustix::process::getuid().as_raw(),
    };
    if let Err(e) = server.serve(listener) {
        fail(&e.to_string());
    }
}
