//! Dropping keys on screen lock and suspend (ADR-001 Q3, ADR-003).
//!
//! skeletald holds a logind "delay" inhibitor for sleep. When logind says
//! the machine is about to sleep, the keys are dropped first and only then
//! is the inhibitor released, so a sleeping laptop holds nothing in RAM.
//! The login session's `Lock` signal and its `LockedHint` property drop
//! the keys on screen lock. Getting them back silently on screen unlock
//! needs the PAM module (later); until then you run `skel unlock`.

use std::collections::HashMap;

use zbus::MatchRule;
use zbus::blocking::{Connection, MessageIterator};
use zbus::message::Type;
use zbus::zvariant::{OwnedFd, OwnedObjectPath, OwnedValue};

pub const LOGIN1: &str = "org.freedesktop.login1";
pub const MANAGER: &str = "org.freedesktop.login1.Manager";
pub const SESSION: &str = "org.freedesktop.login1.Session";
pub const PATH: &str = "/org/freedesktop/login1";
const PROPS: &str = "org.freedesktop.DBus.Properties";

/// Why the keys were dropped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    Suspend,
    ScreenLock,
}

impl Reason {
    pub fn as_str(self) -> &'static str {
        match self {
            Reason::Suspend => "suspend",
            Reason::ScreenLock => "screen lock",
        }
    }
}

fn inhibit(conn: &Connection) -> zbus::Result<OwnedFd> {
    let reply = conn.call_method(
        Some(LOGIN1),
        PATH,
        Some(MANAGER),
        "Inhibit",
        &("sleep", "Skeletal", "Drop keys before sleep", "delay"),
    )?;
    reply.body().deserialize()
}

/// The login session to watch: `id` (from `$XDG_SESSION_ID`, a terminal
/// start) when given, otherwise the user's graphical session (a systemd
/// user unit has no session of its own).
fn session_path(conn: &Connection, id: Option<String>) -> zbus::Result<OwnedObjectPath> {
    let id = match id.filter(|i| !i.is_empty()) {
        Some(id) => id,
        None => {
            let reply = conn.call_method(
                Some(LOGIN1),
                "/org/freedesktop/login1/session/auto",
                Some(PROPS),
                "Get",
                &(SESSION, "Id"),
            )?;
            let v: OwnedValue = reply.body().deserialize()?;
            String::try_from(v)?
        }
    };
    let reply = conn.call_method(Some(LOGIN1), PATH, Some(MANAGER), "GetSession", &(id,))?;
    reply.body().deserialize()
}

/// Watches logind until the connection ends, calling `drop_keys` before
/// each suspend and on each screen lock. Errors only when setting up.
pub fn watch(
    conn: &Connection,
    session_id: Option<String>,
    mut drop_keys: impl FnMut(Reason),
) -> zbus::Result<()> {
    let rule = MatchRule::builder()
        .msg_type(Type::Signal)
        .sender(LOGIN1)?
        .build();
    // Subscribe before taking the inhibitor, so no signal is missed.
    let signals = MessageIterator::for_match_rule(rule, conn, Some(64))?;
    let mut inhibitor = Some(inhibit(conn)?);
    let session = session_path(conn, session_id).ok();
    if session.is_none() {
        eprintln!("skeletald: no login session found, so keys won't drop on screen lock");
    }
    for msg in signals {
        let Ok(msg) = msg else { continue };
        let h = msg.header();
        let (Some(iface), Some(member), Some(path)) = (h.interface(), h.member(), h.path()) else {
            continue;
        };
        let ours = session
            .as_ref()
            .is_some_and(|s| s.as_str() == path.as_str());
        match (iface.as_str(), member.as_str()) {
            (MANAGER, "PrepareForSleep") => match msg.body().deserialize::<bool>() {
                Ok(true) => {
                    drop_keys(Reason::Suspend);
                    // Done: let the machine sleep.
                    inhibitor = None;
                }
                Ok(false) => {
                    if inhibitor.is_none() {
                        inhibitor = inhibit(conn).ok();
                    }
                }
                Err(_) => {}
            },
            (SESSION, "Lock") if ours => drop_keys(Reason::ScreenLock),
            (PROPS, "PropertiesChanged") if ours => {
                type Changed = (String, HashMap<String, OwnedValue>, Vec<String>);
                if let Ok((i, changed, _)) = msg.body().deserialize::<Changed>()
                    && i == SESSION
                    && changed
                        .get("LockedHint")
                        .and_then(|v| bool::try_from(v).ok())
                        == Some(true)
                {
                    drop_keys(Reason::ScreenLock);
                }
            }
            _ => {}
        }
    }
    drop(inhibitor);
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::io::Read;
    use std::os::fd::AsFd;
    use std::process::{Child, Command, Stdio};
    use std::sync::mpsc;
    use std::time::Duration;

    use zbus::blocking::connection::Builder;
    use zbus::zvariant::{ObjectPath, Value};

    use super::*;

    const OURS: &str = "/org/freedesktop/login1/session/c1";

    struct Bus(Child, std::path::PathBuf);

    impl Drop for Bus {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
            let _ = std::fs::remove_dir_all(&self.1);
        }
    }

    /// A private dbus-daemon, or None when it isn't installed.
    fn bus() -> Option<(Bus, String)> {
        let dir = std::env::temp_dir().join(format!("skel-bus-{}", std::process::id()));
        std::fs::create_dir_all(&dir).ok()?;
        let sock = dir.join("bus");
        let child = Command::new("dbus-daemon")
            .arg("--session")
            .arg(format!("--address=unix:path={}", sock.display()))
            .arg("--nofork")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .ok()?;
        let bus = Bus(child, dir);
        for _ in 0..100 {
            if sock.exists() {
                return Some((bus, format!("unix:path={}", sock.display())));
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        None
    }

    /// Plays logind: hands out inhibitor fds (sending the read ends back to
    /// the test) and answers the session lookups.
    fn fake_logind(addr: &str, fds: mpsc::Sender<std::io::PipeReader>) -> Connection {
        let conn = Builder::address(addr).unwrap().build().unwrap();
        conn.request_name(LOGIN1).unwrap();
        let c = conn.clone();
        std::thread::spawn(move || {
            for msg in MessageIterator::from(&c) {
                let Ok(msg) = msg else { break };
                let h = msg.header();
                if msg.message_type() != Type::MethodCall {
                    continue;
                }
                let member = h.member().map(|m| m.to_string()).unwrap_or_default();
                let _ = match member.as_str() {
                    "Inhibit" => {
                        let (r, w) = std::io::pipe().unwrap();
                        fds.send(r).unwrap();
                        c.reply(&h, &zbus::zvariant::Fd::from(w.as_fd()))
                    }
                    "Get" => c.reply(&h, &Value::from("c1")),
                    "GetSession" => c.reply(&h, &ObjectPath::try_from(OURS).unwrap()),
                    _ => Ok(()),
                };
            }
        });
        conn
    }

    #[test]
    fn drops_keys_on_lock_and_before_sleep() {
        let Some((_bus, addr)) = bus() else {
            eprintln!("skipped: no dbus-daemon");
            return;
        };
        let (fd_tx, fd_rx) = mpsc::channel();
        let logind = fake_logind(&addr, fd_tx);
        let (tx, rx) = mpsc::channel();
        let me = Builder::address(addr.as_str()).unwrap().build().unwrap();
        std::thread::spawn(move || watch(&me, None, |r| tx.send(r).unwrap()));
        let wait = Duration::from_secs(5);
        let mut inhibitor = fd_rx.recv_timeout(wait).unwrap();
        // Give the watcher time to look up its session.
        std::thread::sleep(Duration::from_millis(200));

        let emit = |path: &str,
                    iface: &str,
                    member: &str,
                    body: &dyn Fn(&Connection, &str, &str, &str)| {
            body(&logind, path, iface, member);
        };
        let lock = |c: &Connection, p: &str, i: &str, m: &str| {
            c.emit_signal(None::<&str>, p, i, m, &()).unwrap();
        };
        // Another session locking is none of our business.
        emit("/org/freedesktop/login1/session/c2", SESSION, "Lock", &lock);
        emit(OURS, SESSION, "Lock", &lock);
        assert_eq!(rx.recv_timeout(wait).unwrap(), Reason::ScreenLock);

        let hint = |c: &Connection, p: &str, i: &str, m: &str| {
            let mut changed = HashMap::new();
            changed.insert("LockedHint", Value::from(true));
            c.emit_signal(
                None::<&str>,
                p,
                i,
                m,
                &(SESSION, changed, Vec::<String>::new()),
            )
            .unwrap();
        };
        emit(OURS, PROPS, "PropertiesChanged", &hint);
        assert_eq!(rx.recv_timeout(wait).unwrap(), Reason::ScreenLock);

        let sleep = |start: bool| {
            move |c: &Connection, p: &str, i: &str, m: &str| {
                c.emit_signal(None::<&str>, p, i, m, &start).unwrap();
            }
        };
        emit(PATH, MANAGER, "PrepareForSleep", &sleep(true));
        assert_eq!(rx.recv_timeout(wait).unwrap(), Reason::Suspend);
        // The keys went first, then the inhibitor, so sleep can go ahead.
        let mut b = [0u8; 1];
        assert_eq!(inhibitor.read(&mut b).unwrap(), 0);
        // On wake it takes a new one for next time.
        emit(PATH, MANAGER, "PrepareForSleep", &sleep(false));
        inhibitor = fd_rx.recv_timeout(wait).unwrap();
        drop(inhibitor);
        assert!(rx.try_recv().is_err());
    }
}
