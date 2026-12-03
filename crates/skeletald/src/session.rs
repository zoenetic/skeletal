//! Dropping keys on screen lock and suspend (ADR-001 Q3, ADR-003).
//!
//! skeletald holds a logind "delay" inhibitor for sleep. When logind says
//! the machine is about to sleep, the keys are dropped first and only then
//! is the inhibitor released, so a sleeping laptop holds nothing in RAM.
//! The login session's `Lock` signal and its `LockedHint` property drop
//! the keys on screen lock. Getting them back silently on screen unlock
//! needs the PAM module (later); until then you run `skel unlock`.

use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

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

/// How long a key drop waits for a running request before leaving the
/// drop to that request. Under logind's default 5 s inhibitor delay.
pub const DROP_WAIT: Duration = Duration::from_secs(3);

/// How often a missing inhibitor or session is looked for again.
const RETRY: Duration = Duration::from_secs(30);

/// Drops the keys. A request may be holding the keyholder (an unlock runs
/// Argon2), so this marks the drop as pending first, which every request
/// checks before and after it runs, then waits up to `wait` to do it
/// itself. Returns whether the keys were held and are now gone; `false`
/// with the mark still set means the running request will drop them as it
/// ends.
pub fn drop_keys<K: Lockable>(
    keyholder: &Mutex<K>,
    pending: &AtomicBool,
    wait: Duration,
) -> Option<bool> {
    pending.store(true, Ordering::SeqCst);
    let until = Instant::now() + wait;
    loop {
        match keyholder.try_lock() {
            Ok(mut kh) => return Some(apply_pending(&mut *kh, pending)),
            Err(std::sync::TryLockError::Poisoned(e)) => {
                return Some(apply_pending(&mut *e.into_inner(), pending));
            }
            Err(std::sync::TryLockError::WouldBlock) if Instant::now() < until => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(std::sync::TryLockError::WouldBlock) => return None,
        }
    }
}

/// Carries out a pending drop; true if keys were held and are now gone.
/// Requests call this with the keyholder held, before and after they run,
/// so an unlock that finishes after the drop was asked for doesn't leave
/// keys in memory.
pub fn apply_pending<K: Lockable>(kh: &mut K, pending: &AtomicBool) -> bool {
    if pending.swap(false, Ordering::SeqCst) && kh.is_unlocked() {
        kh.lock();
        return true;
    }
    false
}

/// What a key drop needs from the keyholder.
pub trait Lockable {
    fn is_unlocked(&self) -> bool;
    fn lock(&mut self);
}

impl Lockable for crate::keyholder::Keyholder {
    fn is_unlocked(&self) -> bool {
        crate::keyholder::Keyholder::is_unlocked(self)
    }
    fn lock(&mut self) {
        crate::keyholder::Keyholder::lock(self);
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

/// The session to watch: the given id, falling back to the graphical
/// session when that id doesn't resolve. Logs why when `loud`.
fn find_session(conn: &Connection, id: Option<&str>, loud: bool) -> Option<OwnedObjectPath> {
    if let Some(id) = id.filter(|i| !i.is_empty()) {
        match session_path(conn, Some(id.to_owned())) {
            Ok(p) => return Some(p),
            Err(e) if loud => {
                eprintln!(
                    "skeletald: login session {id} not found ({e}); trying the graphical session"
                );
            }
            Err(_) => {}
        }
    }
    match session_path(conn, None) {
        Ok(p) => Some(p),
        Err(e) => {
            if loud {
                eprintln!(
                    "skeletald: no login session found ({e}), so keys won't drop on screen lock yet; will keep looking"
                );
            }
            None
        }
    }
}

fn take_inhibitor(conn: &Connection, loud: bool) -> Option<OwnedFd> {
    match inhibit(conn) {
        Ok(fd) => Some(fd),
        Err(e) => {
            if loud {
                eprintln!(
                    "skeletald: couldn't get logind to wait for skeletald before sleep ({e}); keys may still be in memory when the machine sleeps; will keep trying"
                );
            }
            None
        }
    }
}

/// Watches logind, calling `drop_keys` before each suspend and on each
/// screen lock. Only returns on error: when setting up fails or when the
/// connection ends, so the caller can say so and reconnect.
pub fn watch(
    conn: &Connection,
    session_id: Option<String>,
    drop_keys: impl FnMut(Reason),
) -> zbus::Result<()> {
    watch_every(conn, session_id, RETRY, drop_keys)
}

/// What `watch` couldn't get at first and keeps trying for.
struct Held {
    session: Option<OwnedObjectPath>,
    inhibitor: Option<OwnedFd>,
    /// Between PrepareForSleep(true) and (false): no new inhibitor then.
    asleep: bool,
}

fn watch_every(
    conn: &Connection,
    session_id: Option<String>,
    retry: Duration,
    mut drop_keys: impl FnMut(Reason),
) -> zbus::Result<()> {
    let rule = MatchRule::builder()
        .msg_type(Type::Signal)
        .sender(LOGIN1)?
        .build();
    // Subscribe before taking the inhibitor, so no signal is missed.
    let signals = MessageIterator::for_match_rule(rule, conn, Some(64))?;
    let held = Mutex::new(Held {
        inhibitor: take_inhibitor(conn, true),
        session: find_session(conn, session_id.as_deref(), true),
        asleep: false,
    });
    let held = &held;
    let lock = || {
        held.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    };
    let stop = AtomicBool::new(false);
    std::thread::scope(|s| {
        // On a timer, not on the next signal: a quiet bus could otherwise
        // leave the machine sleeping with keys in RAM for hours.
        let retrier = s.spawn(|| {
            while !stop.load(Ordering::Acquire) {
                std::thread::park_timeout(retry);
                if stop.load(Ordering::Acquire) {
                    break;
                }
                let mut h = lock();
                if h.session.is_none() {
                    h.session = find_session(conn, session_id.as_deref(), false);
                }
                if h.inhibitor.is_none() && !h.asleep {
                    h.inhibitor = take_inhibitor(conn, false);
                }
            }
        });
        for msg in signals {
            let Ok(msg) = msg else { continue };
            let h = msg.header();
            let (Some(iface), Some(member), Some(path)) = (h.interface(), h.member(), h.path())
            else {
                continue;
            };
            let ours = lock()
                .session
                .as_ref()
                .is_some_and(|s| s.as_str() == path.as_str());
            match (iface.as_str(), member.as_str()) {
                (MANAGER, "PrepareForSleep") => match msg.body().deserialize::<bool>() {
                    Ok(true) => {
                        lock().asleep = true;
                        drop_keys(Reason::Suspend);
                        // Done: let the machine sleep.
                        lock().inhibitor = None;
                    }
                    Ok(false) => {
                        let mut h = lock();
                        h.asleep = false;
                        if h.inhibitor.is_none() {
                            h.inhibitor = take_inhibitor(conn, true);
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
        stop.store(true, Ordering::Release);
        retrier.thread().unpark();
    });
    lock().inhibitor = None;
    Err(zbus::Error::Failure(
        "the system bus connection ended".to_owned(),
    ))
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

    /// A private dbus-daemon. Without one the dbus tests skip, unless
    /// `SKEL_REQUIRE_DBUS` is set (CI sets it), when they fail instead.
    fn bus() -> Option<(Bus, String)> {
        let b = start_bus();
        if b.is_none() && std::env::var_os("SKEL_REQUIRE_DBUS").is_some() {
            panic!("dbus-daemon is needed for this test (SKEL_REQUIRE_DBUS is set)");
        }
        b
    }

    fn start_bus() -> Option<(Bus, String)> {
        static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "skel-bus-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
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
        fake_logind_with(addr, fds, true)
    }

    fn fake_logind_with(
        addr: &str,
        fds: mpsc::Sender<std::io::PipeReader>,
        inhibit_ok: bool,
    ) -> Connection {
        let on = |b| std::sync::Arc::new(AtomicBool::new(b));
        fake_logind_switched(addr, fds, on(inhibit_ok), on(true))
    }

    /// `inhibit_ok` and `session_ok` can be flipped while it runs.
    fn fake_logind_switched(
        addr: &str,
        fds: mpsc::Sender<std::io::PipeReader>,
        inhibit_ok: std::sync::Arc<AtomicBool>,
        session_ok: std::sync::Arc<AtomicBool>,
    ) -> Connection {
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
                    "Inhibit" if !inhibit_ok.load(Ordering::SeqCst) => {
                        c.reply_error(&h, "org.freedesktop.DBus.Error.AccessDenied", &"not today")
                    }
                    "Inhibit" => {
                        let (r, w) = std::io::pipe().unwrap();
                        fds.send(r).unwrap();
                        c.reply(&h, &zbus::zvariant::Fd::from(w.as_fd()))
                    }
                    "Get" | "GetSession" if !session_ok.load(Ordering::SeqCst) => {
                        c.reply_error(&h, "org.freedesktop.login1.NoSessionForPID", &"not yet")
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

    #[derive(Default)]
    struct FakeKeys(bool);

    impl Lockable for FakeKeys {
        fn is_unlocked(&self) -> bool {
            self.0
        }
        fn lock(&mut self) {
            self.0 = false;
        }
    }

    #[test]
    fn a_busy_keyholder_drops_the_keys_when_its_request_ends() {
        let kh = Mutex::new(FakeKeys(true));
        let pending = AtomicBool::new(false);
        // Nobody holds it: the keys go at once.
        assert_eq!(drop_keys(&kh, &pending, DROP_WAIT), Some(true));
        assert!(!pending.load(Ordering::SeqCst));
        assert_eq!(drop_keys(&kh, &pending, DROP_WAIT), Some(false));

        // A request (an unlock, say) holds it past the wait.
        kh.lock().unwrap().0 = true;
        let guard = kh.lock().unwrap();
        assert_eq!(drop_keys(&kh, &pending, Duration::from_millis(50)), None);
        assert!(pending.load(Ordering::SeqCst));
        // The request checks on its way out and drops them.
        let mut guard = guard;
        assert!(apply_pending(&mut *guard, &pending));
        assert!(!guard.0);
        assert!(!pending.load(Ordering::SeqCst));
    }

    #[test]
    fn ignores_what_is_not_a_lock_or_sleep() {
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
        let _inhibitor = fd_rx.recv_timeout(wait).unwrap();
        std::thread::sleep(Duration::from_millis(200));

        let props = |c: &Connection, iface: &str, hint: bool| {
            let mut changed = HashMap::new();
            changed.insert("LockedHint", Value::from(hint));
            c.emit_signal(
                None::<&str>,
                OURS,
                PROPS,
                "PropertiesChanged",
                &(iface, changed, Vec::<String>::new()),
            )
            .unwrap();
        };
        // Unlocking, or another interface's LockedHint, isn't a lock.
        props(&logind, SESSION, false);
        props(&logind, "org.example.Other", true);
        // A PrepareForSleep with the wrong body is ignored.
        logind
            .emit_signal(None::<&str>, PATH, MANAGER, "PrepareForSleep", &"yes")
            .unwrap();
        // Something that isn't logind can't drop the keys, even on the
        // right path and interface.
        let stranger = Builder::address(addr.as_str()).unwrap().build().unwrap();
        stranger
            .emit_signal(None::<&str>, OURS, SESSION, "Lock", &())
            .unwrap();
        stranger
            .emit_signal(None::<&str>, PATH, MANAGER, "PrepareForSleep", &true)
            .unwrap();
        // Signals arrive in order, so if any of the above had dropped the
        // keys it would show up before this one.
        logind
            .emit_signal(None::<&str>, PATH, MANAGER, "PrepareForSleep", &true)
            .unwrap();
        assert_eq!(rx.recv_timeout(wait).unwrap(), Reason::Suspend);
        std::thread::sleep(Duration::from_millis(200));
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn keeps_watching_without_an_inhibitor_and_errors_when_the_bus_goes() {
        let Some((bus, addr)) = bus() else {
            eprintln!("skipped: no dbus-daemon");
            return;
        };
        let (fd_tx, _fd_rx) = mpsc::channel();
        let logind = fake_logind_with(&addr, fd_tx, false);
        let (tx, rx) = mpsc::channel();
        let (done_tx, done_rx) = mpsc::channel();
        let me = Builder::address(addr.as_str()).unwrap().build().unwrap();
        std::thread::spawn(move || {
            let r = watch(&me, None, |r| tx.send(r).unwrap());
            done_tx.send(r.is_err()).unwrap();
        });
        let wait = Duration::from_secs(5);
        std::thread::sleep(Duration::from_millis(300));
        // No inhibitor, but screen lock still works.
        logind
            .emit_signal(None::<&str>, OURS, SESSION, "Lock", &())
            .unwrap();
        assert_eq!(rx.recv_timeout(wait).unwrap(), Reason::ScreenLock);
        // The bus going away is an error the caller sees, not a quiet stop.
        drop(bus);
        assert!(done_rx.recv_timeout(wait).unwrap());
    }

    #[test]
    fn retries_on_a_timer_without_waiting_for_a_signal() {
        let Some((_bus, addr)) = bus() else {
            eprintln!("skipped: no dbus-daemon");
            return;
        };
        let inhibit_ok = std::sync::Arc::new(AtomicBool::new(false));
        let session_ok = std::sync::Arc::new(AtomicBool::new(false));
        let (fd_tx, fd_rx) = mpsc::channel();
        let logind = fake_logind_switched(&addr, fd_tx, inhibit_ok.clone(), session_ok.clone());
        let (tx, rx) = mpsc::channel();
        let me = Builder::address(addr.as_str()).unwrap().build().unwrap();
        std::thread::spawn(move || {
            let _ = watch_every(&me, None, Duration::from_millis(100), |r| {
                tx.send(r).unwrap()
            });
        });
        std::thread::sleep(Duration::from_millis(300));
        // Without a session, a lock isn't ours yet.
        logind
            .emit_signal(None::<&str>, OURS, SESSION, "Lock", &())
            .unwrap();
        assert!(rx.recv_timeout(Duration::from_millis(300)).is_err());
        // logind comes good; with no signal on the bus, both arrive.
        inhibit_ok.store(true, Ordering::SeqCst);
        session_ok.store(true, Ordering::SeqCst);
        let _inhibitor = fd_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        std::thread::sleep(Duration::from_millis(300));
        logind
            .emit_signal(None::<&str>, OURS, SESSION, "Lock", &())
            .unwrap();
        assert_eq!(
            rx.recv_timeout(Duration::from_secs(5)).unwrap(),
            Reason::ScreenLock
        );
    }
}
