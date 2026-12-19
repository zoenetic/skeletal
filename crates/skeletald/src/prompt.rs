//! Prompts skeletald draws itself (KH-6, K1, V1).
//!
//! skeletald starts the prompt program (`skel-prompt`, installed next to
//! it) with one end of a fresh socket pair as its stdin, sends what to
//! show, and waits for one answer. No other process holds that socket, so
//! an agent can't answer for you by talking to skeletald, and can't learn
//! where to answer either.
//!
//! An answer counts only if it names the prompt's random id, carries the
//! hash of exactly what was sent ([`skel_proto::prompt::shown_hash`]) and
//! picks a choice that was offered. Anything else, a closed socket, a
//! crash or a timeout is "no". One prompt at a time.

use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::time::Duration;

use skel_proto::Conn;
use skel_proto::prompt::{Answer, Kind, Show, VERSION, shown_hash};
use zeroize::Zeroizing;

/// How long a prompt may stay open before it counts as "no". A deadline
/// for the whole exchange, not per read.
pub const TIMEOUT: Duration = Duration::from_secs(120);

/// Most prompts that may wait behind the one on screen. Past that a new
/// one is "no" at once, so a flood of asks can't hold every other gesture
/// for minutes.
pub const MAX_WAITING: usize = 2;

/// Why a prompt gave no usable answer. All of these mean "no".
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NoAnswer {
    /// There's no prompt program, or it couldn't start (no desktop).
    Unavailable(String),
    /// Closed, crashed or timed out without answering.
    Dismissed,
    /// The answer didn't match what was shown. Logged: it means something
    /// other than our prompt answered, or a bug.
    Mismatch(&'static str),
    /// What skeletald asked to show isn't drawable (a bug on our side).
    Invalid(&'static str),
}

impl std::fmt::Display for NoAnswer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NoAnswer::Unavailable(why) => write!(f, "couldn't show a prompt: {why}"),
            NoAnswer::Dismissed => f.write_str("the prompt was closed without an answer"),
            NoAnswer::Mismatch(why) => write!(f, "the prompt's answer didn't match: {why}"),
            NoAnswer::Invalid(why) => write!(f, "bad prompt: {why}"),
        }
    }
}

/// Shows a prompt and returns the id of the choice made.
/// A value typed into an entry prompt.
type Value = Zeroizing<Vec<u8>>;

pub trait Prompter: Send + Sync + std::fmt::Debug {
    /// `show.id` and `show.version` are filled in by the prompter.
    fn ask(&self, show: Show) -> Result<String, NoAnswer>;

    /// Shows a [`Kind::Entry`] prompt and returns the value typed, or
    /// `None` when cancelled. Prompters that can't take a value say so.
    fn ask_value(&self, show: Show) -> Result<Option<Zeroizing<Vec<u8>>>, NoAnswer> {
        let _ = show;
        Err(NoAnswer::Unavailable(
            "this prompt can't take a value".into(),
        ))
    }
}

/// The real one: a separate program on a private socket pair.
#[derive(Debug)]
pub struct ProcessPrompter {
    pub program: PathBuf,
    pub args: Vec<String>,
    pub env: Vec<(String, String)>,
    /// Takes the display variables from the user's service manager at
    /// each prompt, over our own (see [`crate::activation::display_env`]).
    pub display_from_manager: bool,
    pub timeout: Duration,
    one_at_a_time: Mutex<()>,
    /// Prompts on screen or waiting for it.
    queued: std::sync::atomic::AtomicUsize,
}

impl ProcessPrompter {
    pub fn new(program: PathBuf) -> ProcessPrompter {
        ProcessPrompter {
            program,
            args: vec![],
            env: vec![],
            display_from_manager: false,
            timeout: TIMEOUT,
            one_at_a_time: Mutex::new(()),
            queued: Default::default(),
        }
    }

    fn spawn(&self, theirs: UnixStream) -> Result<Child, NoAnswer> {
        let mut cmd = Command::new(&self.program);
        if self.display_from_manager {
            cmd.envs(crate::activation::display_env());
        }
        cmd.args(&self.args)
            .envs(self.env.iter().map(|(k, v)| (k, v)))
            .stdin(Stdio::from(OwnedFd::from(theirs)))
            .stdout(Stdio::null());
        cmd.spawn()
            .map_err(|e| NoAnswer::Unavailable(format!("{}: {e}", self.program.display())))
    }
}

/// Counts a prompt in the queue until it's done.
struct Queued<'a>(&'a std::sync::atomic::AtomicUsize);

impl Drop for Queued<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

/// Shuts the socket at the deadline, however slowly the other end sends.
/// Stops when dropped.
struct Deadline(Option<std::sync::mpsc::Sender<()>>);

impl Deadline {
    fn start(sock: &UnixStream, after: Duration) -> Deadline {
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        if let Ok(sock) = sock.try_clone() {
            std::thread::spawn(move || {
                if let Err(std::sync::mpsc::RecvTimeoutError::Timeout) = rx.recv_timeout(after) {
                    let _ = sock.shutdown(std::net::Shutdown::Both);
                }
            });
        }
        Deadline(Some(tx))
    }
}

impl Drop for Deadline {
    fn drop(&mut self) {
        // Dropping the sender wakes the thread, which then exits.
        self.0.take();
    }
}

/// Stops the prompt process when the exchange is over, however it ended.
struct Reap(Child);

impl Reap {
    /// After the window went away without an answer: whether it failed to
    /// start (crashed, or couldn't reach the display) rather than being
    /// closed. Waits briefly for it to finish exiting.
    fn failed(&mut self) -> Option<String> {
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        loop {
            match self.0.try_wait() {
                // Ended by a signal (logout, a compositor crash) after it
                // may well have opened: just no answer.
                Ok(Some(st)) if st.success() || st.code().is_none() => return None,
                Ok(Some(st)) => return Some(format!("skel-prompt {st}")),
                Ok(None) if std::time::Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(20));
                }
                _ => return None,
            }
        }
    }
}

impl Drop for Reap {
    fn drop(&mut self) {
        if matches!(self.0.try_wait(), Ok(None)) {
            let _ = self.0.kill();
        }
        let _ = self.0.wait();
    }
}

fn random_id() -> Result<String, NoAnswer> {
    let mut b = [0u8; 16];
    skel_core::crypto::fill_random(&mut b)
        .map_err(|_| NoAnswer::Unavailable("no randomness".into()))?;
    Ok(skel_core::ids::base32(&b))
}

/// Checks an answer against the show that was sent (as bytes).
pub fn accept(sent: &[u8], show: &Show, answer: &[u8]) -> Result<String, NoAnswer> {
    let a: Answer =
        serde_json::from_slice(answer).map_err(|_| NoAnswer::Mismatch("not an answer"))?;
    if a.version != VERSION {
        return Err(NoAnswer::Mismatch("wrong version"));
    }
    if a.id != show.id {
        return Err(NoAnswer::Mismatch("wrong prompt id"));
    }
    let want = shown_hash(sent);
    if !bool::from(subtle::ConstantTimeEq::ct_eq(
        a.shown.as_bytes(),
        want.as_bytes(),
    )) {
        return Err(NoAnswer::Mismatch("it drew something else"));
    }
    if !show.choices.iter().any(|c| c.id == a.choice) {
        return Err(NoAnswer::Mismatch("a choice that wasn't offered"));
    }
    Ok(a.choice)
}

impl Prompter for ProcessPrompter {
    fn ask(&self, show: Show) -> Result<String, NoAnswer> {
        if show.kind == Kind::Entry {
            return Err(NoAnswer::Invalid("an entry prompt goes through ask_value"));
        }
        self.exchange(show).map(|(c, _)| c)
    }

    fn ask_value(&self, show: Show) -> Result<Option<Zeroizing<Vec<u8>>>, NoAnswer> {
        if show.kind != Kind::Entry {
            return Err(NoAnswer::Invalid("ask_value needs an entry prompt"));
        }
        let save = show.choices.get(1).map(|c| c.id.clone());
        let (choice, value) = self.exchange(show)?;
        if Some(&choice) == save.as_ref() {
            value
                .map(Some)
                .ok_or(NoAnswer::Mismatch("a save with no value"))
        } else {
            Ok(None)
        }
    }
}

impl ProcessPrompter {
    /// One prompt: show it, read one answer, check it. An entry prompt's
    /// save comes with exactly one fd holding the value; nothing else
    /// carries fds.
    fn exchange(&self, mut show: Show) -> Result<(String, Option<Value>), NoAnswer> {
        use std::sync::atomic::Ordering;
        let ahead = self.queued.fetch_add(1, Ordering::SeqCst);
        let _queued = Queued(&self.queued);
        if ahead > MAX_WAITING {
            return Err(NoAnswer::Unavailable("too many prompts waiting".into()));
        }
        let _one = self.one_at_a_time.lock().unwrap_or_else(|e| e.into_inner());
        show.version = VERSION;
        show.id = random_id()?;
        show.check().map_err(NoAnswer::Invalid)?;
        let sent = serde_json::to_vec(&show).map_err(|_| NoAnswer::Invalid("unencodable"))?;
        let (ours, theirs) =
            UnixStream::pair().map_err(|e| NoAnswer::Unavailable(e.to_string()))?;
        let mut child = Reap(self.spawn(theirs)?);
        let _ = ours.set_read_timeout(Some(self.timeout));
        let _ = ours.set_write_timeout(Some(Duration::from_secs(5)));
        let asked = std::time::Instant::now();
        let _deadline = Deadline::start(&ours, self.timeout);
        let mut conn = Conn::new(ours);
        // No answer: a window that never opened is "unavailable", so the
        // caller hears why, not "not approved".
        let gone = |child: &mut Reap| match child.failed() {
            Some(why) => NoAnswer::Unavailable(why),
            None => NoAnswer::Dismissed,
        };
        if conn.send(&sent, &[]).is_err() {
            return Err(gone(&mut child));
        }
        let body = match conn.recv() {
            Ok(Some(b)) => b,
            // Timed out (the deadline shuts the socket) with the window
            // still up: a no, at once.
            _ if asked.elapsed() >= self.timeout => return Err(NoAnswer::Dismissed),
            // It closed its end, or the socket broke, before the deadline:
            // find out whether it ever started.
            _ => return Err(gone(&mut child)),
        };
        let choice = accept(&sent, &show, &body)?;
        let wants_value =
            show.kind == Kind::Entry && show.choices.get(1).is_some_and(|c| c.id == choice);
        let promised = serde_json::from_slice::<Answer>(&body)
            .ok()
            .and_then(|a| a.value);
        if !wants_value {
            if promised.is_some() || conn.take_fds(1).is_ok() {
                return Err(NoAnswer::Mismatch("an answer never carries fds"));
            }
            return Ok((choice, None));
        }
        if promised != Some(0) {
            return Err(NoAnswer::Mismatch("a save with no value"));
        }
        let fds = conn
            .take_fds(1)
            .map_err(|_| NoAnswer::Mismatch("a save with no value"))?;
        if conn.take_fds(1).is_ok() {
            return Err(NoAnswer::Mismatch("an answer carries one value"));
        }
        let fd = fds
            .into_iter()
            .next()
            .ok_or(NoAnswer::Mismatch("a save with no value"))?;
        let value = skel_proto::secret::from_fd(&fd)
            .map_err(|_| NoAnswer::Mismatch("the value couldn't be read"))?;
        Ok((choice, Some(value)))
    }
}

/// Used when no prompt program is installed: every prompt is "no", with a
/// reason the caller can pass on.
#[derive(Debug)]
pub struct NoPrompter(pub String);

impl Prompter for NoPrompter {
    fn ask(&self, _show: Show) -> Result<String, NoAnswer> {
        Err(NoAnswer::Unavailable(self.0.clone()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use skel_proto::prompt::{Choice, Kind, client};
    use std::os::fd::AsFd;

    fn show() -> Show {
        Show {
            version: 0,
            id: String::new(),
            kind: Kind::Confirm,
            title: "Purge old versions of work/stripe?".into(),
            detail: None,
            command: None,
            names: vec!["work/stripe".into()],
            from: "terminal skel (pid 1)".into(),
            choices: vec![
                Choice {
                    id: "cancel".into(),
                    label: "Cancel".into(),
                    primary: false,
                    danger: false,
                },
                Choice {
                    id: "purge".into(),
                    label: "Purge".into(),
                    primary: false,
                    danger: true,
                },
            ],
        }
    }

    const MODE: &str = "SKEL_TEST_PROMPT_MODE";

    /// Runs as the prompt program: this test binary started again with
    /// `MODE` set. Without it, it does nothing.
    #[test]
    fn as_prompt_child() {
        let Ok(mode) = std::env::var(MODE) else {
            return;
        };
        let mut conn = client::from_stdin().unwrap();
        let (s, hash) = client::read_show(&mut conn).unwrap();
        match mode.as_str() {
            "close" => {}
            "crash" => panic!("test: can't reach the display"),
            "signal" => std::process::abort(),
            "silent" => std::thread::sleep(Duration::from_secs(30)),
            "badhash" => client::answer(&mut conn, &s, &"0".repeat(64), "purge").unwrap(),
            "withfd" => {
                let a = Answer {
                    version: VERSION,
                    value: None,
                    id: s.id.clone(),
                    shown: hash,
                    choice: "purge".into(),
                };
                let body = serde_json::to_vec(&a).unwrap();
                let fd = std::io::stdin();
                conn.send(&body, &[fd.as_fd()]).unwrap();
            }
            "drip" => {
                // Sends a frame one byte at a time, each just inside the
                // read timeout.
                let a = Answer {
                    version: VERSION,
                    value: None,
                    id: s.id.clone(),
                    shown: hash,
                    choice: "purge".into(),
                };
                let body = serde_json::to_vec(&a).unwrap();
                let mut sock = std::os::unix::net::UnixStream::from(
                    std::io::stdin().as_fd().try_clone_to_owned().unwrap(),
                );
                // The framed bytes, as a Conn would send them.
                let (a, mut b) = std::os::unix::net::UnixStream::pair().unwrap();
                Conn::new(a).send(&body, &[]).unwrap();
                b.set_nonblocking(true).unwrap();
                let mut frame = Vec::new();
                let _ = std::io::Read::read_to_end(&mut b, &mut frame);
                for b in frame {
                    if std::io::Write::write_all(&mut sock, &[b]).is_err() {
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(300));
                }
            }
            "badid" => {
                let mut other = s.clone();
                other.id = "someone-else".into();
                client::answer(&mut conn, &other, &hash, "purge").unwrap();
            }
            "entry" => client::answer_value(&mut conn, &s, &hash, "save", b"typed").unwrap(),
            // A save without the value, or a cancel that sends one.
            "entry-nofd" => client::answer(&mut conn, &s, &hash, "save").unwrap(),
            "entry-cancelfd" => {
                client::answer_value(&mut conn, &s, &hash, "cancel", b"typed").unwrap();
            }
            choice => client::answer(&mut conn, &s, &hash, choice).unwrap(),
        }
    }

    fn entry() -> Show {
        let mut s = show();
        s.kind = Kind::Entry;
        s.title = "Value for work/stripe#value".into();
        s.choices[1] = Choice {
            id: "save".into(),
            label: "Save".into(),
            primary: true,
            danger: false,
        };
        s
    }

    #[test]
    fn entry_values_come_by_fd_with_save_only() {
        let v = prompter("entry").ask_value(entry()).unwrap();
        assert_eq!(v.as_deref().map(Vec::as_slice), Some(&b"typed"[..]));
        assert_eq!(prompter("cancel").ask_value(entry()), Ok(None));
        assert!(matches!(
            prompter("entry-nofd").ask_value(entry()),
            Err(NoAnswer::Mismatch(_))
        ));
        assert!(matches!(
            prompter("entry-cancelfd").ask_value(entry()),
            Err(NoAnswer::Mismatch(_))
        ));
        // The kinds don't mix.
        assert!(matches!(
            prompter("save").ask(entry()),
            Err(NoAnswer::Invalid(_))
        ));
        assert!(matches!(
            prompter("purge").ask_value(show()),
            Err(NoAnswer::Invalid(_))
        ));
    }

    fn prompter(mode: &str) -> ProcessPrompter {
        let mut p = ProcessPrompter::new(std::env::current_exe().unwrap());
        p.args = vec![
            "--exact".into(),
            "prompt::tests::as_prompt_child".into(),
            "--test-threads=1".into(),
            "-q".into(),
        ];
        p.env = vec![(MODE.into(), mode.into())];
        p.timeout = Duration::from_secs(5);
        p
    }

    #[test]
    fn answers_go_through_the_private_socket() {
        assert_eq!(prompter("purge").ask(show()), Ok("purge".into()));
        assert_eq!(prompter("cancel").ask(show()), Ok("cancel".into()));
    }

    #[test]
    fn anything_else_is_no() {
        assert_eq!(prompter("close").ask(show()), Err(NoAnswer::Dismissed));
        // A window that crashed before answering says so: it isn't a no
        // from the person.
        assert!(matches!(
            prompter("crash").ask(show()),
            Err(NoAnswer::Unavailable(why)) if why.starts_with("skel-prompt exit")
        ));
        // Ended by a signal: it may have been showing, so just no answer.
        assert_eq!(prompter("signal").ask(show()), Err(NoAnswer::Dismissed));
        assert!(matches!(
            prompter("badhash").ask(show()),
            Err(NoAnswer::Mismatch(_))
        ));
        assert!(matches!(
            prompter("badid").ask(show()),
            Err(NoAnswer::Mismatch(_))
        ));
        assert!(matches!(
            prompter("everything").ask(show()),
            Err(NoAnswer::Mismatch(_))
        ));
        let mut slow = prompter("silent");
        slow.timeout = Duration::from_millis(200);
        let started = std::time::Instant::now();
        assert_eq!(slow.ask(show()), Err(NoAnswer::Dismissed));
        // No wait for a window that's still open.
        assert!(started.elapsed() < Duration::from_millis(1500));
        assert!(
            matches!(prompter("withfd").ask(show()), Err(NoAnswer::Mismatch(_))),
            "an answer never carries fds"
        );
        // A deadline for the whole exchange, not per read.
        let mut drip = prompter("drip");
        drip.timeout = Duration::from_secs(1);
        let started = std::time::Instant::now();
        assert_eq!(drip.ask(show()), Err(NoAnswer::Dismissed));
        assert!(started.elapsed() < Duration::from_secs(5));
        let missing = ProcessPrompter::new("/nonexistent/skel-prompt".into());
        assert!(matches!(missing.ask(show()), Err(NoAnswer::Unavailable(_))));
        let mut bad = show();
        bad.choices.clear();
        assert!(matches!(
            prompter("purge").ask(bad),
            Err(NoAnswer::Invalid(_))
        ));
    }

    #[test]
    fn a_flood_of_prompts_is_turned_away() {
        let p = std::sync::Arc::new({
            let mut p = prompter("silent");
            p.timeout = Duration::from_secs(2);
            p
        });
        let held: Vec<_> = (0..=MAX_WAITING)
            .map(|_| {
                let p = p.clone();
                std::thread::spawn(move || p.ask(show()))
            })
            .collect();
        while p.queued.load(std::sync::atomic::Ordering::SeqCst) <= MAX_WAITING {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(
            p.ask(show()),
            Err(NoAnswer::Unavailable("too many prompts waiting".into()))
        );
        for h in held {
            assert_eq!(h.join().unwrap(), Err(NoAnswer::Dismissed));
        }
    }

    #[test]
    fn accept_checks_every_field() {
        let mut s = show();
        s.version = VERSION;
        s.id = "abc".into();
        let sent = serde_json::to_vec(&s).unwrap();
        let good = |choice: &str, id: &str, shown: &str| {
            serde_json::to_vec(&Answer {
                version: VERSION,
                value: None,
                id: id.into(),
                shown: shown.into(),
                choice: choice.into(),
            })
            .unwrap()
        };
        let h = shown_hash(&sent);
        assert_eq!(
            accept(&sent, &s, &good("purge", "abc", &h)),
            Ok("purge".into())
        );
        assert!(accept(&sent, &s, &good("purge", "abd", &h)).is_err());
        assert!(accept(&sent, &s, &good("yes", "abc", &h)).is_err());
        assert!(accept(&sent, &s, &good("purge", "abc", &h[1..])).is_err());
        assert!(accept(&sent, &s, b"{}").is_err());
        assert_eq!(
            NoPrompter("none".into()).ask(show()),
            Err(NoAnswer::Unavailable("none".into()))
        );
    }
}
