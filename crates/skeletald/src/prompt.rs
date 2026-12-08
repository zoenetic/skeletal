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
use skel_proto::prompt::{Answer, Show, VERSION, shown_hash};

/// How long a prompt may stay open before it counts as "no".
pub const TIMEOUT: Duration = Duration::from_secs(120);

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
pub trait Prompter: Send + Sync + std::fmt::Debug {
    /// `show.id` and `show.version` are filled in by the prompter.
    fn ask(&self, show: Show) -> Result<String, NoAnswer>;
}

/// The real one: a separate program on a private socket pair.
#[derive(Debug)]
pub struct ProcessPrompter {
    pub program: PathBuf,
    pub args: Vec<String>,
    pub env: Vec<(String, String)>,
    pub timeout: Duration,
    one_at_a_time: Mutex<()>,
}

impl ProcessPrompter {
    pub fn new(program: PathBuf) -> ProcessPrompter {
        ProcessPrompter {
            program,
            args: vec![],
            env: vec![],
            timeout: TIMEOUT,
            one_at_a_time: Mutex::new(()),
        }
    }

    fn spawn(&self, theirs: UnixStream) -> Result<Child, NoAnswer> {
        let mut cmd = Command::new(&self.program);
        cmd.args(&self.args)
            .envs(self.env.iter().map(|(k, v)| (k, v)))
            .stdin(Stdio::from(OwnedFd::from(theirs)))
            .stdout(Stdio::null());
        cmd.spawn()
            .map_err(|e| NoAnswer::Unavailable(format!("{}: {e}", self.program.display())))
    }
}

/// Stops the prompt process when the exchange is over, however it ended.
struct Reap(Child);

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
    fn ask(&self, mut show: Show) -> Result<String, NoAnswer> {
        let _one = self.one_at_a_time.lock().unwrap_or_else(|e| e.into_inner());
        show.version = VERSION;
        show.id = random_id()?;
        show.check().map_err(NoAnswer::Invalid)?;
        let sent = serde_json::to_vec(&show).map_err(|_| NoAnswer::Invalid("unencodable"))?;
        let (ours, theirs) =
            UnixStream::pair().map_err(|e| NoAnswer::Unavailable(e.to_string()))?;
        let _child = Reap(self.spawn(theirs)?);
        let _ = ours.set_read_timeout(Some(self.timeout));
        let _ = ours.set_write_timeout(Some(Duration::from_secs(5)));
        let mut conn = Conn::new(ours);
        conn.send(&sent, &[]).map_err(|_| NoAnswer::Dismissed)?;
        let body = match conn.recv() {
            Ok(Some(b)) => b,
            _ => return Err(NoAnswer::Dismissed),
        };
        if conn.take_fds(1).is_ok() {
            return Err(NoAnswer::Mismatch("an answer never carries fds"));
        }
        accept(&sent, &show, &body)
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
            "silent" => std::thread::sleep(Duration::from_secs(30)),
            "badhash" => client::answer(&mut conn, &s, &"0".repeat(64), "purge").unwrap(),
            "badid" => {
                let mut other = s.clone();
                other.id = "someone-else".into();
                client::answer(&mut conn, &other, &hash, "purge").unwrap();
            }
            choice => client::answer(&mut conn, &s, &hash, choice).unwrap(),
        }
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
        slow.timeout = Duration::from_millis(500);
        let started = std::time::Instant::now();
        assert_eq!(slow.ask(show()), Err(NoAnswer::Dismissed));
        assert!(started.elapsed() < Duration::from_secs(10));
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
    fn accept_checks_every_field() {
        let mut s = show();
        s.version = VERSION;
        s.id = "abc".into();
        let sent = serde_json::to_vec(&s).unwrap();
        let good = |choice: &str, id: &str, shown: &str| {
            serde_json::to_vec(&Answer {
                version: VERSION,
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
