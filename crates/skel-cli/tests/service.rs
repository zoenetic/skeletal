//! `skel` against a real skeletald, in a throwaway home.
//!
//! Needs `script` (util-linux) for a terminal, and skeletald built next to
//! skel (`cargo test --workspace` does both); skipped otherwise. Run from
//! inside an agent, every value call must be refused, so that's what this
//! checks there; anywhere else it runs the whole flow.
#![allow(clippy::unwrap_used)]

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

struct Env {
    root: PathBuf,
}

impl Env {
    fn new() -> Env {
        let root = std::env::temp_dir().join(format!("skel-cli-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("home")).unwrap();
        std::fs::create_dir_all(root.join("run")).unwrap();
        Env { root }
    }

    fn cmd(&self, args: &[&str]) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_skel"));
        c.args(args)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", self.root.join("home"))
            .env("XDG_RUNTIME_DIR", self.root.join("run"));
        c
    }

    fn run(&self, args: &[&str], stdin: &[u8]) -> Output {
        let mut c = self.cmd(args);
        let mut child = c
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(stdin).unwrap();
        child.wait_with_output().unwrap()
    }

    /// Runs with a terminal (for password prompts), via `script`.
    fn run_tty(&self, args: &str, input: &str) -> Output {
        let line = format!("{} {args}", env!("CARGO_BIN_EXE_skel"));
        let mut c = Command::new("script");
        c.args(["-qec", &line, "/dev/null"])
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", self.root.join("home"))
            .env("XDG_RUNTIME_DIR", self.root.join("run"));
        let mut child = c
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(input.as_bytes())
            .unwrap();
        child.wait_with_output().unwrap()
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        // Stop the skeletald this test started.
        if let Ok(pid) = std::fs::read_to_string(self.root.join("pid")) {
            let _ = Command::new("kill").arg(pid.trim()).status();
        }
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn have(tool: &str) -> bool {
    Command::new("sh")
        .args(["-c", &format!("command -v {tool}")])
        .output()
        .is_ok_and(|o| o.status.success())
}

fn text(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

#[test]
fn end_to_end() {
    let skeletald = Path::new(env!("CARGO_BIN_EXE_skel")).with_file_name("skeletald");
    if !skeletald.exists() || !have("script") {
        eprintln!("skipped: needs skeletald next to skel and `script`");
        return;
    }
    let e = Env::new();
    // Start skeletald ourselves so we can stop it.
    let mut d = Command::new(&skeletald);
    d.env_clear()
        .env("HOME", e.root.join("home"))
        .env("XDG_RUNTIME_DIR", e.root.join("run"))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut daemon = d.spawn().unwrap();
    std::fs::write(e.root.join("pid"), daemon.id().to_string()).unwrap();
    for _ in 0..100 {
        if e.root.join("run/skeletal/skeletald.sock").exists() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }

    let status = e.run(&["status", "--json"], b"");
    let s: serde_json::Value = serde_json::from_slice(&status.stdout).unwrap();
    if s["caller_class"] == "agent" {
        // Under an agent: no init, no values, no listing.
        for args in [&["ls"][..], &["get", "personal/x"], &["lock"]] {
            let o = e.run(args, b"");
            assert_eq!(o.status.code(), Some(4), "{args:?}: {}", text(&o));
        }
        let _ = daemon.kill();
        let _ = daemon.wait();
        return;
    }

    let o = e.run_tty("init", "correct horse\ncorrect horse\n");
    assert!(text(&o).contains("Recovery words"), "{}", text(&o));

    let o = e.run(
        &[
            "set",
            "personal/openai",
            "--type",
            "api-key",
            "--env",
            "OPENAI_API_KEY",
            "--stdin",
        ],
        b"sk-123\n",
    );
    assert!(o.status.success(), "{}", text(&o));
    let o = e.run(&["get", "personal/openai"], b"");
    assert_eq!(o.stdout, b"sk-123");
    // Item name alone works with one vault.
    assert_eq!(e.run(&["get", "openai"], b"").stdout, b"sk-123");

    // Secrets on the command line are refused.
    let o = e.run(
        &[
            "set",
            "personal/bank",
            "--type",
            "login",
            "password=hunter2",
        ],
        b"",
    );
    assert_eq!(o.status.code(), Some(2));

    // ls never shows values.
    let o = e.run(&["ls"], b"");
    assert!(text(&o).contains("personal/openai") && !text(&o).contains("sk-123"));

    let o = e.run(&["gen", "personal/db", "40", "letters", "digits"], b"");
    assert!(o.status.success(), "{}", text(&o));
    assert_eq!(e.run(&["get", "personal/db"], b"").stdout.len(), 40);

    assert!(e.run(&["lock"], b"").status.success());
    assert_eq!(
        e.run(&["get", "personal/openai"], b"").status.code(),
        Some(3)
    );
    let o = e.run_tty("unlock", "correct horse\n");
    assert!(text(&o).contains("Unlocked"), "{}", text(&o));
    assert_eq!(e.run(&["get", "personal/openai"], b"").stdout, b"sk-123");

    let o = e.run(&["purge", "-y", "personal/openai"], b"");
    assert!(o.status.success(), "{}", text(&o));
    let _ = daemon.kill();
    let _ = daemon.wait();
}
