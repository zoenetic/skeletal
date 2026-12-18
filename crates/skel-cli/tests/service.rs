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
    /// skel, run from `root/bin` next to copies of skeletald and a
    /// stand-in prompt window (examples/yes-prompt.rs).
    skel: PathBuf,
}

impl Env {
    /// A fresh 0700 folder with a random name: a predictable path in a
    /// shared /tmp could be planted by another user.
    fn new() -> Env {
        let mut r = [0u8; 16];
        skel_core::crypto::fill_random(&mut r).unwrap();
        let name: String = r.iter().map(|b| format!("{b:02x}")).collect();
        let root = std::env::temp_dir().join(format!("skel-cli-{name}"));
        let mut b = std::fs::DirBuilder::new();
        std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
        b.create(&root).unwrap();
        b.recursive(true);
        b.create(root.join("home")).unwrap();
        b.create(root.join("run")).unwrap();
        b.create(root.join("bin")).unwrap();
        Env {
            skel: root.join("bin/skel"),
            root,
        }
    }

    fn cmd(&self, args: &[&str]) -> Command {
        let mut c = Command::new(&self.skel);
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
        let line = format!("{} {args}", self.skel.display());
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
        // Stop the skeletald this test started (or that skel started).
        if let Some(pid) = std::fs::read_to_string(self.root.join("pid"))
            .ok()
            .and_then(|p| p.trim().parse::<i32>().ok())
            .and_then(rustix::process::Pid::from_raw)
        {
            let _ = rustix::process::kill_process(pid, rustix::process::Signal::TERM);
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
    let built = Path::new(env!("CARGO_BIN_EXE_skel"));
    let skeletald = built.with_file_name("skeletald");
    let prompt = built.with_file_name("examples").join("yes-prompt");
    if !skeletald.exists() || !prompt.exists() || !have("script") {
        eprintln!(
            "skipped: needs skeletald and examples/yes-prompt next to skel (cargo test --workspace) and `script`"
        );
        return;
    }
    let e = Env::new();
    // skeletald trusts the skel and skel-prompt next to it; these copies
    // make the stand-in prompt the one it starts.
    std::fs::copy(built, &e.skel).unwrap();
    let skeletald_copy = e.root.join("bin/skeletald");
    std::fs::copy(&skeletald, &skeletald_copy).unwrap();
    std::fs::copy(&prompt, e.root.join("bin/skel-prompt")).unwrap();
    let skeletald = skeletald_copy;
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

    if let Ok(Some(st)) = daemon.try_wait() {
        assert_eq!(st.code(), Some(skel_proto::EXIT_UNDER_AGENT));
        // Under an agent: skeletald won't start, and neither will the one
        // skel tries to start for you.
        let o = e.run(&["status"], b"");
        assert_eq!(o.status.code(), Some(10), "{}", text(&o));
        assert!(
            text(&o).contains("won't start from an agent's session"),
            "{}",
            text(&o)
        );
        eprintln!("under an agent: checked that skeletald won't start, skipped the rest");
        return;
    }

    // A client with an agent's marker: no values, no listing, no lock.
    for args in [&["ls"][..], &["get", "personal/x"], &["lock"]] {
        let o = e
            .cmd(args)
            .env("CLAUDECODE", "1")
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert_eq!(o.status.code(), Some(4), "{args:?}: {}", text(&o));
    }

    // No terminal: refused before anything is created.
    let o = e.run(&["init"], b"correct horse\ncorrect horse\n");
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));
    let s = e.run(&["status", "--json"], b"");
    let s: serde_json::Value = serde_json::from_slice(&s.stdout).unwrap();
    assert_eq!(s["initialised"], false);
    // Too short, then not matching.
    let o = e.run_tty("init", "short\n");
    assert!(text(&o).contains("at least 8"), "{}", text(&o));
    let o = e.run_tty("init", "correct horse\ncorrect house\n");
    assert!(text(&o).contains("don't match"), "{}", text(&o));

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

    // --json to a pipe: escaped properly, never altered.
    let o = e.run(&["set", "personal/q", "--stdin"], b"a\"b\\c\n");
    assert!(o.status.success(), "{}", text(&o));
    let o = e.run(&["get", "--json", "personal/q"], b"");
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["value"], "a\"b\\c");
    assert_eq!(v["path"], "personal/q");

    // --from-file, and a value that isn't text.
    let f = e.root.join("value.bin");
    std::fs::write(&f, [0xff, 0xfe, 1]).unwrap();
    let o = e.run(
        &["set", "personal/bin", "--from-file", f.to_str().unwrap()],
        b"",
    );
    assert!(o.status.success(), "{}", text(&o));
    assert_eq!(e.run(&["get", "personal/bin"], b"").stdout, [0xff, 0xfe, 1]);
    let o = e.run(&["get", "--json", "personal/bin"], b"");
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));
    assert!(o.stdout.is_empty());

    // A NUL byte can't be stored.
    let o = e.run(&["set", "personal/nul", "--stdin"], b"a\0b");
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));

    // Rotate, history, restore, rm.
    let o = e.run(&["set", "personal/q", "--stdin"], b"second");
    assert!(o.status.success(), "{}", text(&o));
    let o = e.run(&["history", "personal/q"], b"");
    assert!(
        text(&o).contains("v2") && text(&o).contains("current"),
        "{}",
        text(&o)
    );
    let o = e.run(&["restore", "personal/q", "1"], b"");
    assert!(o.status.success(), "{}", text(&o));
    assert_eq!(e.run(&["get", "personal/q"], b"").stdout, b"a\"b\\c");
    let o = e.run(&["rm", "-y", "personal/q"], b"");
    assert!(o.status.success(), "{}", text(&o));
    assert_eq!(e.run(&["get", "personal/q"], b"").status.code(), Some(5));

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

    // Nothing asked for yet, and no agent runs: both say so plainly.
    let o = e.run(&["want"], b"");
    assert!(text(&o).contains("No repo has asked"), "{}", text(&o));
    let o = e.run(&["agents", "--since", "1w"], b"");
    assert!(text(&o).contains("No agent runs"), "{}", text(&o));
    let o = e.run(&["want", "revoke", "github.com/nobody/x", "A"], b"");
    assert!(text(&o).contains("no repo"), "{}", text(&o));
    // The shell hook, end to end in bash: nothing until `skel allow`,
    // then the value, gone again outside the repo, never run as code.
    let repo = e.root.join("repo");
    std::fs::create_dir_all(&repo).unwrap();
    std::fs::write(
        repo.join("skeletal.kdl"),
        "skeletal format=1\n\nwant \"HOOK_KEY\"\n",
    )
    .unwrap();
    let o = e.run(
        &["set", "personal/hook", "--env", "HOOK_KEY", "--stdin"],
        b"v'$(touch PWNED)`touch PWNED`\n",
    );
    assert!(o.status.success(), "{}", text(&o));
    let in_repo = |args: &[&str]| {
        e.cmd(args)
            .current_dir(&repo)
            .stdin(Stdio::null())
            .output()
            .unwrap()
    };
    let o = in_repo(&["allow", "HOOK_KEY"]);
    assert!(o.status.success(), "{}", text(&o));
    let shell = |script: &str| {
        Command::new("bash")
            .args(["--norc", "--noprofile", "-i", "-c"])
            .arg(format!("eval \"$(skel hook bash)\"\n{script}"))
            .current_dir(&repo)
            .env_clear()
            .env(
                "PATH",
                format!("{}:/usr/bin:/bin", e.root.join("bin").display()),
            )
            .env("HOME", e.root.join("home"))
            .env("XDG_RUNTIME_DIR", e.root.join("run"))
            .stdin(Stdio::null())
            .output()
            .unwrap()
    };
    let o = shell("__skel_hook; printf '%s' \"${HOOK_KEY-unset}\"");
    assert_eq!(String::from_utf8_lossy(&o.stdout), "unset", "{}", text(&o));
    assert!(
        text(&o).contains("HOOK_KEY not loaded yet: `skel allow` to load"),
        "{}",
        text(&o)
    );
    let o = in_repo(&["allow"]);
    assert!(
        text(&o).contains("Your shell loads HOOK_KEY here"),
        "{}",
        text(&o)
    );
    let o = shell(
        "__skel_hook; printf '%s|' \"$HOOK_KEY\"; __skel_hook; printf '%s|' \"$HOOK_KEY\"; cd /; __skel_hook; printf '%s' \"${HOOK_KEY-gone}\"",
    );
    assert_eq!(
        String::from_utf8_lossy(&o.stdout),
        "v'$(touch PWNED)`touch PWNED`|v'$(touch PWNED)`touch PWNED`|gone",
        "{}",
        text(&o)
    );
    assert!(!repo.join("PWNED").exists() && !Path::new("/PWNED").exists());
    let o = in_repo(&["deny"]);
    assert!(o.status.success(), "{}", text(&o));
    let o = shell("__skel_hook; printf '%s' \"${HOOK_KEY-unset}\"");
    assert_eq!(String::from_utf8_lossy(&o.stdout), "unset", "{}", text(&o));

    let _ = daemon.kill();
    let _ = daemon.wait();
}
