//! `skel get` at a terminal copies instead of printing (C-Q1, W10), and
//! clears the clipboard after 30 s if it still holds our value.
//!
//! Uses `wl-copy` on Wayland and `xclip` on X11. The value goes to the
//! tool on stdin, never on its command line.

use std::io::{Read, Write};
use std::process::{Command, Stdio};
use std::time::Duration;

use crate::exit;
use crate::service::{Fail, Result};

const CLEAR_AFTER: Duration = Duration::from_secs(30);

fn wayland() -> bool {
    std::env::var_os("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty())
}

fn copy_cmd() -> Command {
    if wayland() {
        let mut c = Command::new("wl-copy");
        // Ask clipboard managers to skip it (W10).
        c.env("CLIPBOARD_STATE", "sensitive");
        c
    } else {
        let mut c = Command::new("xclip");
        c.args(["-selection", "clipboard"]);
        c
    }
}

fn paste() -> Option<Vec<u8>> {
    let mut c = if wayland() {
        let mut c = Command::new("wl-paste");
        c.arg("--no-newline");
        c
    } else {
        let mut c = Command::new("xclip");
        c.args(["-selection", "clipboard", "-o"]);
        c
    };
    let out = c.stderr(Stdio::null()).output().ok()?;
    out.status.success().then_some(out.stdout)
}

fn put(bytes: &[u8]) -> std::io::Result<()> {
    let mut child = copy_cmd()
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(bytes)?;
    }
    // wl-copy and xclip fork to serve the clipboard; the parent exits.
    child.wait()?;
    Ok(())
}

pub fn copy(value: &[u8], path: &str) -> Result<()> {
    put(value).map_err(|_| {
        Fail::new(
            "SKEL-E440",
            exit::CHECK_FAILED,
            "couldn't copy: wl-copy or xclip isn't installed",
        )
        .fix(format!(
            "install wl-clipboard, or print it with `skel get --reveal {path}`"
        ))
    })?;
    // A detached helper clears it later, if it still holds our value.
    let hash = skel_store::hex(&skel_store::hash(value));
    if let Ok(exe) = std::env::current_exe() {
        let _ = Command::new(exe)
            .args(["__clear-clipboard", &hash])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn();
    }
    eprintln!("Copied {path}. The clipboard clears in 30 seconds.");
    Ok(())
}

/// The hidden `__clear-clipboard <hash>` helper.
pub fn clear_later(hash: &str) -> u8 {
    std::thread::sleep(CLEAR_AFTER);
    if let Some(now) = paste()
        && skel_store::hex(&skel_store::hash(&now)) == hash
    {
        let _ = put(b"");
    }
    let _ = std::io::stdin().read(&mut [0u8; 0]);
    exit::OK
}
