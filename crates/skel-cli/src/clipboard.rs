//! `skel get` at a terminal copies instead of printing (C-Q1, W10), and
//! clears the clipboard after 30 s if it still holds our value.
//!
//! Uses `wl-copy` on Wayland and `xclip` on X11. The value goes to the
//! tool on stdin, never on its command line. The clearing helper gets a
//! keyed hash with a fresh random key over a pipe, so nothing about the
//! value shows in `ps` and the hash is no guessing oracle.

use std::io::{Read, Write};
use std::process::{Command, Stdio};
use std::time::Duration;

use zeroize::Zeroizing;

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

fn paste() -> Option<Zeroizing<Vec<u8>>> {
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
    let bytes = Zeroizing::new(out.stdout);
    out.status.success().then_some(bytes)
}

fn mac(key: &[u8; 32], value: &[u8]) -> [u8; 32] {
    *blake3::keyed_hash(key, value).as_bytes()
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
    // A detached helper clears it later, if it still holds our value. It
    // learns a random key and the value's MAC under it on stdin.
    let mut key = Zeroizing::new([0u8; 32]);
    let helper = skel_core::crypto::fill_random(&mut key[..])
        .ok()
        .and_then(|()| {
            let exe = std::env::current_exe().ok()?;
            let mut child = Command::new(exe)
                .arg("__clear-clipboard")
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .ok()?;
            let mut msg = Zeroizing::new([0u8; 64]);
            msg[..32].copy_from_slice(&key[..]);
            msg[32..].copy_from_slice(&mac(&key, value));
            child.stdin.take()?.write_all(&msg[..]).ok()
        });
    if helper.is_none() {
        eprintln!("Copied {path}. Clear the clipboard yourself when done.");
        return Ok(());
    }
    eprintln!("Copied {path}. The clipboard clears in 30 seconds.");
    Ok(())
}

/// The hidden `__clear-clipboard` helper: reads key and MAC from stdin.
pub fn clear_later() -> u8 {
    let mut msg = Zeroizing::new([0u8; 64]);
    if std::io::stdin().read_exact(&mut msg[..]).is_err() {
        return exit::USAGE;
    }
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&msg[..32]);
    std::thread::sleep(CLEAR_AFTER);
    if let Some(now) = paste() {
        let same: bool = subtle::ConstantTimeEq::ct_eq(&mac(&key, &now)[..], &msg[32..]).into();
        if same {
            let _ = put(b"");
        }
    }
    exit::OK
}
