//! `skel fmt` and `skel check` against real files.
#![allow(clippy::unwrap_used)]

use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn skel() -> Command {
    Command::new(env!("CARGO_BIN_EXE_skel"))
}

fn tmpdir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("skel-test-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

const MESSY: &str =
    "skeletal   format=1\nvault \"dev\"   store=\"ref:refs/skeletal/vault\"\nwant \"A\"\n";
const CANON: &str =
    "skeletal format=1\n\nvault \"dev\" store=\"ref:refs/skeletal/vault\"\n\nwant \"A\"\n";

#[test]
fn fmt_rewrites_and_check_mode_reports() {
    let d = tmpdir("fmt");
    let f = d.join("skeletal.kdl");
    fs::write(&f, MESSY).unwrap();

    let out = skel().args(["fmt", "--check"]).arg(&f).output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(fs::read_to_string(&f).unwrap(), MESSY);

    let out = skel().arg("fmt").arg(&f).output().unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(fs::read_to_string(&f).unwrap(), CANON);

    let out = skel().args(["fmt", "--check"]).arg(&f).output().unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(fs::read_dir(&d).unwrap().count(), 1, "no temp files left");
}

#[test]
fn check_reports_errors_with_position() {
    let d = tmpdir("check");
    let f = d.join("skeletal.kdl");
    fs::write(
        &f,
        "skeletal format=1\nvault \"dev\" store=\"git:ext::sh -c id\"\n",
    )
    .unwrap();
    let out = skel().arg("check").arg(&f).output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    let err = String::from_utf8(out.stderr).unwrap();
    assert!(err.contains("error[SKEL-E112] 2:"), "{err}");
    assert!(err.contains("fix:"), "{err}");

    fs::write(&f, CANON).unwrap();
    let out = skel().arg("check").arg(&f).output().unwrap();
    assert_eq!(out.status.code(), Some(0));
}

#[test]
fn usage_errors_exit_2() {
    let out = skel().arg("frobnicate").output().unwrap();
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn missing_file_fails() {
    let out = skel()
        .args(["check", "/nonexistent/skeletal.kdl"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
}
