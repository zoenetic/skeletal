//! The shell hook in real bash, zsh and fish (C1, I9): whatever names and
//! values arrive, the shell ends up with exactly the values given, under
//! well-formed names only, and runs none of them. Unloading puts back what
//! was there before.
//!
//! A stand-in `skel` first on PATH answers `__hook-env` with prepared
//! records, so these test the snippets themselves; skel's own filtering
//! is tested in `src/hook.rs`. A shell that isn't installed is skipped,
//! unless SKEL_REQUIRE_SHELLS is set (CI sets it).

#![allow(clippy::unwrap_used)]

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::Command;

const SKEL: &str = env!("CARGO_BIN_EXE_skel");

struct Dir(PathBuf);

impl Dir {
    fn new(tag: &str) -> Dir {
        let p = std::env::temp_dir().join(format!("skel-hook-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(p.join("bin")).unwrap();
        std::fs::create_dir_all(p.join("work")).unwrap();
        Dir(p)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn have(shell: &str) -> bool {
    let found = Command::new(shell).arg("--version").output().is_ok();
    if !found && std::env::var_os("SKEL_REQUIRE_SHELLS").is_some() {
        panic!("{shell} isn't installed, and SKEL_REQUIRE_SHELLS is set");
    }
    found
}

/// The fake `skel` first, then the caller's PATH, so the shells and
/// `env` are found wherever they live (the Nix build has no /usr/bin).
fn path(d: &Dir) -> std::ffi::OsString {
    let mut dirs = vec![d.0.join("bin")];
    dirs.extend(std::env::split_paths(
        &std::env::var_os("PATH").unwrap_or_default(),
    ));
    std::env::join_paths(dirs).unwrap()
}

/// Small deterministic generator, so a failure can be replayed.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

/// Pieces that break naive quoting in one shell or another.
const NASTY: &[&str] = &[
    "'",
    "\"",
    "`",
    "$",
    "\\",
    "\n",
    "\t",
    " ",
    ";",
    "&",
    "|",
    "<",
    ">",
    "(",
    ")",
    "{",
    "}",
    "*",
    "?",
    "[",
    "]",
    "!",
    "#",
    "~",
    "%",
    "%s",
    "%n",
    "-",
    "--",
    "=",
    "$(touch PWNED)",
    "`touch PWNED`",
    "'; touch PWNED; '",
    "\"; touch PWNED; \"",
    "${PWD}",
    "$HOME",
    "\\$(touch PWNED)",
    "\r",
    "\u{1b}[31m",
    "é",
    "日本",
    "\u{202e}",
    "end\\",
    "(touch PWNED)",
    "$(",
    "a=b",
    "set -gx PWNED 1",
    "; and touch PWNED",
];

fn value(r: &mut Rng) -> String {
    let n = r.below(8);
    let mut s = String::new();
    for _ in 0..n {
        if r.below(3) == 0 {
            s.push((b'a' + r.below(26) as u8) as char);
        } else {
            s.push_str(NASTY[r.below(NASTY.len())]);
        }
    }
    s
}

fn records(digest: &str, note: &str, pairs: &[(String, String)]) -> Vec<u8> {
    let mut out = Vec::new();
    for s in [digest, note]
        .into_iter()
        .chain(pairs.iter().flat_map(|(n, v)| [n.as_str(), v.as_str()]))
    {
        out.extend_from_slice(s.as_bytes());
        out.push(0);
    }
    out
}

/// Runs `shell` with the hook loaded: answers[i] is what the stand-in
/// skel says at the i-th prompt; the environment is dumped after each.
/// Returns each dump, and stderr.
fn run(shell: &str, d: &Dir, answers: &[Vec<u8>]) -> (Vec<BTreeMap<String, String>>, String) {
    run_with(shell, d, answers, "__skel_hook")
}

/// [`run`], with `step` run at each prompt. The snippet is sourced
/// twice, as an rc file read twice would, so registering once is tested
/// everywhere.
fn run_with(
    shell: &str,
    d: &Dir,
    answers: &[Vec<u8>],
    step: &str,
) -> (Vec<BTreeMap<String, String>>, String) {
    let snippet = Command::new(SKEL).args(["hook", shell]).output().unwrap();
    assert!(snippet.status.success());
    let hook = d.0.join("hook.sh");
    std::fs::write(&hook, &snippet.stdout).unwrap();
    for (i, a) in answers.iter().enumerate() {
        std::fs::write(d.0.join(format!("answer{i}")), a).unwrap();
    }
    // The stand-in: each call prints the next answer.
    let fake = d.0.join("bin/skel");
    std::fs::write(
        &fake,
        format!(
            "#!/bin/sh\nn=$(cat {0}/count 2>/dev/null || echo 0)\necho $((n+1)) > {0}/count\ncat {0}/answer$n 2>/dev/null\n",
            d.0.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&fake, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    let _ = std::fs::remove_file(d.0.join("count"));
    let dump = |i: usize| d.0.join(format!("env{i}"));
    let mut script = String::new();
    let (args, source): (&[&str], String) = match shell {
        "bash" => (
            &["--norc", "--noprofile", "-i", "-c"],
            format!("source {}\n", hook.display()),
        ),
        "zsh" => (&["-f", "-i", "-c"], format!("source {}\n", hook.display())),
        _ => (&["-N", "-i", "-c"], format!("source {}\n", hook.display())),
    };
    script.push_str(&source);
    script.push_str(&source);
    for i in 0..answers.len() {
        script.push_str(&format!("{step}\nenv -0 > {}\n", dump(i).display()));
    }
    let out = Command::new(shell)
        .args(args)
        .arg(&script)
        .current_dir(d.0.join("work"))
        .env_clear()
        .env("PATH", path(d))
        .env("HOME", &d.0)
        .env("TERM", "dumb")
        .env("KEEP_ME", "before")
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    let mut dumps = Vec::new();
    for i in 0..answers.len() {
        let raw =
            std::fs::read(dump(i)).unwrap_or_else(|_| panic!("{shell}: no dump {i}: {stderr}"));
        let mut m = BTreeMap::new();
        for kv in raw.split(|b| *b == 0).filter(|kv| !kv.is_empty()) {
            let kv = String::from_utf8(kv.to_vec()).unwrap();
            let (k, v) = kv.split_once('=').unwrap();
            m.insert(k.to_owned(), v.to_owned());
        }
        dumps.push(m);
    }
    (dumps, stderr)
}

fn nothing_ran(d: &Dir, shell: &str, stderr: &str) {
    assert!(
        !d.0.join("work/PWNED").exists() && !d.0.join("PWNED").exists(),
        "{shell} ran a value: {stderr}"
    );
}

fn without_noise(mut m: BTreeMap<String, String>) -> BTreeMap<String, String> {
    // What each shell keeps up to date itself.
    for k in [
        "PWD", "OLDPWD", "SHLVL", "_", "COLUMNS", "LINES", "TERM", "PATH", "HOME",
    ] {
        m.remove(k);
    }
    m.retain(|k, _| !k.starts_with("__fish") && !k.starts_with("fish_"));
    m
}

fn shells() -> Vec<&'static str> {
    ["bash", "zsh", "fish"]
        .into_iter()
        .filter(|s| have(s))
        .collect()
}

#[test]
fn hostile_values_load_exactly_and_unload_cleanly() {
    for shell in shells() {
        let mut r = Rng(0x5eed_0000 ^ (shell.len() as u64 * 7919));
        for round in 0..12 {
            let d = Dir::new(&format!("{shell}{round}"));
            let mut pairs = Vec::new();
            for i in 0..(1 + r.below(5)) {
                pairs.push((format!("V{round}_{i}"), value(&mut r)));
            }
            // One replaces a value that was there before.
            pairs.push(("KEEP_ME".into(), value(&mut r)));
            let (dumps, stderr) = run(
                shell,
                &d,
                &[
                    records("d1", "", &pairs),
                    vec![], // unchanged: nothing printed
                    records("", "", &[]),
                ],
            );
            nothing_ran(&d, shell, &stderr);
            for (n, v) in &pairs {
                assert_eq!(dumps[0].get(n), Some(v), "{shell} round {round}: {n}");
                assert_eq!(dumps[1].get(n), Some(v), "{shell}: unchanged kept {n}");
            }
            let after = without_noise(dumps[2].clone());
            assert_eq!(after.get("KEEP_ME").map(String::as_str), Some("before"));
            for (n, _) in &pairs {
                if n != "KEEP_ME" {
                    assert!(!after.contains_key(n), "{shell}: {n} left behind");
                }
            }
        }
    }
}

#[test]
fn bad_names_are_never_set_or_run() {
    for shell in shells() {
        let d = Dir::new(&format!("{shell}-names"));
        let bad = [
            "a;touch PWNED",
            "$(touch PWNED)",
            "lower",
            "A B",
            "A=B",
            "1A",
            "",
            "`touch PWNED`",
            "X\ntouch PWNED",
            "__skel_have",
            "A[$(touch PWNED)]",
        ];
        let mut pairs: Vec<(String, String)> = bad
            .iter()
            .map(|n| ((*n).to_owned(), "x".to_owned()))
            .collect();
        pairs.push(("GOOD".into(), "yes".into()));
        let (dumps, stderr) = run(
            shell,
            &d,
            &[records("d", "a note with %s and $(touch PWNED)", &pairs)],
        );
        nothing_ran(&d, shell, &stderr);
        let env = without_noise(dumps[0].clone());
        assert_eq!(env.get("GOOD").map(String::as_str), Some("yes"));
        for n in bad {
            assert!(!env.contains_key(n), "{shell} set {n:?}");
        }
        assert!(
            stderr.contains("skel: a note with %s and $(touch PWNED)"),
            "{shell}: {stderr}"
        );
    }
}

/// A new answer replaces the old one wholesale: names no longer given go,
/// and a later value for the same name wins.
#[test]
fn a_new_answer_replaces_the_old() {
    for shell in shells() {
        let d = Dir::new(&format!("{shell}-swap"));
        let p = |v: &[(&str, &str)]| -> Vec<(String, String)> {
            v.iter().map(|(a, b)| ((*a).into(), (*b).into())).collect()
        };
        let (dumps, stderr) = run(
            shell,
            &d,
            &[
                records("a", "", &p(&[("ONE", "1"), ("TWO", "2")])),
                records("b", "", &p(&[("TWO", "two"), ("THREE", "")])),
            ],
        );
        nothing_ran(&d, shell, &stderr);
        let e = &dumps[1];
        assert!(!e.contains_key("ONE"), "{shell}");
        assert_eq!(e.get("TWO").map(String::as_str), Some("two"));
        assert_eq!(e.get("THREE").map(String::as_str), Some(""), "{shell}");
    }
}

/// The snippet hooks itself into each shell's own prompt, once however
/// often it's sourced, and bash keeps `$?` across it.
#[test]
fn it_runs_at_each_prompt_once() {
    for shell in shells() {
        let d = Dir::new(&format!("{shell}-prompt"));
        let fire = match shell {
            "bash" => "(exit 7); eval \"$PROMPT_COMMAND\"; echo $? >> status",
            "zsh" => "for f in $precmd_functions; do $f; done",
            _ => "emit fish_prompt",
        };
        let (dumps, stderr) = run_with(
            shell,
            &d,
            &[
                records("a", "", &[("ONE".into(), "1".into())]),
                records("", "", &[]),
            ],
            fire,
        );
        assert_eq!(
            dumps[0].get("ONE").map(String::as_str),
            Some("1"),
            "{shell}: {stderr}"
        );
        assert!(!dumps[1].contains_key("ONE"), "{shell}");
        // One call to skel per prompt: registered once.
        let calls = std::fs::read_to_string(d.0.join("count")).unwrap();
        assert_eq!(calls.trim(), "2", "{shell}");
        if shell == "bash" {
            let st = std::fs::read_to_string(d.0.join("work/status")).unwrap();
            assert_eq!(st, "7\n7\n");
        }
    }
}
