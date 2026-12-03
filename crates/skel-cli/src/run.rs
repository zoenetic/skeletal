//! `skel run`, `skel use`, `skel allow`, `skel agent-mode` and
//! `skel import` (SPEC-004 sections 2 and 6).

#![allow(clippy::print_stdout)]

use std::io::{IsTerminal, Read, Write};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::process::{Command, Stdio};

use skel_core::scrub::Scrubber;
use skel_proto::methods::*;
use skel_proto::secret;
use zeroize::Zeroizing;

use crate::exit;
use crate::service::{Fail, Result, ask_yes, call, connect};

fn parse_refs(env: &[String]) -> Result<Vec<RunRef>> {
    let mut out = Vec::new();
    for e in env {
        let (name, path) = e
            .split_once('=')
            .ok_or_else(|| Fail::usage(format!("`-e {e}` should be NAME=vault/item#field")))?;
        // Never forward loader variables (W6).
        if skel_core::format::is_loader_env(name) {
            return Err(Fail::usage(format!("`{name}` can't be set by skel run")));
        }
        out.push(RunRef {
            name: name.to_owned(),
            path: path.to_owned(),
        });
    }
    Ok(out)
}

/// Runs `argv` with its values. Returns the child's exit code.
pub fn run(env: &[String], argv: &[String]) -> Result<u8> {
    let (prog, args) = argv
        .split_first()
        .ok_or_else(|| Fail::usage("say what to run: skel run -- <command>"))?;
    let refs = parse_refs(env)?;
    let mut c = connect()?;
    let params = RunPrepareParams {
        argv: argv.to_vec(),
        refs,
    };
    let (mut r, mut got) = call::<RunPrepare>(&mut c, &params, &[])?;
    if !r.needs.is_empty() {
        let repo = r.repo.clone().unwrap_or_default();
        let list = r.needs.join(", ");
        if !std::io::stdin().is_terminal()
            || !ask_yes(
                &format!("{repo} wants {list} from your home vaults. Allow?"),
                false,
            )
        {
            return Err(Fail::new(
                "SKEL-E321",
                exit::REFUSED,
                format!("{repo} wants {list}, which you haven't approved"),
            )
            .fix(format!(
                "run `skel allow {}` in the repo",
                r.needs.join(" ")
            )));
        }
        call::<RulesAllow>(
            &mut c,
            &RulesAllowParams {
                names: r.needs.clone(),
                vault: None,
            },
            &[],
        )?;
        (r, got) = call::<RunPrepare>(&mut c, &params, &[])?;
    }
    drop(c);
    if !r.unserved.is_empty() {
        eprintln!(
            "note: repo vaults aren't supported yet, so these stay unset: {}",
            r.unserved.join(", ")
        );
    }
    let raw = got.pop().unwrap_or_default();
    let pairs = secret::decode_pairs(&raw).ok_or_else(|| {
        Fail::new(
            "SKEL-E411",
            exit::SERVICE,
            "skeletald sent values skel can't read",
        )
    })?;
    let mut cmd = Command::new(prog);
    cmd.args(args);
    for (k, v) in &pairs {
        // skeletald refuses these in repo config already; this is the last
        // line, whatever a vault or a future daemon sends.
        if skel_core::format::is_loader_env(k) {
            return Err(Fail::usage(format!("`{k}` can't be set by skel run")));
        }
        if r.scrub && v.len() < skel_core::scrub::MIN_LEN {
            eprintln!(
                "skel: warning: {k} is shorter than {} characters, so it can't be hidden from the output",
                skel_core::scrub::MIN_LEN
            );
        }
        let v = std::str::from_utf8(v).map_err(|_| {
            Fail::usage(format!(
                "{k} isn't text, so it can't go in an environment variable"
            ))
        })?;
        cmd.env(k, v);
    }
    if !r.scrub {
        // Become the program: nothing of skel stays around (CLI-2).
        let e = cmd.exec();
        return Err(Fail::new(
            "SKEL-E450",
            exit::NOT_FOUND,
            format!("couldn't run {prog}: {e}"),
        ));
    }
    // Agent session: stay as the parent and scrub what it prints.
    let values: Vec<&[u8]> = pairs.iter().map(|(_, v)| &v[..]).collect();
    let mut child = cmd
        .stdin(Stdio::inherit())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| {
            Fail::new(
                "SKEL-E450",
                exit::NOT_FOUND,
                format!("couldn't run {prog}: {e}"),
            )
        })?;
    let out = child.stdout.take();
    let err = child.stderr.take();
    let hits = std::thread::scope(|s| {
        let a = out.map(|o| s.spawn(|| pump(o, std::io::stdout(), &values)));
        let b = err.map(|e| s.spawn(|| pump(e, std::io::stderr(), &values)));
        a.map_or(0, |h| h.join().unwrap_or(0)) + b.map_or(0, |h| h.join().unwrap_or(0))
    });
    let status = child
        .wait()
        .map_err(|e| Fail::new("SKEL-E450", exit::CHECK_FAILED, e.to_string()))?;
    if hits > 0 {
        eprintln!("skel: hid {hits} value(s) from the output");
    }
    Ok(match status.code() {
        Some(c) => c as u8,
        None => 128u8.wrapping_add(status.signal().unwrap_or(0) as u8),
    })
}

fn pump(mut from: impl Read, mut to: impl Write, values: &[&[u8]]) -> usize {
    let mut s = Scrubber::new(values.iter().copied());
    let mut buf = Zeroizing::new(vec![0u8; 16 * 1024]);
    loop {
        match from.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                let clean = s.push(&buf[..n]);
                if to.write_all(&clean).and_then(|()| to.flush()).is_err() {
                    break;
                }
            }
        }
    }
    let _ = to.write_all(&s.finish());
    let _ = to.flush();
    s.hits
}

pub fn use_env(env: Option<&str>, json: bool) -> Result<()> {
    let mut c = connect()?;
    let (r, _) = call::<EnvUse>(
        &mut c,
        &EnvUseParams {
            env: env.map(str::to_owned),
        },
        &[],
    )?;
    if json {
        println!("{}", serde_json::to_string(&r).unwrap_or_default());
        return Ok(());
    }
    match &r.env {
        Some(e) => println!("{}: {e}", r.repo),
        None => println!("{}: the default env block", r.repo),
    }
    if env.is_none() && !r.available.is_empty() {
        println!("Others: {}", r.available.join(", "));
    }
    Ok(())
}

pub fn allow(names: &[String], vault: Option<String>) -> Result<()> {
    let mut c = connect()?;
    call::<RulesAllow>(
        &mut c,
        &RulesAllowParams {
            names: names.to_vec(),
            vault,
        },
        &[],
    )?;
    eprintln!("Allowed {} for this repo.", names.join(", "));
    Ok(())
}

pub fn agent_mode(mode: &str) -> Result<()> {
    let mut c = connect()?;
    call::<RulesMode>(
        &mut c,
        &RulesModeParams {
            mode: mode.to_owned(),
        },
        &[],
    )?;
    eprintln!("Agents in this repo: {mode}.");
    Ok(())
}

/// `skel import .env`: each variable becomes an `env` item exported under
/// its own name. Then offers to delete the file, checking git history
/// first (W9).
pub fn import(file: &std::path::Path, vault: Option<String>) -> Result<()> {
    let text = Zeroizing::new(
        std::fs::read_to_string(file)
            .map_err(|e| Fail::usage(format!("can't read {}: {e}", file.display())))?,
    );
    let entries = skel_core::dotenv::parse(&text)
        .map_err(|e| Fail::usage(format!("{}:{}: {}", file.display(), e.line, e.message)))?;
    if entries.is_empty() {
        return Err(Fail::usage(format!("{} has no variables", file.display())));
    }
    let mut c = connect()?;
    let vault = match vault {
        Some(v) => v,
        None => {
            let (vs, _) = call::<VaultList>(&mut c, &Empty {}, &[])?;
            match vs.as_slice() {
                [v] => v.name.clone(),
                _ => return Err(Fail::usage("say which vault with --vault")),
            }
        }
    };
    // Check every name before writing anything, so a clash can't leave
    // half the file imported.
    let (existing, _) = call::<ItemList>(
        &mut c,
        &ItemListParams {
            vault: Some(vault.clone()),
            ..ItemListParams::default()
        },
        &[],
    )?;
    let mut taken: std::collections::BTreeSet<String> =
        existing.into_iter().map(|i| i.name).collect();
    for e in &entries {
        if e.value.contains('\0') {
            return Err(Fail::usage(format!(
                "{} holds a NUL byte, so nothing was imported",
                e.key
            )));
        }
        let item = skel_core::dotenv::item_name(&e.key);
        if !taken.insert(item.clone()) {
            return Err(Fail::usage(format!(
                "{vault}/{item} already exists (from ${}), so nothing was imported",
                e.key
            ))
            .fix(format!("rename or remove {vault}/{item} first")));
        }
    }
    // W9: if git ever saw this file, deleting it isn't enough. Checked
    // first so the warning shows even if a write fails below.
    let dir = file
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(std::path::Path::new("."));
    let fname = file
        .file_name()
        .map(|f| f.to_string_lossy().into_owned())
        .unwrap_or_default();
    let seen = Command::new("git")
        .args(["log", "--all", "--format=%h", "--", &fname])
        .current_dir(dir)
        .stderr(Stdio::null())
        .output()
        .is_ok_and(|o| o.status.success() && !o.stdout.is_empty());
    let names: Vec<String> = entries.iter().map(|e| e.key.clone()).collect();
    if seen {
        eprintln!(
            "warning: {} is in this repo's git history, so these values have been exposed: {}",
            file.display(),
            names.join(", ")
        );
        eprintln!(
            "  rotate each one with `skel rotate {vault}/<item>` and change it where it's issued"
        );
    }
    for e in &entries {
        let item = skel_core::dotenv::item_name(&e.key);
        let pairs = secret::encode_pairs([("value", e.value.as_bytes())])
            .ok_or_else(|| Fail::usage(format!("{} holds a NUL byte", e.key)))?;
        let p = ItemPutParams {
            path: format!("{vault}/{item}"),
            item_type: Some("env".into()),
            env: Some(e.key.clone()),
            values: Some(0),
            ..ItemPutParams::default()
        };
        call::<ItemPut>(&mut c, &p, &[&pairs])?;
        eprintln!("  {vault}/{item}  ${}", e.key);
    }
    eprintln!("Imported {} values.", entries.len());
    eprintln!(
        "In a repo, add `want \"NAME\"` lines to skeletal.kdl and use `skel run -- <command>`."
    );
    if ask_yes(&format!("Delete {}?", file.display()), !seen) {
        std::fs::remove_file(file)
            .map_err(|e| Fail::usage(format!("couldn't delete {}: {e}", file.display())))?;
        eprintln!("Deleted {}.", file.display());
    }
    Ok(())
}
