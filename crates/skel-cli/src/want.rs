//! `skel want` (approved home values per repo) and `skel agents` (what
//! agents ran). Names only, never values.

#![allow(clippy::print_stdout)] // listings go to stdout by design

use std::path::Path;

use skel_proto::methods::*;

use crate::commands::printable;
use crate::log::{now, parse_since, when};
use crate::service::{Fail, Result, call, connect};

fn wants(c: &mut skel_proto::client::Client) -> Result<Vec<WantInfo>> {
    Ok(call::<WantList>(c, &Empty {}, &[])?.0)
}

pub fn list(json: bool) -> Result<()> {
    let mut c = connect()?;
    let ws = wants(&mut c)?;
    if json {
        println!("{}", serde_json::to_string(&ws).unwrap_or_default());
        return Ok(());
    }
    if ws.is_empty() {
        eprintln!("No repo has asked for home values yet.");
        return Ok(());
    }
    let mut last: Option<(&str, Option<&str>)> = None;
    for w in &ws {
        let key = (w.repo.as_str(), w.folder.as_deref());
        if last != Some(key) {
            match &w.folder {
                Some(f) => println!("{}  {}", printable(&w.repo), printable(f)),
                None => println!("{}", printable(&w.repo)),
            }
            last = Some(key);
        }
        let state = match (&w.vault, w.wanted) {
            (Some(v), Some(false)) => format!("from {}, no longer wanted", printable(v)),
            (Some(v), _) => format!("from {}", printable(v)),
            (None, _) => "waiting: `skel want approve`".to_owned(),
        };
        println!("  {:<32} {state}", printable(&w.name));
    }
    Ok(())
}

/// The repo the user named: a folder (absolute or relative), or a remote
/// as `skel want` lists it, which must name one clone.
fn find<'a>(ws: &'a [WantInfo], repo: &str) -> Result<(String, Option<String>)> {
    if let Ok(dir) = Path::new(repo).canonicalize()
        && dir.is_dir()
    {
        let dir = dir.display().to_string();
        let remote = ws
            .iter()
            .find(|w| w.folder.as_deref() == Some(dir.as_str()))
            .map(|w| w.repo.clone())
            .unwrap_or_default();
        return Ok((remote, Some(dir)));
    }
    let mut clones: Vec<(&'a str, Option<&'a str>)> = ws
        .iter()
        .filter(|w| w.repo == repo)
        .map(|w| (w.repo.as_str(), w.folder.as_deref()))
        .collect();
    clones.dedup();
    match clones.as_slice() {
        [(r, f)] => Ok(((*r).to_owned(), f.map(str::to_owned))),
        [] => Err(
            Fail::usage(format!("no repo `{}` in your home rules", printable(repo)))
                .fix("name its folder, or see them with `skel want`"),
        ),
        _ => Err(
            Fail::usage(format!("{} has more than one clone", printable(repo)))
                .fix("name the clone's folder instead"),
        ),
    }
}

pub fn approve(repo: &str, names: &[String], vault: Option<String>) -> Result<()> {
    let mut c = connect()?;
    let ws = wants(&mut c)?;
    let (_, folder) = find(&ws, repo)?;
    let folder = folder.ok_or_else(|| {
        Fail::usage("that approval isn't tied to a folder").fix("run `skel allow` inside the repo")
    })?;
    eprintln!("Check the Skeletal window.");
    call::<RulesAllow>(
        &mut c,
        &RulesAllowParams {
            names: names.to_vec(),
            vault,
            folder: Some(folder),
        },
        &[],
    )?;
    eprintln!("Approved {}.", names.join(", "));
    Ok(())
}

pub fn revoke(repo: &str, names: &[String]) -> Result<()> {
    let mut c = connect()?;
    let ws = wants(&mut c)?;
    let (remote, folder) = find(&ws, repo)?;
    call::<WantRevoke>(
        &mut c,
        &WantRevokeParams {
            repo: remote,
            folder,
            names: names.to_vec(),
        },
        &[],
    )?;
    eprintln!("Revoked {}.", names.join(", "));
    Ok(())
}

pub fn agents(since: Option<&str>, json: bool) -> Result<()> {
    let since = match since {
        None => None,
        Some(s) => Some(parse_since(s, now()).ok_or_else(|| {
            Fail::usage(format!("`{s}` isn't a time"))
                .fix("use 30m, 2h, 3d, 1w or a day like 2026-12-08")
        })?),
    };
    let mut c = connect()?;
    let (rows, _) = call::<AgentsList>(&mut c, &AgentsListParams { since }, &[])?;
    if json {
        println!("{}", serde_json::to_string(&rows).unwrap_or_default());
        return Ok(());
    }
    if rows.is_empty() {
        eprintln!("No agent runs in that time.");
        return Ok(());
    }
    for r in &rows {
        let mode = r.mode.as_deref().unwrap_or("-");
        let refused = if r.refused > 0 {
            format!(", {} refused", r.refused)
        } else {
            String::new()
        };
        println!(
            "{}  {:<10} {}  {mode}",
            when(r.last),
            printable(&r.agent),
            printable(&r.folder)
        );
        println!(
            "  {} run{}{refused}; {} value{}{}",
            r.runs,
            if r.runs == 1 { "" } else { "s" },
            r.values.len(),
            if r.values.len() == 1 { "" } else { "s" },
            if r.values.is_empty() {
                String::new()
            } else {
                format!(": {}", printable(&r.values.join(", ")))
            }
        );
    }
    Ok(())
}
