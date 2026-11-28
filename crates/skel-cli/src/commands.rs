//! The commands that need skeletald (SPEC-004 section 2).

#![allow(clippy::print_stdout)] // values and listings go to stdout by design

use std::io::{IsTerminal, Write};

use skel_proto::Client;
use skel_proto::methods::*;
use skel_proto::secret;
use zeroize::Zeroizing;

use crate::exit;
use crate::service::{
    Fail, Result, ask_yes, call, connect, new_password, prompt_hidden, read_stdin,
};

/// Adds the vault when the path is just an item and there's one vault.
fn full_path(c: &mut Client, path: &str) -> Result<String> {
    if path.contains('/') {
        return Ok(path.to_owned());
    }
    let (vaults, _) = call::<VaultList>(c, &Empty {}, &[])?;
    match vaults.as_slice() {
        [v] => Ok(format!("{}/{path}", v.name)),
        [] => Err(
            Fail::new("SKEL-E430", exit::NOT_FOUND, "you have no vaults yet")
                .fix("run `skel init`"),
        ),
        _ => Err(Fail::usage(format!(
            "say which vault: e.g. {}/{path}",
            vaults[0].name
        ))),
    }
}

pub fn init(vault: &str, json: bool) -> Result<()> {
    let mut c = connect()?;
    let pw = new_password()?;
    let (r, words) = call::<Init>(
        &mut c,
        &InitParams {
            vault: vault.to_owned(),
            password: 0,
        },
        &[pw.as_bytes()],
    )?;
    let words = String::from_utf8_lossy(&words[0]).into_owned();
    let words = Zeroizing::new(words);
    if json {
        println!(
            "{}",
            serde_json::json!({"vault_id": r.vault_id, "device_id": r.device_id})
        );
    }
    // The words go to the terminal only, never to a pipe or a log.
    let mut tty = std::fs::OpenOptions::new()
        .write(true)
        .open("/dev/tty")
        .map_err(|_| {
            Fail::usage("no terminal to show your recovery words on")
                .fix("run `skel init` in a terminal")
        })?;
    let list: Vec<&str> = words.split(' ').collect();
    let _ = writeln!(
        tty,
        "\nYour vault `{vault}` is ready.\n\nRecovery words. Write them down and keep them somewhere safe.\nThey're shown once, and they're the only way back in if you forget your password.\n"
    );
    for (i, w) in list.iter().enumerate() {
        let _ = write!(tty, "  {:>2}. {:<10}", i + 1, w);
        if i % 4 == 3 {
            let _ = writeln!(tty);
        }
    }
    let _ = writeln!(tty);
    Ok(())
}

pub fn unlock() -> Result<()> {
    let mut c = connect()?;
    let pw = prompt_hidden("Password: ")?;
    call::<UnlockPassword>(
        &mut c,
        &UnlockPasswordParams { password: 0 },
        &[pw.as_bytes()],
    )?;
    eprintln!("Unlocked.");
    Ok(())
}

pub fn lock() -> Result<()> {
    let mut c = connect()?;
    call::<Lock>(&mut c, &Empty {}, &[])?;
    eprintln!("Locked.");
    Ok(())
}

pub fn status(json: bool) -> Result<()> {
    let mut c = connect()?;
    let (s, _) = call::<Status>(&mut c, &Empty {}, &[])?;
    if json {
        println!("{}", serde_json::to_string(&s).unwrap_or_default());
        return Ok(());
    }
    if !s.initialised {
        println!("Not set up yet. Run `skel init`.");
        return Ok(());
    }
    println!("{}", if s.locked { "Locked" } else { "Unlocked" });
    if let Some(d) = &s.device {
        println!("Device   {d}");
    }
    if s.chip.as_deref() == Some("software") {
        println!("Key      password only (no TPM or security key yet)");
    }
    for v in &s.vaults {
        let ro = if v.read_only {
            "  read-only: written by a newer Skeletal"
        } else {
            ""
        };
        println!("Vault    {}  {} items{ro}", v.name, v.items);
    }
    Ok(())
}

pub fn ls(filter: Option<&str>, json: bool) -> Result<()> {
    let mut c = connect()?;
    let (vault, query) = match filter {
        None => (None, None),
        Some(f) => match f.split_once('/') {
            Some((v, q)) => (Some(v.to_owned()), (!q.is_empty()).then(|| q.to_owned())),
            None => (Some(f.to_owned()), None),
        },
    };
    let (items, _) = call::<ItemList>(
        &mut c,
        &ItemListParams {
            vault,
            query,
            item_type: None,
        },
        &[],
    )?;
    if json {
        println!("{}", serde_json::to_string(&items).unwrap_or_default());
        return Ok(());
    }
    if items.is_empty() {
        eprintln!("No items.");
    }
    let w = items
        .iter()
        .map(|i| i.vault.len() + i.name.len() + 1)
        .max()
        .unwrap_or(0);
    for it in &items {
        let name = format!("{}/{}", it.vault, it.name);
        let mut extra: Vec<String> = Vec::new();
        if let Some(e) = &it.env {
            extra.push(format!("${e}"));
        }
        for f in &it.fields {
            match &f.plain {
                Some(p) if f.name != "notes" => extra.push(format!("{}={p}", f.name)),
                _ => {}
            }
        }
        let flag = if it.flagged {
            "  ! changed outside Skeletal"
        } else {
            ""
        };
        println!("{name:<w$}  {:<8} {}{flag}", it.item_type, extra.join("  "));
    }
    Ok(())
}

pub fn get(path: &str, reveal: bool, json: bool) -> Result<()> {
    let mut c = connect()?;
    let path = full_path(&mut c, path)?;
    let (_, mut values) = call::<ItemGet>(&mut c, &PathParams { path: path.clone() }, &[])?;
    let value = values
        .pop()
        .ok_or_else(|| Fail::new("SKEL-E411", exit::SERVICE, "skeletald sent no value"))?;
    let out = std::io::stdout();
    if json {
        let s = Zeroizing::new(String::from_utf8_lossy(&value).into_owned());
        let v = serde_json::json!({"path": path, "value": &*s});
        println!("{v}");
        return Ok(());
    }
    if out.is_terminal() && !reveal {
        return crate::clipboard::copy(&value, &path);
    }
    let mut lock = out.lock();
    lock.write_all(&value)
        .map_err(|e| Fail::usage(e.to_string()))?;
    if out.is_terminal() {
        let _ = lock.write_all(b"\n");
    }
    Ok(())
}

/// Splits `field=value` arguments into plain fields. A secret field given
/// that way is refused: it would sit in `ps` and shell history.
fn plain_args(args: &[String]) -> Result<std::collections::BTreeMap<String, String>> {
    let mut out = std::collections::BTreeMap::new();
    for a in args {
        let (k, v) = a
            .split_once('=')
            .ok_or_else(|| Fail::usage(format!("`{a}` should look like field=value")))?;
        out.insert(k.to_owned(), v.to_owned());
    }
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
pub fn set(
    path: &str,
    item_type: Option<String>,
    env: Option<String>,
    field: Option<String>,
    args: &[String],
    stdin: bool,
    from_file: Option<&std::path::Path>,
    no_value: bool,
) -> Result<()> {
    let mut c = connect()?;
    let path = full_path(&mut c, path)?;
    let plain = plain_args(args)?;
    let ty = item_type
        .as_deref()
        .and_then(skel_core::format::ItemType::from_name);
    if let Some(t) = &item_type
        && ty.is_none()
    {
        return Err(Fail::usage(format!("`{t}` isn't an item type")));
    }
    // Which field gets the secret value: --field, else the type's main one.
    let existing = {
        let (vault, item) = path.split_once('/').unwrap_or(("", &path));
        let (items, _) = call::<ItemList>(
            &mut c,
            &ItemListParams {
                vault: Some(vault.to_owned()),
                query: None,
                item_type: None,
            },
            &[],
        )?;
        items.into_iter().find(|i| i.name == item)
    };
    let kind = ty
        .or_else(|| {
            existing
                .as_ref()
                .and_then(|e| skel_core::format::ItemType::from_name(&e.item_type))
        })
        .unwrap_or(skel_core::format::ItemType::Env);
    for k in plain.keys() {
        if kind.is_sealed_by_default(k) {
            return Err(Fail::usage(format!(
                "`{k}` is a secret field, so it can't go on the command line"
            ))
            .fix(format!(
                "run `skel set {path} --field {k}` and type it at the prompt, or use --stdin"
            )));
        }
    }
    let target = field.unwrap_or_else(|| kind.main_field().to_owned());
    let value: Option<Zeroizing<Vec<u8>>> =
        if no_value || (!plain.is_empty() && !stdin && from_file.is_none() && existing.is_some()) {
            None
        } else if stdin {
            Some(read_stdin()?)
        } else if let Some(f) = from_file {
            Some(Zeroizing::new(std::fs::read(f).map_err(|e| {
                Fail::usage(format!("can't read {}: {e}", f.display()))
            })?))
        } else {
            let v = prompt_hidden(&format!("{path}#{target}: "))?;
            Some(Zeroizing::new(v.as_bytes().to_vec()))
        };
    let pairs = match &value {
        Some(v) => Some(
            secret::encode_pairs([(target.as_str(), &v[..])])
                .ok_or_else(|| Fail::usage("values can't contain a NUL byte"))?,
        ),
        None => None,
    };
    let params = ItemPutParams {
        path: path.clone(),
        item_type,
        env,
        plain,
        values: pairs.as_ref().map(|_| 0),
        create: false,
    };
    let secrets: Vec<&[u8]> = pairs.iter().map(|p| &p[..]).collect();
    let (r, _) = call::<ItemPut>(&mut c, &params, &secrets)?;
    if value.is_some() {
        eprintln!("Saved {path}#{target} (version {}).", r.version);
    } else {
        eprintln!("Saved {path}.");
    }
    Ok(())
}

/// `32`, `32 symbols`, `letters digits`, `6 words`.
pub fn parse_recipe(words: &[String]) -> Result<Option<RecipeParams>> {
    if words.is_empty() {
        return Ok(None);
    }
    let mut r = RecipeParams {
        length: None,
        sets: None,
        words: None,
    };
    let mut sets = Vec::new();
    let mut n = None;
    for w in words {
        match w.as_str() {
            "words" | "word" => {
                r.words = Some(
                    n.take()
                        .unwrap_or(u32::from(skel_core::generate::DEFAULT_WORDS)),
                )
            }
            "chars" | "characters" => {}
            s if s.parse::<u32>().is_ok() => n = s.parse().ok(),
            s if skel_core::format::CharSet::from_name(s).is_some() => sets.push(s.to_owned()),
            s => {
                return Err(Fail::usage(format!("`{s}` isn't part of a recipe"))
                    .fix("e.g. `32 symbols`, `24 letters digits` or `6 words`"));
            }
        }
    }
    if r.words.is_none() {
        r.length = n;
        if !sets.is_empty() {
            r.sets = Some(sets.join(" "));
        }
    }
    Ok(Some(r))
}

pub fn generate(path: &str, recipe: &[String], item_type: Option<String>) -> Result<()> {
    let mut c = connect()?;
    let path = full_path(&mut c, path)?;
    let recipe = parse_recipe(recipe)?;
    if let Some(r) = &recipe {
        let rec = skel_core::format::Recipe {
            length: r.length.map(|l| l as u16),
            words: r.words.map(|w| w as u8),
            sets: r.sets.as_ref().map(|s| {
                s.split(' ')
                    .filter_map(skel_core::format::CharSet::from_name)
                    .collect()
            }),
            ..Default::default()
        };
        let bits = skel_core::generate::entropy_bits(&rec);
        if bits < 80.0 {
            eprintln!("warning: this recipe gives about {bits:.0} bits; 80 or more is safer");
        }
    }
    let (r, _) = call::<ItemGenerate>(
        &mut c,
        &ItemGenerateParams {
            path: path.clone(),
            item_type,
            recipe,
        },
        &[],
    )?;
    eprintln!("Generated {path} (version {}).", r.version);
    Ok(())
}

pub fn rotate(path: &str) -> Result<()> {
    let mut c = connect()?;
    let path = full_path(&mut c, path)?;
    let (vault, rest) = path.split_once('/').unwrap_or(("", &path));
    let (item, field) = rest
        .split_once('#')
        .map_or((rest, None), |(i, f)| (i, Some(f)));
    let (items, _) = call::<ItemList>(
        &mut c,
        &ItemListParams {
            vault: Some(vault.to_owned()),
            query: None,
            item_type: None,
        },
        &[],
    )?;
    let it = items.into_iter().find(|i| i.name == item).ok_or_else(|| {
        Fail::new(
            "SKEL-E330",
            exit::NOT_FOUND,
            format!("no item `{item}` in {vault}"),
        )
    })?;
    let kind = skel_core::format::ItemType::from_name(&it.item_type)
        .unwrap_or(skel_core::format::ItemType::Env);
    let field = field
        .map(str::to_owned)
        .unwrap_or_else(|| kind.main_field().to_owned());
    let has_recipe = it.fields.iter().any(|f| f.name == field && f.generate);
    let full = format!("{vault}/{item}#{field}");
    if has_recipe {
        let (r, _) = call::<ItemGenerate>(
            &mut c,
            &ItemGenerateParams {
                path: full.clone(),
                item_type: None,
                recipe: None,
            },
            &[],
        )?;
        eprintln!("Rotated {full} (version {}).", r.version);
    } else {
        let v = prompt_hidden(&format!("New value for {full}: "))?;
        let pairs = secret::encode_pairs([(field.as_str(), v.as_bytes())])
            .ok_or_else(|| Fail::usage("values can't contain a NUL byte"))?;
        let p = ItemPutParams {
            path: format!("{vault}/{item}"),
            values: Some(0),
            ..ItemPutParams::default()
        };
        let (r, _) = call::<ItemPut>(&mut c, &p, &[&pairs])?;
        eprintln!("Rotated {full} (version {}).", r.version);
    }
    eprintln!("Now change it where it's used, too.");
    Ok(())
}

fn date(t: i64) -> String {
    let d = skel_store::backups::Day::from_unix(t);
    let secs = t.rem_euclid(86_400);
    format!("{d} {:02}:{:02} UTC", secs / 3600, secs / 60 % 60)
}

pub fn history(path: &str, json: bool) -> Result<()> {
    let mut c = connect()?;
    let path = full_path(&mut c, path)?;
    let (h, _) = call::<ItemHistory>(&mut c, &PathParams { path }, &[])?;
    if json {
        println!("{}", serde_json::to_string(&h).unwrap_or_default());
        return Ok(());
    }
    for e in h {
        let cur = if e.current { "  current" } else { "" };
        println!(
            "{:<10} v{:<4} {}  {}{cur}",
            e.field,
            e.version,
            date(e.time),
            e.device
        );
    }
    Ok(())
}

pub fn restore(path: Option<&str>, version: Option<u32>, backup: Option<&str>) -> Result<()> {
    let mut c = connect()?;
    match (backup, path, version) {
        (Some(day), vault, None) => {
            let vault = match vault {
                Some(v) => v.to_owned(),
                None => full_path(&mut c, "x")?
                    .split('/')
                    .next()
                    .unwrap_or_default()
                    .to_owned(),
            };
            if !ask_yes(
                &format!(
                    "Bring back every item in `{vault}` as it was on {day}? Newer values stay in history."
                ),
                false,
            ) {
                return Err(Fail::new("SKEL-E420", exit::REFUSED, "cancelled"));
            }
            call::<BackupRestore>(
                &mut c,
                &BackupRestoreParams {
                    vault: vault.clone(),
                    day: day.to_owned(),
                },
                &[],
            )?;
            eprintln!("Restored {vault} from {day}.");
            Ok(())
        }
        (None, Some(p), Some(v)) => {
            let p = full_path(&mut c, p)?;
            let (r, _) = call::<ItemRestore>(
                &mut c,
                &ItemRestoreParams {
                    path: p.clone(),
                    version: v,
                },
                &[],
            )?;
            eprintln!("Restored {p} version {v} as version {}.", r.version);
            Ok(())
        }
        _ => Err(Fail::usage(
            "use `skel restore <path> <version>` or `skel restore --backup <date> [vault]`",
        )),
    }
}

pub fn backups(vault: Option<&str>) -> Result<()> {
    let mut c = connect()?;
    let vault = match vault {
        Some(v) => v.to_owned(),
        None => full_path(&mut c, "x")?
            .split('/')
            .next()
            .unwrap_or_default()
            .to_owned(),
    };
    let (days, _) = call::<BackupList>(&mut c, &PathParams { path: vault }, &[])?;
    for d in days {
        println!("{d}");
    }
    Ok(())
}

pub fn rm(path: &str, yes: bool) -> Result<()> {
    let mut c = connect()?;
    let path = full_path(&mut c, path)?;
    if !yes
        && !ask_yes(
            &format!("Delete {path}? Its values stay in history."),
            false,
        )
    {
        return Err(Fail::new("SKEL-E420", exit::REFUSED, "cancelled"));
    }
    call::<ItemDelete>(&mut c, &PathParams { path: path.clone() }, &[])?;
    eprintln!("Deleted {path}.");
    Ok(())
}

pub fn purge(path: &str, yes: bool) -> Result<()> {
    let mut c = connect()?;
    let path = full_path(&mut c, path)?;
    if !yes
        && !ask_yes(
            &format!(
                "Delete every old version of {path}, from history and backups? This can't be undone."
            ),
            false,
        )
    {
        return Err(Fail::new("SKEL-E420", exit::REFUSED, "cancelled"));
    }
    let (r, _) = call::<ItemPurge>(&mut c, &PathParams { path: path.clone() }, &[])?;
    eprintln!(
        "Purged {} old versions and cleaned {} backups.",
        r.versions, r.backups
    );
    drop(c);
    if ask_yes(
        "Copies already taken can't be recalled. Rotate this value now?",
        true,
    ) {
        rotate(&path)?;
    }
    Ok(())
}
