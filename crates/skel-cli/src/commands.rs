//! The commands that need skeletald (SPEC-004 section 2).

#![allow(clippy::print_stdout)] // values and listings go to stdout by design

use std::io::{IsTerminal, Write};

use skel_proto::Client;
use skel_proto::methods::*;
use skel_proto::secret;
use zeroize::Zeroizing;

use crate::exit;
use crate::service::{
    Fail, Result, ask_yes, call, connect, new_password, open_tty, prompt_hidden, read_stdin,
};

/// Reads a value from a file into one buffer that never regrows. Over
/// 1 MiB is refused.
fn read_file(f: &std::path::Path) -> Result<Zeroizing<Vec<u8>>> {
    use std::io::Read;
    let max = skel_core::crypto::seal::MAX_PLAINTEXT;
    let fail = |e: std::io::Error| Fail::usage(format!("can't read {}: {e}", f.display()));
    let file = std::fs::File::open(f).map_err(fail)?;
    let mut v = Zeroizing::new(Vec::with_capacity(max + 1));
    file.take(max as u64 + 1)
        .read_to_end(&mut v)
        .map_err(fail)?;
    if v.len() > max {
        return Err(Fail::usage(format!("{} is over 1 MiB", f.display())));
    }
    Ok(v)
}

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
    // The words can only be shown on a terminal, so check for one before
    // anything is created: a vault without its words has no way back.
    let mut tty = open_tty().map_err(|_| {
        Fail::usage("no terminal to show your recovery words on")
            .fix("run `skel init` in a terminal")
    })?;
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
    let words = words.first().ok_or_else(|| {
        Fail::new(
            "SKEL-E411",
            exit::SERVICE,
            "skeletald sent no recovery words",
        )
    })?;
    let words = std::str::from_utf8(words).map_err(|_| {
        Fail::new(
            "SKEL-E411",
            exit::SERVICE,
            "the recovery words were damaged",
        )
    })?;
    // The words go to the terminal only, never to a pipe or a log. If they
    // can't be shown, say so loudly: the user has to run recovery setup.
    let shown = show_words(&mut tty, vault, words);
    if let Err(e) = shown {
        return Err(Fail::new(
            "SKEL-E412",
            exit::CHECK_FAILED,
            format!("the vault was created but the recovery words couldn't be shown: {e}"),
        ));
    }
    if json {
        println!(
            "{}",
            serde_json::json!({"vault_id": r.vault_id, "device_id": r.device_id})
        );
    }
    Ok(())
}

fn show_words(tty: &mut std::fs::File, vault: &str, words: &str) -> std::io::Result<()> {
    writeln!(
        tty,
        "\nYour vault `{}` is ready.\n\nRecovery words. Write them down and keep them somewhere safe.\nThey're shown once, and they're the only way back in if you forget your password.\n",
        printable(vault)
    )?;
    for (i, w) in words.split(' ').enumerate() {
        write!(tty, "  {:>2}. {:<10}", i + 1, w)?;
        if i % 4 == 3 {
            writeln!(tty)?;
        }
    }
    writeln!(tty)?;
    tty.flush()
}

/// Vault contents can come from another device or writer. Control
/// characters (escape sequences, OSC 52 clipboard writes) are shown as
/// `\u{..}` so `skel ls` can't drive the terminal.
pub fn printable(s: &str) -> std::borrow::Cow<'_, str> {
    if !s.chars().any(char::is_control) {
        return std::borrow::Cow::Borrowed(s);
    }
    std::borrow::Cow::Owned(
        s.chars()
            .map(|c| {
                if c.is_control() {
                    c.escape_unicode().to_string()
                } else {
                    c.to_string()
                }
            })
            .collect(),
    )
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
    let names: Vec<String> = items
        .iter()
        .map(|it| format!("{}/{}", printable(&it.vault), printable(&it.name)))
        .collect();
    let w = names.iter().map(|n| n.chars().count()).max().unwrap_or(0);
    for (it, name) in items.iter().zip(names) {
        let mut extra: Vec<String> = Vec::new();
        if let Some(e) = &it.env {
            extra.push(format!("${}", printable(e)));
        }
        for f in &it.fields {
            match &f.plain {
                Some(p) if f.name != "notes" => {
                    extra.push(format!("{}={}", printable(&f.name), printable(p)))
                }
                _ => {}
            }
        }
        let flag = if it.flagged {
            "  ! changed outside Skeletal"
        } else {
            ""
        };
        println!(
            "{name:<w$}  {:<8} {}{flag}",
            printable(&it.item_type),
            extra.join("  ")
        );
    }
    Ok(())
}

pub fn get(path: &str, reveal: bool, json: bool) -> Result<()> {
    let mut c = connect()?;
    let path = full_path(&mut c, path)?;
    // At a terminal a value is copied, JSON or not; printing it there
    // takes --reveal. Both ask in Skeletal's own window first; a pipe is
    // asked about only for values outside this folder's repo (C-Q1, W1).
    let tty = std::io::stdout().is_terminal();
    let to = match (tty, reveal) {
        (false, _) => GetTo::Pipe,
        (true, false) => GetTo::Clipboard,
        (true, true) => GetTo::Screen,
    };
    let (_, mut values) = call::<ItemGet>(
        &mut c,
        &ItemGetParams {
            path: path.clone(),
            to,
        },
        &[],
    )?;
    let value = values
        .pop()
        .ok_or_else(|| Fail::new("SKEL-E411", exit::SERVICE, "skeletald sent no value"))?;
    if to == GetTo::Clipboard {
        return crate::clipboard::copy(&value, &path);
    }
    let out = std::io::stdout();
    let body = if json {
        json_value(&path, &value)?
    } else {
        value
    };
    let mut lock = out.lock();
    lock.write_all(&body)
        .and_then(|()| {
            if out.is_terminal() || json {
                lock.write_all(b"\n")
            } else {
                Ok(())
            }
        })
        .and_then(|()| lock.flush())
        .map_err(|e| Fail::usage(e.to_string()))?;
    Ok(())
}

/// `{"path":…,"value":…}` built straight into a wiped buffer. A value that
/// isn't UTF-8 is refused rather than silently changed.
fn json_value(path: &str, value: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let text = std::str::from_utf8(value).map_err(|_| {
        Fail::usage("this value isn't text, so it can't go in JSON")
            .fix("read it without --json, e.g. `skel get … > file`")
    })?;
    let path = serde_json::to_string(path).map_err(|e| Fail::usage(e.to_string()))?;
    let mut out = Zeroizing::new(Vec::with_capacity(path.len() + value.len() * 6 + 32));
    out.extend_from_slice(b"{\"path\":");
    out.extend_from_slice(path.as_bytes());
    out.extend_from_slice(b",\"value\":\"");
    for c in text.chars() {
        match c {
            '"' => out.extend_from_slice(b"\\\""),
            '\\' => out.extend_from_slice(b"\\\\"),
            c if (c as u32) < 0x20 || c == '\u{7f}' => {
                out.extend_from_slice(format!("\\u{:04x}", c as u32).as_bytes());
            }
            c => {
                let mut b = [0u8; 4];
                out.extend_from_slice(c.encode_utf8(&mut b).as_bytes());
            }
        }
    }
    out.extend_from_slice(b"\"}");
    Ok(out)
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
            Some(read_file(f)?)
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
        ..Default::default()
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
        let too_long =
            || Fail::usage("that recipe is too long").fix("e.g. `32 symbols` or `6 words`");
        let rec = skel_core::format::Recipe {
            length: r
                .length
                .map(u16::try_from)
                .transpose()
                .map_err(|_| too_long())?,
            words: r
                .words
                .map(u8::try_from)
                .transpose()
                .map_err(|_| too_long())?,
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
            printable(&e.field),
            e.version,
            date(e.time),
            printable(&e.device)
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

/// Renames an item; skeletald seals its values again under the new name.
pub fn mv(path: &str, to: &str) -> Result<()> {
    let mut c = connect()?;
    let path = full_path(&mut c, path)?;
    let p = ItemMoveParams {
        path: path.clone(),
        to: to.to_owned(),
    };
    let (r, _) = call::<ItemMove>(&mut c, &p, &[])?;
    let vault = path.split('/').next().unwrap_or_default();
    match r.vaults.len() {
        0 | 1 => eprintln!("Renamed {path} to {vault}/{to}."),
        n => eprintln!(
            "Renamed {path} to {vault}/{to}, and updated refs to it in {} other vault{}.",
            n - 1,
            if n == 2 { "" } else { "s" }
        ),
    }
    Ok(())
}

/// `--yes` is accepted but changes nothing: skeletald's own window asks.
pub fn rm(path: &str, _yes: bool) -> Result<()> {
    let mut c = connect()?;
    let path = full_path(&mut c, path)?;
    call::<ItemDelete>(&mut c, &PathParams { path: path.clone() }, &[])?;
    eprintln!("Deleted {path}.");
    Ok(())
}

/// `--yes` is accepted but changes nothing: skeletald's own window asks.
pub fn purge(path: &str, _yes: bool) -> Result<()> {
    let mut c = connect()?;
    let path = full_path(&mut c, path)?;
    let (r, _) = call::<ItemPurge>(&mut c, &PathParams { path: path.clone() }, &[])?;
    eprintln!(
        "Purged {} old versions and cleaned {} backups.",
        r.versions, r.backups
    );
    if r.store_left > 0 {
        eprintln!(
            "warning: {} old copies stay in the store until your other devices catch up; run this again later to finish",
            r.store_left
        );
    }
    if let Some(e) = &r.store_error {
        eprintln!(
            "warning: old copies in the store couldn't be cleaned up ({}); run this again to retry",
            printable(e)
        );
    }
    drop(c);
    if ask_yes(
        "Copies already taken can't be recalled. Rotate this value now?",
        true,
    ) {
        rotate(&path)?;
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn strs(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn recipes() {
        assert!(parse_recipe(&[]).unwrap().is_none());
        let r = parse_recipe(&strs(&["32", "symbols"])).unwrap().unwrap();
        assert_eq!(
            (r.length, r.sets.as_deref(), r.words),
            (Some(32), Some("symbols"), None)
        );
        let r = parse_recipe(&strs(&["24", "letters", "digits"]))
            .unwrap()
            .unwrap();
        assert_eq!(r.sets.as_deref(), Some("letters digits"));
        let r = parse_recipe(&strs(&["6", "words"])).unwrap().unwrap();
        assert_eq!((r.words, r.length), (Some(6), None));
        let r = parse_recipe(&strs(&["words"])).unwrap().unwrap();
        assert_eq!(r.words, Some(u32::from(skel_core::generate::DEFAULT_WORDS)));
        assert!(parse_recipe(&strs(&["32", "emoji"])).is_err());
    }

    #[test]
    fn plain_arguments() {
        let p = plain_args(&strs(&["url=https://x.test/a=b", "user="])).unwrap();
        assert_eq!(p["url"], "https://x.test/a=b");
        assert_eq!(p["user"], "");
        assert!(plain_args(&strs(&["novalue"])).is_err());
    }

    #[test]
    fn control_characters_are_escaped() {
        assert_eq!(printable("github"), "github");
        let s = printable("x\u{1b}]52;c;AAAA\u{7}y");
        assert!(!s.chars().any(char::is_control), "{s}");
        assert!(s.starts_with('x') && s.ends_with('y'));
    }

    #[test]
    fn json_values() {
        let j = json_value("p/q", b"a\"b\\c\n\x1b").unwrap();
        let v: serde_json::Value = serde_json::from_slice(&j).unwrap();
        assert_eq!(v["value"], "a\"b\\c\n\u{1b}");
        assert_eq!(v["path"], "p/q");
        let j = json_value("p", "héllo ✓".as_bytes()).unwrap();
        let v: serde_json::Value = serde_json::from_slice(&j).unwrap();
        assert_eq!(v["value"], "héllo ✓");
        assert!(json_value("p", &[0xff]).is_err());
    }
}
