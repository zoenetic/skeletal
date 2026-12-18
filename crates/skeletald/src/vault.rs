//! One unlocked home vault: its keys, verified log, history, pointer and
//! file, plus every write. Each write goes the same way:
//!
//! 1. edit the file and history in memory, sealing new values;
//! 2. append signed log entries (the new item MAC among them);
//! 3. put sealed snapshot, history, log and manifest objects in the store;
//! 4. save state, then the vault file, then sign and save the new pointer
//!    and high-water mark;
//! 5. rewrite today's backup.

use std::collections::BTreeSet;
use std::path::PathBuf;

use skel_core::crypto::{Key, seal, sign};
use skel_core::format::{self, EditError, Item, ItemType, Parsed, SkelFile, Value, VaultFile};
use skel_core::vault::history::Version;
use skel_core::vault::object::{self, Kind};
use skel_core::vault::{
    Backup, Body, HighWater, History, Log, LogState, Manifest, Pointer, SealedKeys, SignedPointer,
    Signer, VaultKeys, mac,
};
use skel_proto::{Code, RpcError};
use skel_store::backups::Day;
use skel_store::{Backend, Backups, Candidate, FolderStore};
use zeroize::Zeroizing;

use crate::home::Home;

pub(crate) fn rpc(code: Code, msg: impl Into<String>) -> RpcError {
    RpcError::new(code, msg)
}

fn io(e: impl std::fmt::Display) -> RpcError {
    rpc(Code::Internal, format!("couldn't save: {e}"))
}

fn tampered(what: impl std::fmt::Display) -> RpcError {
    rpc(Code::Tampered, format!("{what}")).fix("don't use this vault until you've checked it; `skel restore --backup` brings back a daily backup")
}

/// The device's own signing identity, held while unlocked.
#[derive(Debug)]
pub struct Me {
    pub device_id: String,
    pub signing: sign::SigningKey,
}

#[derive(Debug)]
pub struct Vault {
    pub id: String,
    pub name: String,
    pub keys: VaultKeys,
    pub sealed_keys: SealedKeys,
    pub log: Log,
    pub state: LogState,
    pub history: History,
    pub file: Parsed,
    /// The file text as last read or written, to notice outside edits.
    pub file_text: String,
    pub path: PathBuf,
    pub pointer: Option<SignedPointer>,
    pub hwm: Option<HighWater>,
    /// Items whose MAC doesn't match the log (edited outside Skeletal).
    pub flagged: BTreeSet<String>,
}

pub fn vault_file(p: &Parsed) -> Option<&VaultFile> {
    match &p.file {
        SkelFile::Vault(v) => Some(v),
        _ => None,
    }
}

/// Splits `vault/item` or `vault/item#field`.
pub fn split_path(path: &str) -> Result<(String, String, Option<String>), RpcError> {
    let r = format::RefPath::parse(path).map_err(|_| {
        rpc(
            Code::Invalid,
            format!("`{path}` isn't a path like vault/item or vault/item#field"),
        )
    })?;
    Ok((r.vault, r.item, r.field))
}

impl Vault {
    /// Loads and checks a vault's state. Any failed check refuses the vault.
    pub fn load(
        home: &Home,
        id: &str,
        me: &Me,
        xwing: &skel_core::crypto::xwing::SecretKey,
    ) -> Result<Vault, RpcError> {
        let dir = home.state(id);
        let read = |name: &str| -> Result<Vec<u8>, RpcError> {
            home.read(&dir.join(name))
                .map_err(io)?
                .ok_or_else(|| tampered(format!("vault {id} is missing its {name} file")))
        };
        let sealed_keys = SealedKeys::parse(&read("keys")?)
            .map_err(|_| tampered("the vault keys are damaged"))?;
        if sealed_keys.vault_id != id {
            return Err(tampered("the vault keys belong to another vault"));
        }
        let log = Log::parse(&read("log")?)
            .map_err(|e| tampered(format!("the vault log is damaged: {e}")))?;
        if log.vault_id != id {
            return Err(tampered("the vault log belongs to another vault"));
        }
        let state = log
            .verify()
            .map_err(|e| tampered(format!("the vault log doesn't check out: {e}")))?;
        let keys = sealed_keys
            .open(&me.device_id, xwing, &state.epochs)
            .map_err(|_| tampered("this device can't open the vault keys"))?;
        match state.members.get(&Signer::Device(me.device_id.clone())) {
            Some(k) if *k == me.signing.verifying_key() => {}
            _ => return Err(tampered("this device isn't a member of the vault's log")),
        }
        finish_pending(home, id, me, &keys, &log, &state)?;
        let history = object::open(&keys, Kind::History, &read("history")?)
            .ok()
            .and_then(|b| History::parse(&b).ok())
            .ok_or_else(|| tampered("the item history is damaged"))?;
        let pointer = match home.read(&dir.join("pointer")).map_err(io)? {
            None => None,
            Some(b) => Some(SignedPointer::parse(&b).map_err(|e| tampered(e.to_string()))?),
        };
        let hwm = read_hwm(home, &dir)?;
        if let Some(p) = &pointer {
            let signer = state
                .members
                .get(&Signer::Device(p.pointer.device.clone()))
                .ok_or_else(|| tampered("the pointer is signed by an unknown device"))?;
            HighWater::accept(hwm, p, signer, id, &log, &state)
                .map_err(|e| tampered(e.to_string()))?;
        } else if hwm.is_some() {
            return Err(tampered("the vault's pointer is missing"));
        }
        let (name, path, file, text) = find_file(home, id)?;
        let mut v = Vault {
            id: id.to_owned(),
            name,
            keys,
            sealed_keys,
            log,
            state,
            history,
            file,
            file_text: text,
            path,
            pointer,
            hwm,
            flagged: BTreeSet::new(),
        };
        v.check_macs();
        Ok(v)
    }

    fn mac_key(&self) -> &Key {
        self.keys.current()
    }

    fn check_macs(&mut self) {
        self.flagged.clear();
        let Some(vf) = vault_file(&self.file) else {
            return;
        };
        for item in &vf.items {
            let ok = self
                .state
                .macs
                .get(&item.name)
                .is_some_and(|m| mac::verify(self.mac_key(), &self.id, item, m));
            if !ok {
                self.flagged.insert(item.name.clone());
            }
        }
    }

    /// Picks up edits made to the file outside Skeletal since we last
    /// looked. Changed items get flagged by their MAC.
    pub fn refresh(&mut self, home: &Home) -> Result<(), RpcError> {
        let text = match home.read(&self.path).map_err(io)? {
            Some(b) => String::from_utf8(b)
                .map_err(|_| rpc(Code::Invalid, "the vault file isn't UTF-8"))?,
            None => {
                return Err(rpc(
                    Code::NotFound,
                    format!("the vault file {} is gone", self.path.display()),
                ));
            }
        };
        if text != self.file_text {
            self.file = format::parse(&text).map_err(|d| {
                let first = d
                    .first()
                    .map(|d| format!("line {}: {}", d.position.line, d.message))
                    .unwrap_or_default();
                rpc(
                    Code::Invalid,
                    format!(
                        "{} has an error, so it can't be changed: {first}",
                        self.path.display()
                    ),
                )
                .fix("run `skel check` on it")
            })?;
            self.file_text = text;
            self.check_macs();
        }
        Ok(())
    }

    pub fn items(&self) -> &[Item] {
        vault_file(&self.file).map_or(&[], |v| v.items.as_slice())
    }

    pub fn item(&self, name: &str) -> Option<&Item> {
        self.items().iter().find(|i| i.name == name)
    }

    pub fn read_only(&self) -> bool {
        self.file.read_only()
    }

    /// Opens one sealed field. Refuses flagged items (F3).
    pub fn open_field(&self, item: &str, field: &str) -> Result<Zeroizing<Vec<u8>>, RpcError> {
        let it = self
            .item(item)
            .ok_or_else(|| rpc(Code::NotFound, format!("no item `{item}` in {}", self.name)))?;
        if self.flagged.contains(item) {
            return Err(rpc(
                Code::Tampered,
                format!("`{}/{item}` was changed outside Skeletal", self.name),
            )
            .fix(format!(
                "check it, then confirm with `skel set {}/{item}`",
                self.name
            )));
        }
        let f = it.field(field).ok_or_else(|| {
            rpc(
                Code::NotFound,
                format!("`{}/{item}` has no field `{field}`", self.name),
            )
        })?;
        match f.values.first() {
            Some(Value::Sealed(text)) => {
                let path = seal::ValuePath {
                    vault_id: &self.id,
                    item_type: it.kind.as_str(),
                    item_name: item,
                    field,
                };
                let opened = seal::open(|e| self.keys.get(e), path, b"", text).map_err(|_| {
                    tampered(format!(
                        "the sealed value of `{}/{item}#{field}` doesn't open",
                        self.name
                    ))
                })?;
                let want = self.state.versions.get(&format!("{item}#{field}")).copied();
                if want.is_some_and(|w| w != opened.version) {
                    return Err(tampered(format!(
                        "`{}/{item}#{field}` holds an old version",
                        self.name
                    )));
                }
                Ok(opened.plaintext)
            }
            Some(Value::String(s)) => Ok(Zeroizing::new(s.as_bytes().to_vec())),
            Some(Value::Integer(n)) => Ok(Zeroizing::new(n.to_string().into_bytes())),
            Some(Value::Bool(b)) => Ok(Zeroizing::new(b.to_string().into_bytes())),
            Some(Value::Float(x)) => Ok(Zeroizing::new(x.to_string().into_bytes())),
            Some(Value::Ref(r)) => Err(rpc(
                Code::Invalid,
                format!("`{field}` refers to {r}; get that instead"),
            )),
            None => Err(rpc(
                Code::NotFound,
                format!("`{}/{item}#{field}` is empty", self.name),
            )),
        }
    }

    fn next_version(&self, item: &str, field: &str) -> u32 {
        self.state
            .versions
            .get(&format!("{item}#{field}"))
            .copied()
            .unwrap_or(0)
            + 1
    }

    /// Seals `plain` for `item#field` at its next version.
    pub fn seal_value(
        &self,
        kind: ItemType,
        item: &str,
        field: &str,
        plain: &[u8],
    ) -> Result<(String, u32), RpcError> {
        let version = self.next_version(item, field);
        let path = seal::ValuePath {
            vault_id: &self.id,
            item_type: kind.as_str(),
            item_name: item,
            field,
        };
        let text = seal::seal(
            self.keys.current(),
            self.keys.current_epoch(),
            path,
            version,
            b"",
            plain,
        )
        .map_err(|e| rpc(Code::Internal, e.to_string()))?;
        Ok((text, version))
    }

    /// Applies a change. `edit` changes the file; `sealed` lists the
    /// `(field, sealed text, version)` it wrote, for the log and history.
    pub fn write(
        &mut self,
        home: &Home,
        me: &Me,
        now: i64,
        item: &str,
        edit: impl FnOnce(&mut format::Editor) -> Result<(), EditError>,
        sealed: &[(String, String, u32)],
    ) -> Result<u32, RpcError> {
        if self.read_only() {
            return Err(
                rpc(Code::ReadOnly, "this vault was written by a newer Skeletal")
                    .fix("update Skeletal to edit it"),
            );
        }
        let mut ed = self.file.edit().map_err(edit_err)?;
        edit(&mut ed).map_err(edit_err)?;
        let new_file = ed.finish().map_err(edit_err)?;
        let new_item = vault_file(&new_file)
            .and_then(|v| v.items.iter().find(|i| i.name == item))
            .cloned();

        // History: whatever sealed value a field held before goes in.
        let mut history = self.history.clone();
        if let Some(old) = self.item(item) {
            for (field, _, _) in sealed {
                if let Some(Value::Sealed(text)) = old.field(field).and_then(|f| f.values.first()) {
                    let version = self
                        .state
                        .versions
                        .get(&format!("{item}#{field}"))
                        .copied()
                        .unwrap_or(0);
                    history.record(
                        item,
                        field,
                        Version {
                            version,
                            time: now,
                            device: me.device_id.clone(),
                            sealed: text.clone(),
                        },
                    );
                }
            }
        }
        history.prune(now);

        let mut bodies: Vec<Body> = sealed
            .iter()
            .map(|(field, text, version)| Body::Write {
                path: format!("{item}#{field}"),
                version: *version,
                sealed_hash: *blake3::hash(text.as_bytes()).as_bytes(),
            })
            .collect();
        match &new_item {
            Some(it) => bodies.push(Body::Meta {
                item: item.to_owned(),
                mac: mac::item_mac(self.mac_key(), &self.id, it),
            }),
            None => bodies.push(Body::Delete {
                item: item.to_owned(),
            }),
        }
        self.commit(home, me, now, bodies, new_file, history)?;
        Ok(sealed.iter().map(|s| s.2).max().unwrap_or(0))
    }

    /// Steps 2 to 5 of a write.
    pub fn commit(
        &mut self,
        home: &Home,
        me: &Me,
        now: i64,
        bodies: Vec<Body>,
        file: Parsed,
        history: History,
    ) -> Result<(), RpcError> {
        let mut log = self.log.clone();
        for b in bodies {
            log.append(Signer::Device(me.device_id.clone()), &me.signing, now, b)
                .map_err(|e| rpc(Code::Internal, format!("couldn't record the change: {e}")))?;
        }
        let state = log
            .verify()
            .map_err(|e| rpc(Code::Internal, e.to_string()))?;
        let text = file.canonical();
        let log_bytes = log.to_bytes();
        let history_bytes = history.to_bytes();
        let sealed = |kind, b: &[u8]| {
            object::seal(&self.keys, kind, b).map_err(|e| rpc(Code::Internal, e.to_string()))
        };
        let snap = sealed(Kind::Snapshot, text.as_bytes())?;
        let hist = sealed(Kind::History, &history_bytes)?;
        let logo = sealed(Kind::Log, &log_bytes)?;

        let store = FolderStore::open(home.store(&self.id)).map_err(io)?;
        let manifest = Manifest {
            vault_id: self.id.clone(),
            log_head: state.head,
            snapshot: store.put(&snap).map_err(io)?,
            history: store.put(&hist).map_err(io)?,
            log: store.put(&logo).map_err(io)?,
            files: vec![],
        };
        let mf = store
            .put(&sealed(Kind::Manifest, &manifest.to_bytes())?)
            .map_err(io)?;
        let pointer = Pointer {
            vault_id: self.id.clone(),
            seq: state.seq,
            log_head: state.head,
            epoch: self.keys.current_epoch(),
            parent: self.pointer.as_ref().map_or([0; 32], |p| p.pointer.hash()),
            manifest: mf,
            format: state.format,
            device: me.device_id.clone(),
        };
        let signed = pointer.sign(&me.signing);
        let hwm = HighWater::accept(
            self.hwm,
            &signed,
            &me.signing.verifying_key(),
            &self.id,
            &log,
            &state,
        )
        .map_err(|e| tampered(e.to_string()))?;

        // The new pointer goes down as `pending` first, then the log, which
        // is the record. If anything after the log fails, memory follows
        // the log, and `load` finishes the rest from `pending` and the
        // store (everything it needs was put there above), so the change
        // is never half there after a restart.
        let dir = home.state(&self.id);
        let pointer_bytes = signed.to_bytes();
        home.write(&dir.join(PENDING), &pointer_bytes).map_err(io)?;
        home.write(&dir.join("log"), &log_bytes).map_err(io)?;
        let seq = signed.pointer.seq;
        self.log = log;
        self.state = state;
        self.history = history;
        self.file = file;
        self.file_text = text;
        self.pointer = Some(signed);
        self.hwm = Some(hwm);
        self.check_macs();
        let rest = (|| {
            home.write(&dir.join("history"), &hist)?;
            home.write(&self.path, self.file_text.as_bytes())?;
            home.write(&dir.join("pointer"), &pointer_bytes)?;
            home.write(&dir.join("hwm"), &hwm.to_bytes())?;
            store
                .put_candidate(&Candidate {
                    device: me.device_id.clone(),
                    seq,
                    bytes: pointer_bytes.clone(),
                })
                .map_err(std::io::Error::other)?;
            store
                .prune_candidates(seq.saturating_sub(1))
                .map_err(std::io::Error::other)?;
            std::fs::remove_file(dir.join(PENDING))
        })();
        // The change is in the log, so it has happened: say so rather than
        // fail it (a retry would write it twice). `pending` stays, and the
        // next start finishes the job.
        if let Err(e) = rest {
            eprintln!(
                "skeletald: {} changed, but saving it fully failed ({e}); it will finish on the next start",
                self.id
            );
        }
        // The change has landed; a failed backup mustn't report it as failed
        // (a retry would write a second version).
        if let Err(e) = self.backup_today(home, now) {
            eprintln!(
                "skeletald: today's backup of {} failed: {}",
                self.id, e.data.message
            );
        }
        Ok(())
    }

    /// The file as last recorded (the snapshot the pointer names), to see
    /// what an edit in the editor changed. `None` before the first write.
    pub fn committed(&self, home: &Home) -> Result<Option<Parsed>, RpcError> {
        let Some(sp) = &self.pointer else {
            return Ok(None);
        };
        let store = FolderStore::open(home.store(&self.id)).map_err(io)?;
        let get = |h: &[u8; 32]| -> Result<Vec<u8>, RpcError> {
            store
                .get(h)
                .map_err(io)?
                .ok_or_else(|| tampered("the last recorded copy of the vault is missing"))
        };
        let manifest = object::open(&self.keys, Kind::Manifest, &get(&sp.pointer.manifest)?)
            .ok()
            .and_then(|b| Manifest::parse(&b).ok())
            .ok_or_else(|| tampered("the vault's manifest is damaged"))?;
        let snap = object::open(&self.keys, Kind::Snapshot, &get(&manifest.snapshot)?)
            .map_err(|_| tampered("the last recorded copy of the vault is damaged"))?;
        let text = std::str::from_utf8(&snap)
            .map_err(|_| tampered("the last recorded copy of the vault is damaged"))?;
        format::parse(text)
            .map(Some)
            .map_err(|_| tampered("the last recorded copy of the vault doesn't parse"))
    }

    /// The current version recorded for `item#field`, 0 if none.
    pub fn version_of(&self, item: &str, field: &str) -> u32 {
        self.state
            .versions
            .get(&format!("{item}#{field}"))
            .copied()
            .unwrap_or(0)
    }

    /// Records the file as saved from the editor (SPEC-005 section 4):
    /// `sealed` are `(item, field, text, version)` newly recorded, `items`
    /// the items whose new content is trusted (fresh MAC). The file on
    /// disk is already the new one; `old` is the last recorded copy, for
    /// history.
    pub fn record_saved(
        &mut self,
        home: &Home,
        me: &Me,
        now: i64,
        sealed: &[(String, String, String, u32)],
        items: &[String],
        old: Option<&Parsed>,
    ) -> Result<(), RpcError> {
        let old_vf = old.and_then(vault_file);
        let mut history = self.history.clone();
        for (item, field, _, _) in sealed {
            if let Some(Value::Sealed(text)) = old_vf
                .and_then(|f| f.item(item))
                .and_then(|i| i.field(field))
                .and_then(|f| f.values.first())
            {
                history.record(
                    item,
                    field,
                    Version {
                        version: self.version_of(item, field),
                        time: now,
                        device: me.device_id.clone(),
                        sealed: text.clone(),
                    },
                );
            }
        }
        history.prune(now);
        let mut bodies: Vec<Body> = sealed
            .iter()
            .map(|(item, field, text, version)| Body::Write {
                path: format!("{item}#{field}"),
                version: *version,
                sealed_hash: *blake3::hash(text.as_bytes()).as_bytes(),
            })
            .collect();
        for name in items {
            if let Some(it) = self.item(name) {
                bodies.push(Body::Meta {
                    item: name.clone(),
                    mac: mac::item_mac(self.mac_key(), &self.id, it),
                });
            }
        }
        let file = self.file.clone();
        self.commit(home, me, now, bodies, file, history)
    }

    /// What accepting `item` as the file has it would change, as the
    /// prompt says it (names only, never values), after checking every
    /// sealed value in it opens as this item's own field. `old` is the last
    /// recorded copy.
    pub fn accept_changes(
        &self,
        item: &str,
        old: Option<&Parsed>,
    ) -> Result<Vec<String>, RpcError> {
        let it = self
            .item(item)
            .ok_or_else(|| rpc(Code::NotFound, format!("no item `{item}` in {}", self.name)))?;
        let before = old.and_then(vault_file).and_then(|f| f.item(item));
        let mut lines = Vec::new();
        match before {
            None => lines.push(format!("{item}: new {}", it.kind)),
            Some(b) if b.kind != it.kind => {
                lines.push(format!("{item}: type {} to {}", b.kind, it.kind));
            }
            Some(_) => {}
        }
        for f in &it.fields {
            let was = before.and_then(|b| b.field(&f.name));
            // A new field's recipe comes with it; an old field's recipe
            // can change on its own.
            let recipe_changed = was.is_some_and(|w| w.generate != f.generate);
            if was.is_none_or(|w| w.values != f.values) {
                let sealed = f.values.iter().any(|v| matches!(v, Value::Sealed(_)));
                if sealed {
                    self.reseal_plain(it, &f.name)?;
                }
                let line = match (was.is_some(), sealed, f.values.first()) {
                    (_, true, _) => format!("{item}#{}: sealed value", f.name),
                    (_, false, Some(Value::Ref(r))) => {
                        format!("{item}#{}: refers to {r}", f.name)
                    }
                    (false, _, _) => format!("{item}#{}: added", f.name),
                    (true, _, _) => format!("{item}#{}: changed", f.name),
                };
                lines.push(line);
            }
            if recipe_changed {
                lines.push(format!("{item}#{}: recipe changed", f.name));
            }
        }
        if let Some(b) = before {
            for f in &b.fields {
                if it.field(&f.name).is_none() {
                    lines.push(format!("{item}#{}: removed", f.name));
                }
            }
        }
        if lines.is_empty() {
            lines.push(format!("{item}: layout or comments only"));
        }
        Ok(lines)
    }

    /// Opens the sealed value of `item#field` as the file has it, whatever
    /// its version, refusing one sealed for another item, field or vault.
    fn reseal_plain(&self, it: &Item, field: &str) -> Result<Zeroizing<Vec<u8>>, RpcError> {
        let f = it
            .field(field)
            .ok_or_else(|| rpc(Code::NotFound, "no such field"))?;
        let [Value::Sealed(text)] = f.values.as_slice() else {
            return Err(rpc(
                Code::Invalid,
                format!("`{}#{field}` holds a sealed value and another", it.name),
            ));
        };
        let path = seal::ValuePath {
            vault_id: &self.id,
            item_type: it.kind.as_str(),
            item_name: &it.name,
            field,
        };
        seal::open(|e| self.keys.get(e), path, b"", text)
            .map(|o| o.plaintext)
            .map_err(|_| {
                rpc(
                    Code::Invalid,
                    format!(
                        "`{}#{field}` was sealed for another field or vault; set it again",
                        it.name
                    ),
                )
            })
    }

    /// Trusts `item` as the file has it ("Accept these changes", E1). Each
    /// changed sealed value is sealed again at the field's next version,
    /// so a rollback is a new version, not an old one coming back.
    pub fn accept_item(
        &mut self,
        home: &Home,
        me: &Me,
        now: i64,
        item: &str,
        old: Option<&Parsed>,
    ) -> Result<(), RpcError> {
        let it = self
            .item(item)
            .ok_or_else(|| rpc(Code::NotFound, format!("no item `{item}` in {}", self.name)))?
            .clone();
        let before = old.and_then(vault_file).and_then(|f| f.item(item));
        let mut sealed = Vec::new();
        let mut ed = self.file.edit().map_err(edit_err)?;
        for f in &it.fields {
            let was = before.and_then(|b| b.field(&f.name));
            if was.is_some_and(|w| w.values == f.values)
                || !f.values.iter().any(|v| matches!(v, Value::Sealed(_)))
            {
                continue;
            }
            let plain = self.reseal_plain(&it, &f.name)?;
            let (text, version) = self.seal_value(it.kind, item, &f.name, &plain)?;
            ed.set_field(item, &f.name, &[format::NewValue::Sealed(text.clone())])
                .map_err(edit_err)?;
            sealed.push((item.to_owned(), f.name.clone(), text, version));
        }
        self.file = ed.finish().map_err(edit_err)?;
        self.record_saved(home, me, now, &sealed, &[item.to_owned()], old)
    }

    /// The items here holding a `(ref)` to `vault/item`.
    pub fn refs_to(&self, vault: &str, item: &str) -> Vec<String> {
        self.items()
            .iter()
            .filter(|i| {
                i.fields.iter().any(|f| {
                    f.values
                        .iter()
                        .any(|v| matches!(v, Value::Ref(r) if r.vault == vault && r.item == item))
                })
            })
            .map(|i| i.name.clone())
            .collect()
    }

    /// Can a rename of `vault/item` update the refs here? Not if the file
    /// is read-only, nor if an item holding one waits for "Accept these
    /// changes": a fresh MAC would trust the outside edit too.
    pub fn check_retarget(&self, vault: &str, item: &str) -> Result<(), RpcError> {
        let holders = self.refs_to(vault, item);
        if holders.is_empty() {
            return Ok(());
        }
        if self.read_only() {
            return Err(rpc(
                Code::ReadOnly,
                format!(
                    "{} refers to {vault}/{item}, but was written by a newer Skeletal",
                    self.name
                ),
            ));
        }
        if let Some(h) = holders.iter().find(|h| self.flagged.contains(*h)) {
            return Err(rpc(
                Code::Conflict,
                format!(
                    "`{}/{h}` refers to {vault}/{item} and was changed outside Skeletal",
                    self.name
                ),
            )
            .fix("accept or undo that change first"));
        }
        Ok(())
    }

    /// Renames `from` to `to` (E4). Its sealed values are opened and
    /// sealed again under the new name (the name is bound into each), and
    /// refs to it in this vault follow. The old name's values go to
    /// history, as on delete.
    pub fn rename_item(
        &mut self,
        home: &Home,
        me: &Me,
        now: i64,
        from: &str,
        to: &str,
    ) -> Result<(), RpcError> {
        if self.read_only() {
            return Err(
                rpc(Code::ReadOnly, "this vault was written by a newer Skeletal")
                    .fix("update Skeletal to edit it"),
            );
        }
        let it = self
            .item(from)
            .cloned()
            .ok_or_else(|| rpc(Code::NotFound, format!("no item `{from}` in {}", self.name)))?;
        if self.item(to).is_some() {
            return Err(rpc(
                Code::Exists,
                format!("{} already has an item `{to}`", self.name),
            ));
        }
        if self.flagged.contains(from) {
            return Err(rpc(
                Code::Conflict,
                format!("`{}/{from}` was changed outside Skeletal", self.name),
            )
            .fix("accept or undo that change first"));
        }
        let name = self.name.clone();
        self.check_retarget(&name, from)?;

        let mut ed = self.file.edit().map_err(edit_err)?;
        ed.rename_item(from, to).map_err(edit_err)?;
        let mut sealed = Vec::new();
        let mut history = self.history.clone();
        for f in &it.fields {
            if !f.values.iter().any(|v| matches!(v, Value::Sealed(_))) {
                continue;
            }
            let [Value::Sealed(old)] = f.values.as_slice() else {
                return Err(rpc(
                    Code::Invalid,
                    format!("`{from}#{}` holds a sealed value and another", f.name),
                ));
            };
            let plain = self.open_field(from, &f.name)?;
            let (text, version) = self.seal_value(it.kind, to, &f.name, &plain)?;
            ed.set_field(to, &f.name, &[format::NewValue::Sealed(text.clone())])
                .map_err(edit_err)?;
            history.record(
                from,
                &f.name,
                Version {
                    version: self.version_of(from, &f.name),
                    time: now,
                    device: me.device_id.clone(),
                    sealed: old.clone(),
                },
            );
            sealed.push((f.name.clone(), text, version));
        }
        let holders = ed.retarget_refs(&name, from, to);
        let file = ed.finish().map_err(edit_err)?;
        history.prune(now);

        let vf = vault_file(&file).ok_or_else(|| rpc(Code::Internal, "not a vault"))?;
        let mut bodies: Vec<Body> = sealed
            .iter()
            .map(|(field, text, version)| Body::Write {
                path: format!("{to}#{field}"),
                version: *version,
                sealed_hash: *blake3::hash(text.as_bytes()).as_bytes(),
            })
            .collect();
        bodies.push(Body::Delete {
            item: from.to_owned(),
        });
        let mut trusted: Vec<String> = vec![to.to_owned()];
        trusted.extend(
            holders
                .into_iter()
                .map(|h| if h == from { to.to_owned() } else { h }),
        );
        trusted.sort();
        trusted.dedup();
        for name in &trusted {
            if let Some(i) = vf.item(name) {
                bodies.push(Body::Meta {
                    item: name.clone(),
                    mac: mac::item_mac(self.mac_key(), &self.id, i),
                });
            }
        }
        self.commit(home, me, now, bodies, file, history)
    }

    /// Points refs here at a renamed item. Returns whether any changed.
    pub fn retarget(
        &mut self,
        home: &Home,
        me: &Me,
        now: i64,
        vault: &str,
        from: &str,
        to: &str,
    ) -> Result<bool, RpcError> {
        self.check_retarget(vault, from)?;
        if self.refs_to(vault, from).is_empty() {
            return Ok(false);
        }
        let mut ed = self.file.edit().map_err(edit_err)?;
        let holders = ed.retarget_refs(vault, from, to);
        let file = ed.finish().map_err(edit_err)?;
        let vf = vault_file(&file).ok_or_else(|| rpc(Code::Internal, "not a vault"))?;
        let bodies = holders
            .iter()
            .filter_map(|h| {
                vf.item(h).map(|i| Body::Meta {
                    item: h.clone(),
                    mac: mac::item_mac(self.mac_key(), &self.id, i),
                })
            })
            .collect();
        let history = self.history.clone();
        self.commit(home, me, now, bodies, file, history)?;
        Ok(true)
    }

    /// When and by which device `path` got `version` (from the log).
    pub fn write_info(&self, path: &str, version: u32) -> (i64, String) {
        for e in self.log.entries.iter().rev() {
            if let Body::Write {
                path: p,
                version: v,
                ..
            } = &e.entry.body
                && p == path
                && *v == version
            {
                let dev = match &e.entry.signer {
                    Signer::Device(d) => d.clone(),
                    Signer::Recovery => "recovery".into(),
                };
                return (e.entry.time, dev);
            }
        }
        (0, String::new())
    }

    pub fn max_version(&self, item: &str) -> u32 {
        let prefix = format!("{item}#");
        self.state
            .versions
            .iter()
            .filter(|(k, _)| k.starts_with(&prefix))
            .map(|(_, v)| *v)
            .max()
            .unwrap_or(0)
    }

    /// Opens an old value from history.
    pub fn open_old(
        &self,
        kind: ItemType,
        item: &str,
        field: &str,
        h: &Version,
    ) -> Result<Zeroizing<Vec<u8>>, RpcError> {
        let path = seal::ValuePath {
            vault_id: &self.id,
            item_type: kind.as_str(),
            item_name: item,
            field,
        };
        let opened = seal::open(|e| self.keys.get(e), path, b"", &h.sealed).map_err(|_| {
            tampered(format!(
                "version {} of `{item}#{field}` doesn't open",
                h.version
            ))
        })?;
        if opened.version != h.version {
            return Err(tampered(format!(
                "version {} of `{item}#{field}` is mislabelled",
                h.version
            )));
        }
        Ok(opened.plaintext)
    }

    /// Deletes every store object that no live pointer names, so old
    /// snapshots holding purged values are gone (purge, STORE-4). Live means
    /// the current pointer plus every candidate still in the store (another
    /// device's unmerged state among them). If a candidate's manifest can't
    /// be read, nothing is deleted: better a purge that waits than lost data.
    /// Deletes store objects that no live pointer names. Objects named
    /// only by another candidate (another device's state not merged yet,
    /// or a stale one) are kept, since deleting them would lose that
    /// device's data; the second number counts them, so a purge can say
    /// it isn't finished. A damaged candidate stops the clean-up: nothing
    /// is deleted that it might name.
    pub fn collect_garbage(&self, home: &Home) -> Result<(u32, u32), RpcError> {
        let Some(p) = &self.pointer else {
            return Ok((0, 0));
        };
        let store = FolderStore::open(home.store(&self.id)).map_err(io)?;
        let objects = |m: [u8; 32]| -> Result<Vec<[u8; 32]>, RpcError> {
            let mf_bytes = store
                .get(&m)
                .map_err(io)?
                .ok_or_else(|| tampered("a live manifest is missing"))?;
            let mf = object::open(&self.keys, Kind::Manifest, &mf_bytes)
                .ok()
                .and_then(|b| Manifest::parse(&b).ok())
                .ok_or_else(|| tampered("a live manifest can't be read"))?;
            let mut v = vec![m, mf.snapshot, mf.history, mf.log];
            v.extend(mf.files.iter().copied());
            Ok(v)
        };
        let mine: BTreeSet<[u8; 32]> = objects(p.pointer.manifest)?.into_iter().collect();
        let mut keep = mine.clone();
        for c in store.candidates().map_err(io)? {
            let sp = SignedPointer::parse(&c.bytes)
                .map_err(|_| tampered("a pointer in the store is damaged"))?;
            keep.extend(objects(sp.pointer.manifest)?);
        }
        let (mut deleted, mut held) = (0, 0);
        for h in store.list().map_err(io)? {
            if !keep.contains(&h) {
                store.delete(&h).map_err(io)?;
                deleted += 1;
            } else if !mine.contains(&h) {
                held += 1;
            }
        }
        Ok((deleted, held))
    }

    pub fn backup_bytes(&self, now: i64) -> Result<Vec<u8>, RpcError> {
        let b = Backup {
            vault_id: self.id.clone(),
            time: now,
            file: self.file_text.clone(),
            history: self.history.to_bytes(),
            log: self.log.to_bytes(),
        };
        object::seal(&self.keys, Kind::Backup, &b.to_bytes())
            .map_err(|e| rpc(Code::Internal, e.to_string()))
    }

    /// STORE-5: one sealed backup a day, 30 kept. Today's is rewritten on
    /// every change, so each day's backup holds that day's last state.
    pub fn backup_today(&self, home: &Home, now: i64) -> Result<(), RpcError> {
        let backups = Backups::open(home.backups()).map_err(io)?;
        backups
            .write(&self.id, Day::from_unix(now), &self.backup_bytes(now)?)
            .map_err(io)
    }

    /// Opens one backup with this vault's keys.
    pub fn open_backup(&self, sealed: &[u8]) -> Result<Backup, RpcError> {
        let b = object::open(&self.keys, Kind::Backup, sealed)
            .ok()
            .and_then(|b| Backup::parse(&b).ok())
            .ok_or_else(|| tampered("that backup is damaged"))?;
        if b.vault_id != self.id {
            return Err(tampered("that backup belongs to another vault"));
        }
        Ok(b)
    }
}

fn edit_err(e: EditError) -> RpcError {
    match e {
        EditError::ReadOnly => rpc(Code::ReadOnly, e.to_string()),
        EditError::NoItem => rpc(Code::NotFound, e.to_string()),
        EditError::Exists => rpc(Code::Exists, e.to_string()),
        EditError::NotVault | EditError::Invalid(_) => rpc(Code::Invalid, e.to_string()),
    }
}

/// Finds the `*.skel.kdl` file in the home folder whose id is `id`.
/// The high-water mark. Only a missing file means no mark: one that
/// doesn't parse would otherwise switch the rollback check off.
fn read_hwm(home: &Home, dir: &std::path::Path) -> Result<Option<HighWater>, RpcError> {
    match home.read(&dir.join("hwm")).map_err(io)? {
        None => Ok(None),
        Some(b) => HighWater::parse(&b)
            .map(Some)
            .ok_or_else(|| tampered("the vault's high-water mark is damaged")),
    }
}

/// The pointer of a commit that may not have finished writing.
const PENDING: &str = "pending";

/// Finishes a commit that stopped after its log landed: the vault file,
/// history, pointer, mark and candidate are rebuilt from the store, which
/// got everything before the log was written. A pending pointer whose log
/// never landed is dropped: that change was reported as failed.
fn finish_pending(
    home: &Home,
    id: &str,
    me: &Me,
    keys: &VaultKeys,
    log: &Log,
    state: &LogState,
) -> Result<(), RpcError> {
    let dir = home.state(id);
    let Some(bytes) = home.read(&dir.join(PENDING)).map_err(io)? else {
        return Ok(());
    };
    let sp = match SignedPointer::parse(&bytes) {
        Ok(sp)
            if sp.verify(id, &me.signing.verifying_key()).is_ok()
                && sp.pointer.matches_log(state) =>
        {
            sp
        }
        _ => {
            std::fs::remove_file(dir.join(PENDING)).map_err(io)?;
            return Ok(());
        }
    };
    let store = FolderStore::open(home.store(id)).map_err(io)?;
    let get = |h: &[u8; 32], what: &str| -> Result<Vec<u8>, RpcError> {
        store
            .get(h)
            .map_err(io)?
            .ok_or_else(|| tampered(format!("an unfinished change is missing its {what}")))
    };
    let manifest = object::open(
        keys,
        Kind::Manifest,
        &get(&sp.pointer.manifest, "manifest")?,
    )
    .ok()
    .and_then(|b| Manifest::parse(&b).ok())
    .ok_or_else(|| tampered("an unfinished change has a damaged manifest"))?;
    let snapshot = object::open(keys, Kind::Snapshot, &get(&manifest.snapshot, "snapshot")?)
        .map_err(|_| tampered("an unfinished change has a damaged snapshot"))?;
    let history = get(&manifest.history, "history")?;
    let (_, path, _, _) = find_file(home, id)?;
    home.write(&dir.join("history"), &history).map_err(io)?;
    home.write(&path, &snapshot).map_err(io)?;
    let hwm = read_hwm(home, &dir)?;
    let hwm = HighWater::accept(hwm, &sp, &me.signing.verifying_key(), id, log, state)
        .map_err(|e| tampered(e.to_string()))?;
    home.write(&dir.join("pointer"), &bytes).map_err(io)?;
    home.write(&dir.join("hwm"), &hwm.to_bytes()).map_err(io)?;
    store
        .put_candidate(&Candidate {
            device: me.device_id.clone(),
            seq: sp.pointer.seq,
            bytes: bytes.clone(),
        })
        .map_err(io)?;
    store
        .prune_candidates(sp.pointer.seq.saturating_sub(1))
        .map_err(io)?;
    std::fs::remove_file(dir.join(PENDING)).map_err(io)?;
    eprintln!("skeletald: finished saving an earlier change to {id}");
    Ok(())
}

fn find_file(home: &Home, id: &str) -> Result<(String, PathBuf, Parsed, String), RpcError> {
    let rd = std::fs::read_dir(home.root()).map_err(io)?;
    for e in rd {
        let p = e.map_err(io)?.path();
        let Some(fname) = p.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !fname.ends_with(".skel.kdl") || fname == "agents.skel.kdl" {
            continue;
        }
        let Some(bytes) = home.read(&p).map_err(io)? else {
            continue;
        };
        let Ok(text) = String::from_utf8(bytes) else {
            continue;
        };
        let Ok(parsed) = format::parse(&text) else {
            continue;
        };
        if let Some(vf) = vault_file(&parsed)
            && vf.id == id
        {
            return Ok((vf.name.clone(), p, parsed, text));
        }
        if let SkelFile::Newer { .. } = parsed.file
            && text.contains(id)
        {
            let name = fname.trim_end_matches(".skel.kdl").to_owned();
            return Ok((name, p, parsed, text));
        }
    }
    Err(rpc(
        Code::NotFound,
        format!("no vault file in {} has id {id}", home.root().display()),
    ))
}

/// Recovery's public half, recorded at genesis, so recovery can sign later.
pub fn new_vault_state(
    home: &Home,
    me: &Me,
    device_pub: &skel_core::crypto::xwing::PublicKey,
    recovery: &skel_core::recovery::Recovery,
    name: &str,
    now: i64,
) -> Result<String, RpcError> {
    let id = skel_core::ids::new_vault_id().map_err(|e| rpc(Code::Internal, e.to_string()))?;
    let path = home.vault_file(name);
    if path.exists() {
        return Err(rpc(
            Code::Exists,
            format!("{} already exists", path.display()),
        ));
    }
    let keys = VaultKeys::new(&id).map_err(|e| rpc(Code::Internal, e.to_string()))?;
    let rec_pub = recovery.xwing().public_key();
    let sealed_keys = SealedKeys::seal(
        &keys,
        None,
        &[
            (&me.device_id, device_pub),
            (skel_core::vault::RECOVERY, &rec_pub),
        ],
    )
    .map_err(|e| rpc(Code::Internal, e.to_string()))?;
    let log = Log::genesis(
        &id,
        name,
        &me.device_id,
        &me.signing,
        &recovery.signing().verifying_key(),
        now,
    );
    let state = log
        .verify()
        .map_err(|e| rpc(Code::Internal, e.to_string()))?;
    let file = format::new_vault(name, &id).map_err(edit_err)?;
    let text = file.canonical();
    let dir = home.state(&id);
    home.write(&dir.join("keys"), &sealed_keys.to_bytes())
        .map_err(io)?;
    let mut v = Vault {
        id: id.clone(),
        name: name.to_owned(),
        keys,
        sealed_keys,
        log: log.clone(),
        state,
        history: History::new(),
        file: file.clone(),
        file_text: text,
        path,
        pointer: None,
        hwm: None,
        flagged: BTreeSet::new(),
    };
    v.commit(home, me, now, vec![], file, History::new())?;
    Ok(id)
}
