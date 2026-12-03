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
        let history = object::open(&keys, Kind::History, &read("history")?)
            .ok()
            .and_then(|b| History::parse(&b).ok())
            .ok_or_else(|| tampered("the item history is damaged"))?;
        let pointer = match home.read(&dir.join("pointer")).map_err(io)? {
            None => None,
            Some(b) => Some(SignedPointer::parse(&b).map_err(|e| tampered(e.to_string()))?),
        };
        let hwm = home
            .read(&dir.join("hwm"))
            .map_err(io)?
            .and_then(|b| HighWater::parse(&b));
        if let Some(p) = &pointer {
            let signer = state
                .members
                .get(&Signer::Device(p.pointer.device.clone()))
                .ok_or_else(|| tampered("the pointer is signed by an unknown device"))?;
            if p.pointer.vault_id != id {
                return Err(tampered("the pointer belongs to another vault"));
            }
            HighWater::accept(hwm, p, signer).map_err(|e| tampered(e.to_string()))?;
            if !pointer_ok(&p.pointer, &log, &state) {
                return Err(tampered("the vault log and its pointer don't match"));
            }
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
        let hwm = HighWater::accept(self.hwm, &signed, &me.signing.verifying_key())
            .map_err(|e| tampered(e.to_string()))?;

        // The log goes first: it's the record. If anything after it fails,
        // `load` accepts a log ahead of its pointer (see `pointer_ok`), and
        // memory follows the log so the next write repeats the rest.
        let dir = home.state(&self.id);
        home.write(&dir.join("log"), &log_bytes).map_err(io)?;
        let pointer_bytes = signed.to_bytes();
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
                .map_err(std::io::Error::other)
        })();
        rest.map_err(io)?;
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
    pub fn collect_garbage(&self, home: &Home) -> Result<u32, RpcError> {
        let Some(p) = &self.pointer else { return Ok(0) };
        let store = FolderStore::open(home.store(&self.id)).map_err(io)?;
        let mut manifests = vec![p.pointer.manifest];
        for c in store.candidates().map_err(io)? {
            let sp = SignedPointer::parse(&c.bytes)
                .map_err(|_| tampered("a pointer in the store is damaged"))?;
            manifests.push(sp.pointer.manifest);
        }
        let mut keep: BTreeSet<[u8; 32]> = BTreeSet::new();
        for m in manifests {
            let mf_bytes = store
                .get(&m)
                .map_err(io)?
                .ok_or_else(|| tampered("a live manifest is missing"))?;
            let mf = object::open(&self.keys, Kind::Manifest, &mf_bytes)
                .ok()
                .and_then(|b| Manifest::parse(&b).ok())
                .ok_or_else(|| tampered("a live manifest can't be read"))?;
            keep.extend([m, mf.snapshot, mf.history, mf.log]);
            keep.extend(mf.files.iter().copied());
        }
        let mut n = 0;
        for h in store.list().map_err(io)? {
            if !keep.contains(&h) {
                store.delete(&h).map_err(io)?;
                n += 1;
            }
        }
        Ok(n)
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
        EditError::NotVault | EditError::Invalid(_) => rpc(Code::Invalid, e.to_string()),
    }
}

/// Finds the `*.skel.kdl` file in the home folder whose id is `id`.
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

/// The pointer names this log, or a point in it: the log may be ahead of
/// its pointer when a write stopped after the log landed. Every entry is
/// signed, so a longer log is fine; a shorter one never is.
fn pointer_ok(p: &Pointer, log: &Log, state: &LogState) -> bool {
    if p.matches_log(state) {
        return true;
    }
    let Ok(at) = usize::try_from(p.seq) else {
        return false;
    };
    p.seq < state.seq
        && p.epoch <= state.epoch
        && log
            .entries
            .get(at)
            .is_some_and(|e| e.entry.seq == p.seq && e.entry.hash(&log.vault_id) == p.log_head)
}
