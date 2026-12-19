//! The key holder's state: locked or unlocked, and every method that needs
//! keys. Policy by caller class runs in [`crate::server`] before anything
//! here is called.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use skel_chip::{Argon2Params, DeviceKeyFile, SoftwareKey};
use skel_core::format::{ItemType, NewValue, Recipe, Value};
use skel_core::generate;
use skel_core::recovery::Recovery;
use skel_core::vault::history::Version;
use skel_proto::methods::{
    FieldInfo, HistoryEntry, ItemGenerateParams, ItemInfo, ItemListParams, ItemPutParams,
    MoveResult, PurgeResult, RecipeParams, VaultInfo, WantInfo,
};
use skel_proto::{Code, RpcError};
use skel_store::Backups;
use skel_store::backups::Day;
use zeroize::Zeroizing;

use crate::audit::AuditLog;
use crate::home::Home;
use crate::rules;
use crate::vault::{Me, Vault, rpc, split_path};
use skel_core::policy::{Class, run};
use skel_proto::methods::{
    DocField, DocMeta, DocRef, DocSavedResult, DocSealParams, EnvResolveResult, EnvUseResult,
    RunPrepareResult,
};
use skel_proto::secret;
use std::path::Path;

#[derive(Debug, Clone)]
pub struct Config {
    pub home: Home,
    /// Argon2id settings for new device keys. Tests use cheap ones.
    pub argon2: Argon2Params,
}

#[derive(Debug)]
struct Unlocked {
    me: Me,
    vaults: BTreeMap<String, Vault>,
    /// MACs home rules (see [`crate::rules`]).
    rules: rules::Guard,
    /// Piped gets approved "until locked" (W1). Gone with the keys.
    piped: std::collections::BTreeSet<crate::gesture::Piped>,
    /// Ask mode: commands OK'd "for 1 hour", by folder and command hash,
    /// until when. Gone with the keys.
    hour: BTreeMap<(String, [u8; 32]), i64>,
    /// Sensitive vaults OK'd for an agent session: (session, vault id).
    /// Gone with the keys.
    sensitive_ok: std::collections::BTreeSet<((i32, u64), String)>,
    /// Values the editor sealed through `doc.seal`, by the hash of their
    /// sealed text, until the file is saved (E1). Gone with the keys.
    sealed_for_editor: BTreeMap<[u8; 32], EditorSeal>,
    /// Keys the shell hook's digests, so one says whether values changed
    /// without letting anyone test a guess at them. New at each unlock.
    hook_key: Zeroizing<[u8; 32]>,
}

/// One value sealed for the editor and not yet saved.
#[derive(Debug, Clone)]
struct EditorSeal {
    vault: String,
    item: String,
    field: String,
    version: u32,
    /// Order sealed in, so the oldest goes first.
    seq: u64,
}

/// What "Accept these changes" would show: the vault's name, the change
/// lines (`None`: nothing to accept), and a hash of the file as it was
/// shown, so a change while the prompt is open is caught.
pub type AcceptCheck = (String, Option<Vec<String>>, [u8; 32]);

/// Most unsaved editor seals kept; past that the oldest go (they'd just
/// need setting again).
pub(crate) const MAX_EDITOR_SEALS: usize = 256;

#[derive(Debug)]
pub struct Keyholder {
    cfg: Config,
    unlocked: Option<Unlocked>,
    audit: Option<Arc<AuditLog>>,
}

/// How long an Ask-mode "for 1 hour" answer lasts, in seconds.
pub const ASK_HOUR: i64 = 60 * 60;

pub fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

fn locked() -> RpcError {
    rpc(Code::Locked, "Skeletal is locked").fix("run `skel unlock`")
}

fn not_initialised() -> RpcError {
    rpc(
        Code::NotInitialised,
        "Skeletal isn't set up on this device yet",
    )
    .fix("run `skel init`")
}

fn io(e: impl std::fmt::Display) -> RpcError {
    rpc(Code::Internal, format!("couldn't read or save: {e}"))
}

fn recipe_from(p: &RecipeParams) -> Result<Recipe, RpcError> {
    let mut r = Recipe::default();
    if let Some(l) = p.length {
        if !(4..=256).contains(&l) {
            return Err(rpc(Code::Invalid, "length must be 4 to 256"));
        }
        r.length = Some(l as u16);
    }
    if let Some(w) = p.words {
        if !(3..=20).contains(&w) {
            return Err(rpc(Code::Invalid, "words must be 3 to 20"));
        }
        r.words = Some(w as u8);
    }
    if let Some(s) = &p.sets {
        let mut sets = Vec::new();
        for name in s.split_whitespace() {
            let c = skel_core::format::CharSet::from_name(name).ok_or_else(|| {
                rpc(
                    Code::Invalid,
                    format!("`{name}` isn't a set; use letters, lower, upper, digits, symbols"),
                )
            })?;
            if !sets.contains(&c) {
                sets.push(c);
            }
        }
        r.sets = Some(sets);
    }
    if r.words.is_some() && (r.length.is_some() || r.sets.is_some()) {
        return Err(rpc(
            Code::Invalid,
            "a passphrase (words) can't also have a length or sets",
        ));
    }
    for (s, max) in [(&p.separator, 16), (&p.exclude, 256)] {
        if s.as_ref().is_some_and(|s| s.len() > max) {
            return Err(rpc(Code::Invalid, "a recipe setting is too long"));
        }
    }
    r.separator = p.separator.clone();
    r.exclude = p.exclude.clone();
    Ok(r)
}

impl Keyholder {
    pub fn new(cfg: Config) -> Keyholder {
        Keyholder {
            cfg,
            unlocked: None,
            audit: None,
        }
    }

    /// The audit log in this home, opened once and shared by every
    /// connection so the chain has one writer.
    pub fn audit_log(&mut self) -> std::io::Result<Arc<AuditLog>> {
        if let Some(a) = &self.audit {
            return Ok(Arc::clone(a));
        }
        let a = Arc::new(AuditLog::open(&self.cfg.home)?);
        self.audit = Some(Arc::clone(&a));
        Ok(a)
    }

    pub fn home(&self) -> &Home {
        &self.cfg.home
    }

    pub fn initialised(&self) -> bool {
        self.cfg.home.device_key().exists()
    }

    pub fn is_locked(&self) -> bool {
        self.unlocked.is_none()
    }

    pub fn device(&self) -> Option<String> {
        let bytes = self.cfg.home.read(&self.cfg.home.device_key()).ok()??;
        Some(DeviceKeyFile::parse(&bytes).ok()?.public().id.clone())
    }

    fn me(&mut self) -> Result<&mut Unlocked, RpcError> {
        if !self.initialised() {
            return Err(not_initialised());
        }
        self.unlocked.as_mut().ok_or_else(locked)
    }

    /// First run: device key, recovery words and the first home vault.
    pub fn init(
        &mut self,
        vault: &str,
        password: &[u8],
    ) -> Result<(String, String, Zeroizing<String>), RpcError> {
        if self.initialised() {
            return Err(rpc(
                Code::AlreadyInitialised,
                "Skeletal is already set up on this device",
            ));
        }
        if !skel_core::format::is_vault_name(vault) {
            return Err(rpc(
                Code::Invalid,
                "vault names use a-z, 0-9, - and _ (up to 64)",
            ));
        }
        if password.len() < 8 {
            return Err(rpc(
                Code::Invalid,
                "the password needs at least 8 characters",
            ));
        }
        let home = self.cfg.home.clone();
        home.ensure().map_err(io)?;
        let made = SoftwareKey::create(password, self.cfg.argon2);
        let (key, secret) = made.map_err(|e| rpc(Code::Internal, e.to_string()))?;
        let recovery = Recovery::generate().map_err(|e| rpc(Code::Internal, e.to_string()))?;
        let me = Me {
            device_id: key.public().id.clone(),
            signing: secret.signing(),
        };
        let vault_id = crate::vault::new_vault_state(
            &home,
            &me,
            &key.public().xwing,
            &recovery,
            vault,
            now(),
        )?;
        // The device key goes last: until it exists, nothing counts as set up.
        home.write(&home.device_key(), &DeviceKeyFile::Software(key).to_bytes())
            .map_err(io)?;
        let words = recovery.words();
        let device = me.device_id.clone();
        self.unlock_with(&secret, me)?;
        Ok((vault_id, device, words))
    }

    /// Tests only: another vault for this device, as a later milestone's
    /// "new vault" will make. Opens every vault again.
    #[cfg(test)]
    pub(crate) fn add_vault_for_test(&mut self, name: &str, password: &[u8]) -> String {
        let home = self.cfg.home.clone();
        let bytes = home.read(&home.device_key()).unwrap().unwrap();
        let DeviceKeyFile::Software(sk) = DeviceKeyFile::parse(&bytes).unwrap();
        let secret = sk.unwrap(password).unwrap();
        let me = Me {
            device_id: sk.public().id.clone(),
            signing: secret.signing(),
        };
        let recovery = Recovery::generate().unwrap();
        let id =
            crate::vault::new_vault_state(&home, &me, &sk.public().xwing, &recovery, name, now())
                .unwrap();
        self.unlock_with(&secret, me).unwrap();
        id
    }

    pub fn unlock_password(&mut self, password: &[u8]) -> Result<(), RpcError> {
        let bytes = self
            .cfg
            .home
            .read(&self.cfg.home.device_key())
            .map_err(io)?
            .ok_or_else(not_initialised)?;
        let key = DeviceKeyFile::parse(&bytes).map_err(|e| rpc(Code::Tampered, e.to_string()))?;
        let DeviceKeyFile::Software(sk) = key;
        let secret = sk.unwrap(password).map_err(|e| match e {
            skel_chip::ChipError::WrongSecret => rpc(Code::BadSecret, "wrong password"),
            other => rpc(Code::Tampered, other.to_string()),
        })?;
        let me = Me {
            device_id: sk.public().id.clone(),
            signing: secret.signing(),
        };
        self.unlock_with(&secret, me)
    }

    /// Opens every vault, then drops the device secret (A1).
    fn unlock_with(&mut self, secret: &skel_chip::DeviceSecret, me: Me) -> Result<(), RpcError> {
        let xwing = secret.xwing();
        let mut vaults = BTreeMap::new();
        for id in self.cfg.home.vault_ids().map_err(io)? {
            let v = Vault::load(&self.cfg.home, &id, &me, &xwing)?;
            vaults.insert(id, v);
        }
        let rules = rules::Guard::new(secret.local_key(crate::rules::KEY_CONTEXT));
        let mut hook_key = Zeroizing::new([0u8; 32]);
        skel_core::crypto::fill_random(&mut hook_key[..])
            .map_err(|e| rpc(Code::Internal, e.to_string()))?;
        self.unlocked = Some(Unlocked {
            me,
            vaults,
            rules,
            piped: Default::default(),
            hour: Default::default(),
            sensitive_ok: Default::default(),
            sealed_for_editor: Default::default(),
            hook_key,
        });
        Ok(())
    }

    pub fn is_unlocked(&self) -> bool {
        self.unlocked.is_some()
    }

    pub fn lock(&mut self) {
        self.unlocked = None;
    }

    pub fn vaults(&mut self) -> Result<Vec<VaultInfo>, RpcError> {
        let home = self.cfg.home.clone();
        let u = self.me()?;
        let sensitive = u.rules.load(&home)?.file.sensitive;
        let mut out = Vec::new();
        for v in u.vaults.values_mut() {
            v.refresh(&home)?;
            out.push(VaultInfo {
                id: v.id.clone(),
                name: v.name.clone(),
                kind: "home".into(),
                format: v.state.format,
                read_only: v.read_only(),
                items: v.items().len() as u32,
                sensitive: sensitive.contains(&v.id),
            });
        }
        Ok(out)
    }

    /// Metadata for the language server: when each sealed field was set,
    /// on which device, how many versions are kept, flagged items, and the
    /// names `(ref)` completion offers. Never a value or its length (V3, E6).
    pub fn doc_meta(&mut self, vault_id: &str) -> Result<DocMeta, RpcError> {
        let home = self.cfg.home.clone();
        let u = self.me()?;
        let sensitive = u.rules.load(&home)?.file.sensitive;
        let mut meta = DocMeta {
            known: false,
            name: None,
            sensitive: false,
            fields: Vec::new(),
            flagged: Vec::new(),
            refs: Vec::new(),
        };
        // An id that isn't one of your vaults (a fresh clone, someone
        // else's file) learns nothing, not even your other vaults' names.
        let Some(this) = u.vaults.values_mut().find(|v| v.id == vault_id) else {
            return Ok(meta);
        };
        this.refresh(&home)?;
        meta.known = true;
        meta.name = Some(this.name.clone());
        meta.sensitive = sensitive.contains(&this.id);
        meta.flagged = this.flagged.iter().cloned().collect();
        for it in this.items() {
            for f in &it.fields {
                let key = format!("{}#{}", it.name, f.name);
                let Some(&version) = this.state.versions.get(&key) else {
                    continue;
                };
                let (time, device) = this.write_info(&key, version);
                let kept = this.history.versions(&it.name, &f.name).len() as u32 + 1;
                meta.fields.push(DocField {
                    item: it.name.clone(),
                    field: f.name.clone(),
                    version,
                    time,
                    device,
                    versions: kept,
                });
            }
        }
        // `(ref)` targets: names only, never from a sensitive vault other
        // than this one. A vault that won't load is left out, not fatal.
        for v in u.vaults.values_mut() {
            if v.id != vault_id && (sensitive.contains(&v.id) || v.refresh(&home).is_err()) {
                continue;
            }
            for it in v.items() {
                meta.refs.push(DocRef {
                    vault: v.name.clone(),
                    item: it.name.clone(),
                    item_type: it.kind.as_str().to_owned(),
                    fields: it.fields.iter().map(|f| f.name.clone()).collect(),
                });
            }
        }
        Ok(meta)
    }

    /// Before `doc.seal` asks anything: the vault's name, whether the
    /// field already holds a value (replacing one with a generated value
    /// takes an OK, E3), and the recipe a generate would use.
    pub fn doc_seal_check(
        &mut self,
        p: &DocSealParams,
    ) -> Result<(String, bool, Option<Recipe>), RpcError> {
        if !skel_core::format::is_item_name(&p.item) || !skel_core::format::is_field_name(&p.field)
        {
            return Err(rpc(Code::Invalid, "that isn't an item and field name"));
        }
        let kind = ItemType::from_name(&p.item_type).ok_or_else(|| {
            rpc(
                Code::Invalid,
                format!("`{}` isn't an item type", p.item_type),
            )
        })?;
        let given = p.recipe.as_ref().map(recipe_from).transpose()?;
        let home = self.cfg.home.clone();
        let u = self.me()?;
        let v = vault_by_id(u, &p.vault)?;
        v.refresh(&home).ok();
        if v.read_only() {
            return Err(rpc(
                Code::ReadOnly,
                "this vault was written by a newer Skeletal",
            ));
        }
        let it = v.item(&p.item);
        if let Some(it) = it
            && it.kind != kind
        {
            return Err(rpc(
                Code::Invalid,
                format!("`{}` is a {} in the saved file", p.item, it.kind),
            ));
        }
        let field = it.and_then(|i| i.field(&p.field));
        let has_value =
            field.is_some_and(|f| !f.values.is_empty()) || v.version_of(&p.item, &p.field) > 0;
        let recipe = given.or_else(|| field.and_then(|f| f.generate.clone()));
        Ok((v.name.clone(), has_value, recipe))
    }

    /// Seals `value` for the editor. Nothing is recorded until the file is
    /// saved (`doc.saved`); the sealed text is all the editor gets.
    ///
    /// `had_value` is what `doc_seal_check` said before the prompt: if the
    /// field got a value since (a `skel set`, a sync), sealing now would
    /// replace it without the confirm (E3), so it's refused.
    pub fn doc_seal(
        &mut self,
        p: &DocSealParams,
        value: &[u8],
        had_value: bool,
    ) -> Result<String, RpcError> {
        let (_, has_value, _) = self.doc_seal_check(p)?;
        if has_value && !had_value {
            return Err(rpc(
                Code::Conflict,
                "the field got a value while Skeletal was asking; try again",
            ));
        }
        let kind = ItemType::from_name(&p.item_type).ok_or_else(|| {
            rpc(
                Code::Invalid,
                format!("`{}` isn't an item type", p.item_type),
            )
        })?;
        let u = self.me()?;
        let v = vault_by_id(u, &p.vault)?;
        let (text, version) = v.seal_value(kind, &p.item, &p.field, value)?;
        let seals = &mut u.sealed_for_editor;
        let seq = seals.values().map(|s| s.seq + 1).max().unwrap_or(0);
        if seals.len() >= MAX_EDITOR_SEALS {
            // The oldest goes; it only needs setting again.
            if let Some(k) = seals.iter().min_by_key(|(_, s)| s.seq).map(|(k, _)| *k) {
                seals.remove(&k);
            }
        }
        seals.insert(
            *blake3::hash(text.as_bytes()).as_bytes(),
            EditorSeal {
                vault: p.vault.clone(),
                item: p.item.clone(),
                field: p.field.clone(),
                version,
                seq,
            },
        );
        Ok(text)
    }

    /// What "Accept these changes" would change for one item.
    pub fn doc_accept_check(
        &mut self,
        p: &skel_proto::methods::DocAcceptParams,
    ) -> Result<AcceptCheck, RpcError> {
        let home = self.cfg.home.clone();
        let u = self.me()?;
        let v = vault_by_id(u, &p.vault)?;
        v.refresh(&home)?;
        if v.read_only() {
            return Err(rpc(
                Code::ReadOnly,
                "this vault was written by a newer Skeletal",
            ));
        }
        let shown = *blake3::hash(v.file_text.as_bytes()).as_bytes();
        if !v.flagged.contains(&p.item) {
            return Ok((v.name.clone(), None, shown));
        }
        let old = v.committed(&home)?;
        let lines = v.accept_changes(&p.item, old.as_ref())?;
        if lines.len() > skel_proto::prompt::MAX_NAMES
            || lines.iter().any(|l| l.len() > skel_proto::prompt::MAX_NAME)
        {
            // Never shortened: what you accept is what you saw.
            return Err(rpc(
                Code::Invalid,
                "too many changes to show at once; undo some, save, and accept the rest",
            ));
        }
        Ok((v.name.clone(), Some(lines), shown))
    }

    /// Accepts one item, if the file is still the one shown.
    pub fn doc_accept(
        &mut self,
        p: &skel_proto::methods::DocAcceptParams,
        shown: &[u8; 32],
    ) -> Result<(), RpcError> {
        let home = self.cfg.home.clone();
        let u = self.me()?;
        let Unlocked { me, vaults, .. } = u;
        let v = vaults
            .get_mut(&p.vault)
            .ok_or_else(|| rpc(Code::NotFound, "that vault isn't one of yours"))?;
        v.refresh(&home)?;
        if blake3::hash(v.file_text.as_bytes()).as_bytes() != shown {
            return Err(rpc(
                Code::Conflict,
                "the file changed while Skeletal was asking; try again",
            ));
        }
        let old = v.committed(&home)?;
        v.accept_item(&home, me, now(), &p.item, old.as_ref())
    }

    /// The editor saved a vault file. Items changed only in ways that need
    /// no gesture are recorded: plain fields, and values this session
    /// sealed through `doc.seal`. Anything else (an older or foreign
    /// sealed value, a `(ref)`, a `url`, a removed secret field, a type
    /// change) leaves the item flagged, waiting for "Accept" (E1).
    pub fn doc_saved(&mut self, vault_id: &str) -> Result<DocSavedResult, RpcError> {
        let home = self.cfg.home.clone();
        let u = self.me()?;
        let Unlocked {
            me,
            vaults,
            sealed_for_editor,
            ..
        } = u;
        let v = vaults
            .get_mut(vault_id)
            .ok_or_else(|| rpc(Code::NotFound, "that vault isn't one of yours"))?;
        if v.read_only() {
            return Err(rpc(
                Code::ReadOnly,
                "this vault was written by a newer Skeletal",
            ));
        }
        v.refresh(&home)?;
        let mut out = DocSavedResult {
            recorded: Vec::new(),
            waiting: Vec::new(),
        };
        if v.flagged.is_empty() {
            return Ok(out);
        }
        let old = v.committed(&home)?;
        let old_vf = old.as_ref().and_then(crate::vault::vault_file);
        let mut sealed = Vec::new();
        let mut used = Vec::new();
        for name in v.flagged.clone() {
            let Some(new) = v.item(&name) else { continue };
            let before = old_vf.and_then(|f| f.item(&name));
            match judge_saved(v, vault_id, new, before, sealed_for_editor) {
                Some(writes) => {
                    for (field, text, version, key) in writes {
                        sealed.push((name.clone(), field, text, version));
                        used.push(key);
                    }
                    out.recorded.push(name);
                }
                None => out.waiting.push(name),
            }
        }
        if !out.recorded.is_empty() {
            v.record_saved(&home, me, now(), &sealed, &out.recorded, old.as_ref())?;
            for k in used {
                sealed_for_editor.remove(&k);
            }
        }
        Ok(out)
    }

    /// Runs `f` on the named vault, refreshed from disk first.
    fn with_vault<R>(
        &mut self,
        name: &str,
        f: impl FnOnce(&mut Vault, &Me, &Home) -> Result<R, RpcError>,
    ) -> Result<R, RpcError> {
        let home = self.cfg.home.clone();
        let u = self.me()?;
        let v = u
            .vaults
            .values_mut()
            .find(|v| v.name == name)
            .ok_or_else(|| {
                rpc(Code::NotFound, format!("no vault named `{name}`"))
                    .fix("`skel ls` lists your vaults")
            })?;
        v.refresh(&home)?;
        f(v, &u.me, &home)
    }

    pub fn list(&mut self, p: &ItemListParams) -> Result<Vec<ItemInfo>, RpcError> {
        let home = self.cfg.home.clone();
        let u = self.me()?;
        let mut out = Vec::new();
        for v in u.vaults.values_mut() {
            if p.vault.as_ref().is_some_and(|n| *n != v.name) {
                continue;
            }
            v.refresh(&home)?;
            for it in v.items() {
                if p.item_type.as_ref().is_some_and(|t| t != it.kind.as_str())
                    || p.query
                        .as_ref()
                        .is_some_and(|q| !it.name.to_lowercase().contains(&q.to_lowercase()))
                {
                    continue;
                }
                let fields = it
                    .fields
                    .iter()
                    .map(|f| {
                        let sealed = matches!(f.values.first(), Some(Value::Sealed(_)));
                        FieldInfo {
                            name: f.name.clone(),
                            sealed,
                            plain: (!sealed).then(|| plain_text(&f.values)),
                            version: v
                                .state
                                .versions
                                .get(&format!("{}#{}", it.name, f.name))
                                .copied(),
                            generate: f.generate.is_some(),
                        }
                    })
                    .collect();
                out.push(ItemInfo {
                    vault: v.name.clone(),
                    name: it.name.clone(),
                    item_type: it.kind.as_str().to_owned(),
                    env: it.env.clone(),
                    tags: it.tags.clone(),
                    fields,
                    flagged: v.flagged.contains(&it.name),
                });
            }
        }
        Ok(out)
    }

    /// Resolves `vault/item[#field]` and runs `f` with the field name
    /// filled in from the item type's main field.
    fn with_field<R>(
        &mut self,
        path: &str,
        f: impl FnOnce(&mut Vault, &Me, &Home, &str, &str) -> Result<R, RpcError>,
    ) -> Result<R, RpcError> {
        let (vname, item, field) = split_path(path)?;
        self.with_vault(&vname, |v, me, home| {
            let field = match field {
                Some(f) => f,
                None => match v.item(&item) {
                    Some(it) => it.kind.main_field().to_owned(),
                    None => {
                        return Err(rpc(Code::NotFound, format!("no item `{item}` in {vname}")));
                    }
                },
            };
            f(v, me, home, &item, &field)
        })
    }

    /// One item's metadata, as `item.list` gives it.
    pub fn item_info(&mut self, vault: &str, item: &str) -> Result<Option<ItemInfo>, RpcError> {
        let p = ItemListParams {
            vault: Some(vault.to_owned()),
            query: Some(item.to_owned()),
            item_type: None,
        };
        Ok(self.list(&p)?.into_iter().find(|i| i.name == item))
    }

    pub fn get(&mut self, path: &str) -> Result<Zeroizing<Vec<u8>>, RpcError> {
        self.with_field(path, |v, _, _, item, field| v.open_field(item, field))
    }

    pub fn put(
        &mut self,
        p: &ItemPutParams,
        values: Vec<(String, Zeroizing<Vec<u8>>)>,
    ) -> Result<u32, RpcError> {
        let (vname, item, field) = split_path(&p.path)?;
        if field.is_some() {
            return Err(rpc(
                Code::Invalid,
                "give the item (vault/item); fields go in the values",
            ));
        }
        if values.is_empty() && p.plain.is_empty() && p.env.is_none() {
            return Err(rpc(Code::Invalid, "nothing to set"));
        }
        if let Some(env) = &p.env
            && !skel_core::format::is_env_name(env)
        {
            return Err(rpc(Code::Invalid, format!("`{env}` isn't a variable name")));
        }
        self.with_vault(&vname, |v, me, home| {
            let existing = v.item(&item).cloned();
            if p.create && existing.is_some() {
                return Err(rpc(
                    Code::Exists,
                    format!("`{vname}/{item}` already exists"),
                ));
            }
            let kind = match (&existing, &p.item_type) {
                (Some(it), Some(t)) if t != it.kind.as_str() => {
                    return Err(rpc(
                        Code::Invalid,
                        format!("`{vname}/{item}` is a {}, not a {t}", it.kind),
                    ));
                }
                (Some(it), _) => it.kind,
                (None, Some(t)) => ItemType::from_name(t)
                    .ok_or_else(|| rpc(Code::Invalid, format!("`{t}` isn't an item type")))?,
                (None, None) => ItemType::Env,
            };
            for field in p.plain.keys() {
                if kind.is_sealed_by_default(field) {
                    return Err(rpc(
                        Code::Invalid,
                        format!("`{field}` is a secret field, so it can't be set in plain text"),
                    ));
                }
            }
            let mut sealed = Vec::new();
            for (field, value) in &values {
                if p.plain.contains_key(field) {
                    return Err(rpc(Code::Invalid, format!("`{field}` given twice")));
                }
                if !skel_core::format::is_field_name(field) {
                    return Err(rpc(Code::Invalid, format!("`{field}` isn't a field name")));
                }
                let (text, version) = v.seal_value(kind, &item, field, value)?;
                sealed.push((field.clone(), text, version));
            }
            let s2 = sealed.clone();
            v.write(
                home,
                me,
                now(),
                &item,
                |e| {
                    e.add_item(kind.as_str(), &item, p.env.as_deref());
                    if p.env.is_some() {
                        e.set_env(&item, p.env.as_deref())?;
                    }
                    for (f, text, _) in &s2 {
                        e.set_field(&item, f, &[NewValue::Sealed(text.clone())])?;
                    }
                    for (f, val) in &p.plain {
                        e.set_field(&item, f, &[NewValue::Plain(val.clone())])?;
                    }
                    Ok(())
                },
                &sealed,
            )
        })
    }

    /// `skel gen` and `skel rotate`: a new value from the field's recipe,
    /// or from the one given (which is then kept with the field).
    pub fn generate(&mut self, p: &ItemGenerateParams) -> Result<u32, RpcError> {
        let (vname, item, field) = split_path(&p.path)?;
        let given = p.recipe.as_ref().map(recipe_from).transpose()?;
        self.with_vault(&vname, |v, me, home| {
            let existing = v.item(&item).cloned();
            let kind = match (&existing, &p.item_type) {
                (Some(it), _) => it.kind,
                (None, Some(t)) => ItemType::from_name(t)
                    .ok_or_else(|| rpc(Code::Invalid, format!("`{t}` isn't an item type")))?,
                (None, None) => ItemType::Env,
            };
            let field = field.unwrap_or_else(|| kind.main_field().to_owned());
            let stored = existing
                .as_ref()
                .and_then(|it| it.field(&field))
                .and_then(|f| f.generate.clone());
            let recipe = given.clone().or(stored).unwrap_or_default();
            let value =
                generate::generate(&recipe).map_err(|e| rpc(Code::Invalid, e.to_string()))?;
            let (text, version) = v.seal_value(kind, &item, &field, value.as_bytes())?;
            let sealed = vec![(field.clone(), text.clone(), version)];
            v.write(
                home,
                me,
                now(),
                &item,
                |e| {
                    e.add_item(kind.as_str(), &item, None);
                    e.set_field(&item, &field, &[NewValue::Sealed(text.clone())])?;
                    if let Some(r) = &given {
                        e.set_recipe(&item, &field, r)?;
                    }
                    Ok(())
                },
                &sealed,
            )
        })
    }

    pub fn history(&mut self, path: &str) -> Result<Vec<HistoryEntry>, RpcError> {
        let (vname, item, field) = split_path(path)?;
        self.with_vault(&vname, |v, _, _| {
            let it = v.item(&item).cloned();
            let fields: Vec<String> = match &field {
                Some(f) => vec![f.clone()],
                None => {
                    let mut set: BTreeSet<String> =
                        v.history.fields_of(&item).map(str::to_owned).collect();
                    if let Some(it) = &it {
                        set.extend(
                            it.fields
                                .iter()
                                .filter(|f| matches!(f.values.first(), Some(Value::Sealed(_))))
                                .map(|f| f.name.clone()),
                        );
                    }
                    set.into_iter().collect()
                }
            };
            let mut out = Vec::new();
            for f in fields {
                for h in v.history.versions(&item, &f) {
                    out.push(HistoryEntry {
                        field: f.clone(),
                        version: h.version,
                        time: h.time,
                        device: h.device.clone(),
                        current: false,
                    });
                }
                if let Some(cur) = v.state.versions.get(&format!("{item}#{f}")) {
                    let (time, device) = v.write_info(&format!("{item}#{f}"), *cur);
                    out.push(HistoryEntry {
                        field: f.clone(),
                        version: *cur,
                        time,
                        device,
                        current: true,
                    });
                }
            }
            if out.is_empty() && it.is_none() {
                return Err(rpc(Code::NotFound, format!("no item `{item}` in {vname}")));
            }
            Ok(out)
        })
    }

    /// Brings an old version back as a new version ("restores forward").
    pub fn restore(&mut self, path: &str, version: u32) -> Result<u32, RpcError> {
        self.with_field(path, |v, me, home, item, field| {
            let it = v
                .item(item)
                .cloned()
                .ok_or_else(|| rpc(Code::NotFound, format!("no item `{item}`")))?;
            let old = v
                .history
                .versions(item, field)
                .iter()
                .find(|h| h.version == version)
                .cloned()
                .ok_or_else(|| {
                    rpc(
                        Code::NotFound,
                        format!("no version {version} of `{item}#{field}` in history"),
                    )
                })?;
            let plain = v.open_old(it.kind, item, field, &old)?;
            let (text, newv) = v.seal_value(it.kind, item, field, &plain)?;
            let sealed = vec![(field.to_owned(), text.clone(), newv)];
            v.write(
                home,
                me,
                now(),
                item,
                |e| e.set_field(item, field, &[NewValue::Sealed(text.clone())]),
                &sealed,
            )
        })
    }

    /// Renames an item in vault `id` (E4), then points refs to it in your
    /// other vaults at the new name. Every vault is checked before any is
    /// written, so a refusal changes nothing.
    pub fn rename(&mut self, id: &str, from: &str, to: &str) -> Result<MoveResult, RpcError> {
        let home = self.cfg.home.clone();
        let u = self.me()?;
        let Unlocked { me, vaults, .. } = u;
        for v in vaults.values_mut() {
            v.refresh(&home)?;
        }
        let name = vaults
            .get(id)
            .ok_or_else(|| rpc(Code::NotFound, "that vault isn't one of yours"))?
            .name
            .clone();
        for v in vaults.values().filter(|v| v.id != id) {
            v.check_retarget(&name, from)?;
        }
        let t = now();
        let mut changed = vec![id.to_owned()];
        let mut changed_names = vec![name.clone()];
        vault_by_id_in(vaults, id)?.rename_item(&home, me, t, from, to)?;
        for v in vaults.values_mut().filter(|v| v.id != id) {
            // Nothing rolls back: say what was written, so the caller can
            // read those files again.
            let moved = v.retarget(&home, me, t, &name, from, to).map_err(|e| {
                rpc(
                    Code::Internal,
                    format!(
                        "renamed, but refs in {} still name `{from}`: {} (changed: {})",
                        v.name,
                        e.data.message,
                        changed_names.join(", ")
                    ),
                )
            })?;
            if moved {
                changed.push(v.id.clone());
                changed_names.push(v.name.clone());
            }
        }
        Ok(MoveResult { vaults: changed })
    }

    /// What a rename from the editor would do, checked as the rename
    /// itself checks: the vault's name, and the items (as `vault/item`)
    /// whose refs would follow. Writes nothing.
    pub fn rename_check(
        &mut self,
        id: &str,
        from: &str,
        to: &str,
    ) -> Result<(String, Vec<String>), RpcError> {
        let home = self.cfg.home.clone();
        let u = self.me()?;
        for v in u.vaults.values_mut() {
            v.refresh(&home)?;
        }
        let v = u
            .vaults
            .get(id)
            .ok_or_else(|| rpc(Code::NotFound, "that vault isn't one of yours"))?;
        let name = v.name.clone();
        if v.item(from).is_none() {
            return Err(rpc(Code::NotFound, format!("no item `{from}` in {name}")));
        }
        if v.item(to).is_some() {
            return Err(rpc(
                Code::Exists,
                format!("{name} already has an item `{to}`"),
            ));
        }
        if !skel_core::format::is_item_name(to) {
            return Err(rpc(
                Code::Invalid,
                "an item name is printable ASCII without spaces, `/` or `#`",
            ));
        }
        if v.read_only() {
            return Err(rpc(
                Code::ReadOnly,
                "this vault was written by a newer Skeletal",
            ));
        }
        if v.flagged.contains(from) {
            return Err(rpc(
                Code::Conflict,
                format!("`{name}/{from}` was changed outside Skeletal"),
            )
            .fix("accept or undo that change first"));
        }
        let mut refs = Vec::new();
        for v in u.vaults.values() {
            v.check_retarget(&name, from)?;
            refs.extend(
                v.refs_to(&name, from)
                    .into_iter()
                    .filter(|h| !(v.id == id && h == from))
                    .map(|h| format!("{}/{h}", v.name)),
            );
        }
        if refs.len() > skel_proto::prompt::MAX_NAMES
            || refs.iter().any(|r| r.len() > skel_proto::prompt::MAX_NAME)
        {
            return Err(rpc(
                Code::Invalid,
                "too many refs to show at once; rename it with `skel mv`",
            ));
        }
        Ok((name, refs))
    }

    /// `item.mv`: by path (`vault/item`).
    pub fn move_item(&mut self, path: &str, to: &str) -> Result<MoveResult, RpcError> {
        let (vname, item, field) = split_path(path)?;
        if field.is_some() {
            return Err(rpc(
                Code::Invalid,
                "give the item (vault/item), not a field",
            ));
        }
        let id = self
            .me()?
            .vaults
            .values()
            .find(|v| v.name == vname)
            .map(|v| v.id.clone())
            .ok_or_else(|| {
                rpc(Code::NotFound, format!("no vault named `{vname}`"))
                    .fix("`skel ls` lists your vaults")
            })?;
        self.rename(&id, &item, to)
    }

    /// Deletes an item. Its values stay in history (and backups).
    pub fn delete(&mut self, path: &str) -> Result<(), RpcError> {
        let (vname, item, field) = split_path(path)?;
        if field.is_some() {
            return Err(rpc(
                Code::Invalid,
                "give the item (vault/item), not a field",
            ));
        }
        self.with_vault(&vname, |v, me, home| {
            let it = v
                .item(&item)
                .cloned()
                .ok_or_else(|| rpc(Code::NotFound, format!("no item `{item}` in {vname}")))?;
            let t = now();
            for f in &it.fields {
                if let Some(Value::Sealed(text)) = f.values.first() {
                    let version = v
                        .state
                        .versions
                        .get(&format!("{item}#{}", f.name))
                        .copied()
                        .unwrap_or(0);
                    v.history.record(
                        &item,
                        &f.name,
                        Version {
                            version,
                            time: t,
                            device: me.device_id.clone(),
                            sealed: text.clone(),
                        },
                    );
                }
            }
            v.write(
                home,
                me,
                t,
                &item,
                |e| {
                    e.remove_item(&item);
                    Ok(())
                },
                &[],
            )
            .map(|_| ())
        })
    }

    /// I8: removes every old version of an item, from history and from
    /// every daily backup. The current value stays; rotate it next.
    pub fn purge(&mut self, path: &str) -> Result<PurgeResult, RpcError> {
        let (vname, item, field) = split_path(path)?;
        if field.is_some() {
            return Err(rpc(
                Code::Invalid,
                "purge works on a whole item (vault/item)",
            ));
        }
        self.with_vault(&vname, |v, me, home| {
            let current = v.item(&item).cloned();
            let mut history = v.history.clone();
            let versions = history.purge(&item) as u32;
            let t = now();
            // Rewrite backups: drop the item's history, and put the current
            // item (or nothing, if deleted) in place of older copies.
            let backups = Backups::open(home.backups()).map_err(io)?;
            let mut touched = 0;
            for day in backups.list(&v.id).map_err(io)? {
                let Some(bytes) = backups.read(&v.id, day).map_err(io)? else {
                    continue;
                };
                let mut b = v.open_backup(&bytes)?;
                let mut h = skel_core::vault::History::parse(&b.history)
                    .map_err(|_| rpc(Code::Tampered, "a backup's history is damaged"))?;
                let mut changed = h.purge(&item) > 0;
                if let Ok(parsed) = skel_core::format::parse(&b.file)
                    && let Some(vf) = crate::vault::vault_file(&parsed)
                    && let Some(old) = vf.items.iter().find(|i| i.name == item)
                    && Some(old) != current.as_ref()
                {
                    let mut e = parsed
                        .edit()
                        .map_err(|e| rpc(Code::Internal, e.to_string()))?;
                    e.remove_item(&item);
                    if current.is_some() {
                        // The whole item as it is now: tags, recipes and
                        // typed values included.
                        e.put_item_from(&v.file, &item);
                    }
                    b.file = e
                        .finish()
                        .map_err(|e| rpc(Code::Internal, e.to_string()))?
                        .canonical();
                    changed = true;
                }
                if changed {
                    b.history = h.to_bytes();
                    let sealed = skel_core::vault::object::seal(
                        &v.keys,
                        skel_core::vault::object::Kind::Backup,
                        &b.to_bytes(),
                    )
                    .map_err(|e| rpc(Code::Internal, e.to_string()))?;
                    backups.write(&v.id, day, &sealed).map_err(io)?;
                    touched += 1;
                }
            }
            let body = skel_core::vault::Body::Purge {
                path: item.clone(),
                through_version: v.max_version(&item),
            };
            let file = v.file.clone();
            v.commit(home, me, t, vec![body], file, history)?;
            // The purge is recorded; a clean-up that can't finish is
            // reported rather than failing it, and purging again retries
            // the clean-up.
            let (store_left, store_error) = match v.collect_garbage(home) {
                Ok((_, held)) => (held, None),
                Err(e) => (0, Some(e.data.message)),
            };
            Ok(PurgeResult {
                versions,
                backups: touched,
                store_left,
                store_error,
            })
        })
    }

    pub fn backup_list(&mut self, vault: &str) -> Result<Vec<String>, RpcError> {
        self.with_vault(vault, |v, _, home| {
            let backups = Backups::open(home.backups()).map_err(io)?;
            Ok(backups
                .list(&v.id)
                .map_err(io)?
                .iter()
                .map(Day::to_string)
                .collect())
        })
    }

    /// Restores a daily backup forward (Y6): its items come back as new
    /// versions on top of today's state, so history and the log stay whole.
    pub fn backup_restore(&mut self, vault: &str, day: &str) -> Result<u32, RpcError> {
        let day =
            Day::parse(day).ok_or_else(|| rpc(Code::Invalid, "give the day as YYYY-MM-DD"))?;
        self.with_vault(vault, |v, me, home| {
            let backups = Backups::open(home.backups()).map_err(io)?;
            let bytes = backups
                .read(&v.id, day)
                .map_err(io)?
                .ok_or_else(|| rpc(Code::NotFound, format!("no backup for {day}")))?;
            let b = v.open_backup(&bytes)?;
            let parsed = skel_core::format::parse(&b.file)
                .map_err(|_| rpc(Code::Tampered, "the backup's vault file is damaged"))?;
            let vf = crate::vault::vault_file(&parsed)
                .ok_or_else(|| rpc(Code::Tampered, "the backup isn't a vault"))?
                .clone();
            let mut newest = 0;
            for it in &vf.items {
                // Re-seal each value at a new version.
                let mut sealed = Vec::new();
                for f in &it.fields {
                    if let Some(Value::Sealed(text)) = f.values.first() {
                        {
                            let path = skel_core::crypto::seal::ValuePath {
                                vault_id: &v.id,
                                item_type: it.kind.as_str(),
                                item_name: &it.name,
                                field: &f.name,
                            };
                            let opened =
                                skel_core::crypto::seal::open(|e| v.keys.get(e), path, b"", text)
                                    .map_err(|_| {
                                    rpc(
                                        Code::Tampered,
                                        format!(
                                            "`{}#{}` in the backup doesn't open",
                                            it.name, f.name
                                        ),
                                    )
                                })?;
                            let (t, ver) =
                                v.seal_value(it.kind, &it.name, &f.name, &opened.plaintext)?;
                            sealed.push((f.name.clone(), t, ver));
                        }
                    }
                }
                let s2 = sealed.clone();
                let item = it.clone();
                newest = newest.max(v.write(
                    home,
                    me,
                    now(),
                    &it.name,
                    |e| {
                        // The item as the backup had it (tags, recipes,
                        // typed values), with each secret re-sealed.
                        e.put_item_from(&parsed, &item.name);
                        for (f, t, _) in &s2 {
                            e.set_field(&item.name, f, &[NewValue::Sealed(t.clone())])?;
                        }
                        Ok(())
                    },
                    &sealed,
                )?);
            }
            Ok(newest)
        })
    }
}

/// What `run.prepare` answers, plus the encoded values if any.
pub type Prepared = (RunPrepareResult, Option<Zeroizing<Vec<u8>>>);

impl Keyholder {
    fn repo_of(cwd: &Path) -> Result<Option<rules::Repo>, RpcError> {
        rules::find_repo(cwd)
    }

    fn need_repo(cwd: &Path) -> Result<rules::Repo, RpcError> {
        Self::repo_of(cwd)?.ok_or_else(|| {
            rpc(Code::NotFound, "not inside a repo with a skeletal.kdl")
                .fix("cd into the repo first")
        })
    }

    /// The env block `skel use` picked for a repo.
    fn chosen_env(&self, repo: &str) -> Option<String> {
        let text = self
            .cfg
            .home
            .read(&self.cfg.home.root().join("state").join("use"))
            .ok()??;
        String::from_utf8(text).ok()?.lines().find_map(|l| {
            l.split_once('\t')
                .filter(|(r, _)| *r == repo)
                .map(|(_, e)| e.to_owned())
        })
    }

    pub fn env_use(&mut self, cwd: &Path, env: Option<String>) -> Result<EnvUseResult, RpcError> {
        self.me()?;
        let repo = Self::need_repo(cwd)?;
        let available: Vec<String> = repo
            .config
            .envs
            .iter()
            .filter_map(|e| e.name.clone())
            .collect();
        if let Some(e) = &env {
            if !e.is_empty() && !available.contains(e) {
                return Err(rpc(
                    Code::NotFound,
                    format!("this repo has no `env \"{e}\"` block"),
                ));
            }
            let path = self.cfg.home.root().join("state").join("use");
            let old = self
                .cfg
                .home
                .read(&path)
                .map_err(io)?
                .and_then(|b| String::from_utf8(b).ok())
                .unwrap_or_default();
            let mut lines: Vec<String> = old
                .lines()
                .filter(|l| l.split('\t').next() != Some(&repo.id))
                .map(str::to_owned)
                .collect();
            if !e.is_empty() {
                lines.push(format!("{}\t{e}", repo.id));
            }
            self.cfg
                .home
                .write(&path, (lines.join("\n") + "\n").as_bytes())
                .map_err(io)?;
        }
        let env = self.chosen_env(&repo.id);
        Ok(EnvUseResult {
            repo: repo.id,
            env,
            available,
        })
    }

    pub fn rules_mode(&mut self, cwd: &Path, mode: &str) -> Result<(), RpcError> {
        self.set_mode(Some(cwd), mode)
    }

    /// Sets the agent mode for the repo at `cwd`, or with None the default
    /// for repos that have none of their own.
    pub fn set_mode(&mut self, cwd: Option<&Path>, mode: &str) -> Result<(), RpcError> {
        let m = skel_core::format::Mode::from_name(mode)
            .ok_or_else(|| rpc(Code::Invalid, "the mode is ask, auto or off"))?;
        let repo = cwd.map(Self::need_repo).transpose()?;
        let home = self.cfg.home.clone();
        let u = self.me()?;
        let mut r = u.rules.load(&home)?;
        unchanged(&r)?;
        match &repo {
            Some(repo) => rules::rule_mut(&mut r.file, repo).mode = Some(m),
            None => r.file.default_mode = m,
        }
        u.rules.save(&home, &r.file)
    }

    /// Every `want` your home rules know of, approved or waiting, plus
    /// those of the repo at `cwd`. Names only.
    pub fn want_list(&mut self, cwd: &Path) -> Result<Vec<WantInfo>, RpcError> {
        let home = self.cfg.home.clone();
        let here = Self::repo_of(cwd).ok().flatten();
        let u = self.me()?;
        let r = u.rules.load(&home)?;
        let names: std::collections::HashMap<&str, &str> = u
            .vaults
            .values()
            .map(|v| (v.id.as_str(), v.name.as_str()))
            .collect();
        let mut out = Vec::new();
        let mut seen_here = false;
        for rule in &r.file.repos {
            // What the clone asks for now: the folder the rule is tied
            // to, read fresh. A repo that's gone keeps its approvals.
            let repo = rule
                .path
                .as_deref()
                .and_then(|p| rules::find_repo(Path::new(p)).ok().flatten())
                .filter(|repo| {
                    repo.id == rule.remote && repo.root.to_str() == rule.path.as_deref()
                });
            if let (Some(h), Some(repo)) = (&here, &repo) {
                seen_here |= h.root == repo.root && h.id == repo.id;
            }
            let wants = repo.as_ref().map(|r| r.config.wants.clone());
            let vault_of = |n: &str| {
                rule.allow_home.iter().find(|g| g.env == n).map(|g| {
                    names
                        .get(g.vault_id.as_str())
                        .map_or(g.vault_id.clone(), |v| (*v).to_owned())
                })
            };
            for n in wants.iter().flatten() {
                out.push(WantInfo {
                    repo: rule.remote.clone(),
                    folder: rule.path.clone(),
                    name: n.clone(),
                    vault: vault_of(n),
                    wanted: Some(true),
                });
            }
            for g in &rule.allow_home {
                if wants.as_ref().is_some_and(|w| w.contains(&g.env)) {
                    continue;
                }
                out.push(WantInfo {
                    repo: rule.remote.clone(),
                    folder: rule.path.clone(),
                    name: g.env.clone(),
                    vault: vault_of(&g.env),
                    wanted: wants.as_ref().map(|_| false),
                });
            }
        }
        if let Some(h) = here.filter(|_| !seen_here) {
            for n in &h.config.wants {
                out.push(WantInfo {
                    repo: h.id.clone(),
                    folder: h.root.to_str().map(str::to_owned),
                    name: n.clone(),
                    vault: None,
                    wanted: Some(true),
                });
            }
        }
        Ok(out)
    }

    /// Takes back approved `want`s from the rule for `repo` at `folder`
    /// (terminal only). The repo need not exist any more.
    pub fn want_revoke(
        &mut self,
        repo: &str,
        folder: Option<&str>,
        names: &[String],
    ) -> Result<(), RpcError> {
        let home = self.cfg.home.clone();
        let u = self.me()?;
        let mut r = u.rules.load(&home)?;
        unchanged(&r)?;
        let rule = r
            .file
            .repos
            .iter_mut()
            .find(|x| x.remote == repo && x.path.as_deref() == folder)
            .ok_or_else(|| {
                rpc(Code::NotFound, format!("no approvals for {repo}"))
                    .fix("see them with `skel want`")
            })?;
        if let Some(n) = names
            .iter()
            .find(|n| !rule.allow_home.iter().any(|g| &g.env == *n))
        {
            return Err(rpc(
                Code::NotFound,
                format!("{n} isn't approved for {repo}"),
            ));
        }
        rule.allow_home.retain(|g| !names.contains(&g.env));
        u.rules.save(&home, &r.file)
    }

    /// What the shell hook would load in `repo`, from the rules in force.
    fn shell_plan(&mut self, repo: &rules::Repo) -> Result<ShellPlan, RpcError> {
        let home = self.cfg.home.clone();
        let u = self.me()?;
        let r = u.rules.load(&home)?;
        let allowed = rules::rule_for(&r.file, repo)
            .map(|x| x.shell.clone())
            .unwrap_or_default();
        let mut plan = ShellPlan::default();
        for g in rules::grants(&r.file, repo) {
            // Only what the repo still wants; never a loader variable (W6),
            // whatever a rules file says.
            if !repo.config.wants.contains(&g.env) || skel_core::format::is_loader_env(&g.env) {
                continue;
            }
            if r.file.sensitive.contains(&g.vault_id) {
                plan.sensitive.push(g.env);
            } else if allowed.contains(&g) {
                plan.load.push(g);
            } else {
                plan.waiting.push(g);
            }
        }
        Ok(plan)
    }

    /// The shell hook's answer for `cwd` (CLI-4): the approved `want`s you
    /// allowed for the shell, from the vault you allowed each from. New
    /// names, or a name now from another vault, wait for `skel allow`
    /// (C1, N4); sensitive vaults never load (V4, D18). `skel use` plays
    /// no part (M9). Values are sent only when the answer changed.
    pub fn env_resolve(&mut self, cwd: &Path, have: &str) -> Result<Resolved, RpcError> {
        let Some(repo) = Self::repo_of(cwd)? else {
            return Ok((EnvResolveResult::default(), None));
        };
        let id = Some(repo.id.clone());
        if !self.initialised() || self.is_locked() {
            return Ok((
                EnvResolveResult {
                    repo: id,
                    digest: format!("locked:{}", repo.root.display()),
                    locked: true,
                    ..EnvResolveResult::default()
                },
                None,
            ));
        }
        let plan = self.shell_plan(&repo)?;
        let home = self.cfg.home.clone();
        let u = self.me()?;
        let mut pairs: Vec<(String, Zeroizing<Vec<u8>>)> = Vec::new();
        // One value that can't be read (item gone or no longer exported,
        // vault gone, a NUL byte) leaves the rest loading.
        let mut unreadable = Vec::new();
        for g in &plan.load {
            match want_value(u, &home, &g.env, &g.vault_id) {
                Ok(v) if !v.contains(&0) => pairs.push((g.env.clone(), v)),
                _ => unreadable.push(g.env.clone()),
            }
        }
        let waiting: Vec<String> = plan.waiting.iter().map(|g| g.env.clone()).collect();
        let digest = if pairs.is_empty()
            && waiting.is_empty()
            && plan.sensitive.is_empty()
            && unreadable.is_empty()
        {
            String::new()
        } else {
            hook_digest(
                &u.hook_key,
                &repo,
                &pairs,
                &[&waiting, &plan.sensitive, &unreadable],
            )
        };
        let changed = digest != have;
        let values = if changed && !pairs.is_empty() {
            Some(
                secret::encode_pairs(pairs.iter().map(|(k, v)| (k.as_str(), &v[..]))).ok_or_else(
                    || {
                        rpc(
                            Code::Invalid,
                            "a value holds a NUL byte, so it can't go in an environment variable",
                        )
                    },
                )?,
            )
        } else {
            None
        };
        Ok((
            EnvResolveResult {
                repo: id,
                digest,
                values: values.as_ref().map(|_| 0),
                waiting,
                sensitive: plan.sensitive,
                unreadable,
                locked: false,
            },
            values,
        ))
    }

    /// What `skel allow` would allow in `cwd`: every value the hook
    /// could load there, with the `vault/item` it comes from, to show.
    pub fn hook_allow_plan(
        &mut self,
        cwd: &Path,
    ) -> Result<Vec<(skel_core::format::HomeGrant, String)>, RpcError> {
        let repo = Self::need_repo(cwd)?;
        let plan = self.shell_plan(&repo)?;
        let all: Vec<_> = plan.load.into_iter().chain(plan.waiting).collect();
        if all.is_empty() {
            let e = if plan.sensitive.is_empty() {
                rpc(
                    Code::NotFound,
                    format!("{} has no approved values to load", repo.id),
                )
                .fix("approve its `want`s first: `skel allow NAME…`")
            } else {
                rpc(
                    Code::Refused,
                    format!(
                        "{} come from sensitive vaults, which never load in a shell",
                        plan.sensitive.join(", ")
                    ),
                )
                .fix("use `skel run -- <command>` for them")
            };
            return Err(e);
        }
        let home = self.cfg.home.clone();
        let u = self.me()?;
        let mut out = Vec::new();
        for g in all {
            let (v, item) = want_item(u, &home, &g.env, &g.vault_id)?;
            let from = format!("{}/{}", v.name, item.name);
            out.push((g, from));
        }
        Ok(out)
    }

    /// Saves what `skel allow` showed as the repo's shell values, in
    /// place of what was there.
    pub fn hook_allow_apply(
        &mut self,
        cwd: &Path,
        grants: Vec<skel_core::format::HomeGrant>,
    ) -> Result<(), RpcError> {
        let repo = Self::need_repo(cwd)?;
        let home = self.cfg.home.clone();
        let u = self.me()?;
        let mut r = u.rules.load(&home)?;
        unchanged(&r)?;
        rules::rule_mut(&mut r.file, &repo).shell = grants;
        u.rules.save(&home, &r.file)
    }

    /// Stops the shell hook loading anything in `cwd`'s repo.
    pub fn hook_deny(&mut self, cwd: &Path) -> Result<(), RpcError> {
        let repo = Self::need_repo(cwd)?;
        let home = self.cfg.home.clone();
        let u = self.me()?;
        // Taking trust back always works, even with edits waiting for
        // `skel agents accept`: those stay waiting, unapplied.
        let mut r = u.rules.load(&home)?;
        if rules::rule_for(&r.file, &repo).is_none_or(|x| x.shell.is_empty()) {
            return Err(rpc(
                Code::NotFound,
                "the shell hook doesn't load anything here",
            ));
        }
        rules::rule_mut(&mut r.file, &repo).shell.clear();
        if r.changed {
            u.rules.save_in_force(&home, &r.file)
        } else {
            u.rules.save(&home, &r.file)
        }
    }

    /// The repo at each folder and its agent mode, for `skel agents`: the
    /// rules are read once. None when locked, for a folder that isn't
    /// absolute, or where no repo is now.
    pub fn modes_at(
        &mut self,
        folders: &[&Path],
    ) -> Vec<Option<(String, skel_core::format::Mode)>> {
        let home = self.cfg.home.clone();
        let rules = self.me().ok().and_then(|u| u.rules.load(&home).ok());
        folders
            .iter()
            .map(|f| {
                let r = rules.as_ref()?;
                if !f.is_absolute() {
                    return None;
                }
                let repo = Self::repo_of(f).ok().flatten()?;
                Some((repo.id.clone(), rules::mode(&r.file, &repo)))
            })
            .collect()
    }

    /// `agents.skel.kdl` as edited outside Skeletal, with the rules in
    /// force: (in force, edited). None when they're the same.
    pub fn rules_pending(
        &mut self,
    ) -> Result<Option<(skel_core::format::AgentsFile, skel_core::format::AgentsFile)>, RpcError>
    {
        let home = self.cfg.home.clone();
        self.me()?.rules.pending(&home)
    }

    /// Puts `file` in force: what `rules.accept`'s prompt showed.
    pub fn rules_accept(&mut self, file: &skel_core::format::AgentsFile) -> Result<(), RpcError> {
        let home = self.cfg.home.clone();
        self.me()?.rules.save(&home, file)
    }

    /// Puts `agents.skel.kdl` back to the rules in force.
    pub fn rules_discard(&mut self) -> Result<(), RpcError> {
        let home = self.cfg.home.clone();
        self.me()?.rules.discard(&home)
    }

    /// Vault names by id, for showing grants.
    pub fn vault_names(&mut self) -> Result<std::collections::HashMap<String, String>, RpcError> {
        Ok(self
            .me()?
            .vaults
            .values()
            .map(|v| (v.id.clone(), v.name.clone()))
            .collect())
    }

    /// Approves `want`s for the caller's repo (terminal only).
    pub fn rules_allow(
        &mut self,
        cwd: &Path,
        names: &[String],
        vault: Option<&str>,
    ) -> Result<(), RpcError> {
        let grants = self.resolve_allow(cwd, names, vault)?;
        self.apply_allow(cwd, grants.into_iter().map(|(g, _)| g).collect())
    }

    /// Which home item each name would come from, for `rules.allow`: the
    /// grant, and `vault/item` to show in the prompt.
    pub fn resolve_allow(
        &mut self,
        cwd: &Path,
        names: &[String],
        vault: Option<&str>,
    ) -> Result<Vec<(skel_core::format::HomeGrant, String)>, RpcError> {
        let repo = Self::need_repo(cwd)?;
        let u = self.me()?;
        let mut grants = Vec::new();
        for n in names {
            if !repo.config.wants.contains(n) {
                return Err(rpc(
                    Code::Invalid,
                    format!("{} doesn't `want` {n}", repo.id),
                ));
            }
            let found: Vec<(&Vault, &str)> = u
                .vaults
                .values()
                .filter(|v| vault.is_none_or(|name| v.name == name))
                .filter_map(|v| {
                    v.items()
                        .iter()
                        .find(|i| i.env.as_deref() == Some(n))
                        .map(|i| (v, i.name.as_str()))
                })
                .collect();
            match found.as_slice() {
                [(v, item)] => grants.push((
                    skel_core::format::HomeGrant {
                        env: n.clone(),
                        vault_id: v.id.clone(),
                    },
                    format!("{}/{item}", v.name),
                )),
                [] => {
                    return Err(
                        rpc(Code::NotFound, format!("no home item is exported as {n}"))
                            .fix(format!("add one: `skel set personal/<name> --env {n}`")),
                    );
                }
                _ => {
                    return Err(
                        rpc(Code::Invalid, format!("more than one vault exports {n}"))
                            .fix("say which with --vault"),
                    );
                }
            }
        }
        Ok(grants)
    }

    /// Saves grants [`Self::resolve_allow`] found (and the user approved).
    pub fn apply_allow(
        &mut self,
        cwd: &Path,
        grants: Vec<skel_core::format::HomeGrant>,
    ) -> Result<(), RpcError> {
        let repo = Self::need_repo(cwd)?;
        let home = self.cfg.home.clone();
        let u = self.me()?;
        let mut r = u.rules.load(&home)?;
        unchanged(&r)?;
        let rule = rules::rule_mut(&mut r.file, &repo);
        for g in grants {
            rule.allow_home.retain(|x| x.env != g.env);
            rule.allow_home.push(g);
        }
        u.rules.save(&home, &r.file)
    }

    /// Whether a piped `item.get` needs no prompt (SPEC-004 W1): approved
    /// until lock already, or something `skel run` would hand out in
    /// `cwd` (an approved `want` of the repo there). Approvals until lock
    /// count only for a `known_program`.
    pub fn piped_ok(
        &mut self,
        cwd: &Path,
        piped: &crate::gesture::Piped,
        known_program: bool,
        program: Option<&crate::peer::Program>,
    ) -> Result<bool, RpcError> {
        let (vname, _, _) = split_path(&piped.path)?;
        // Sensitive vaults always ask (W1).
        if self.is_sensitive(&vname)? {
            return Ok(false);
        }
        let home = self.cfg.home.clone();
        let u = self.me()?;
        if known_program && u.piped.contains(piped) {
            return Ok(true);
        }
        let (vname, item, field) = split_path(&piped.path)?;
        let r = u.rules.load(&home)?;
        // "Always" for this program, kept in home rules.
        if let Some(p) = program
            && let Some(v) = u.vaults.values().find(|v| v.name == vname)
            && r.file.programs.iter().any(|rule| {
                rule.path == p.path
                    && rule.hash == p.hash
                    && rule
                        .gets
                        .iter()
                        .any(|g| g.item == item && g.vault_id == v.id)
            })
        {
            return Ok(true);
        }
        let Some(repo) = Self::repo_of(cwd)? else {
            return Ok(false);
        };
        for g in rules::grants(&r.file, &repo) {
            let Some(v) = u.vaults.get_mut(&g.vault_id) else {
                continue;
            };
            if v.name != vname {
                continue;
            }
            v.refresh(&home)?;
            if let Some(it) = v.item(&item)
                && it.env.as_deref() == Some(g.env.as_str())
                && field.as_deref().is_none_or(|f| f == it.kind.main_field())
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Refuses, before any prompt, a change to home rules while
    /// `agents.skel.kdl` has edits waiting to be accepted.
    pub fn rules_writable(&mut self) -> Result<(), RpcError> {
        let home = self.cfg.home.clone();
        let u = self.me()?;
        unchanged(&u.rules.load(&home)?)
    }

    /// Whether home rules can take a new answer now: not while
    /// `agents.skel.kdl` has edits waiting for `skel agents accept`.
    pub fn rules_settled(&mut self) -> Result<bool, RpcError> {
        let home = self.cfg.home.clone();
        let u = self.me()?;
        Ok(!u.rules.load(&home)?.changed)
    }

    /// Keeps a piped get's "Always" in home rules: `program` may read
    /// `path`'s item from now on. Rules for the same path with another
    /// hash (an older version of the file) go.
    pub fn remember_program(
        &mut self,
        program: &crate::peer::Program,
        path: &str,
    ) -> Result<(), RpcError> {
        let (vname, item, _) = split_path(path)?;
        let home = self.cfg.home.clone();
        let u = self.me()?;
        let vault_id = u
            .vaults
            .values()
            .find(|v| v.name == vname)
            .map(|v| v.id.clone())
            .ok_or_else(|| rpc(Code::NotFound, format!("no vault named {vname}")))?;
        let mut r = u.rules.load(&home)?;
        unchanged(&r)?;
        r.file
            .programs
            .retain(|p| p.path != program.path || p.hash == program.hash);
        let i = match r.file.programs.iter().position(|p| p.path == program.path) {
            Some(i) => i,
            None => {
                r.file.programs.push(skel_core::format::ProgramRule {
                    path: program.path.clone(),
                    hash: program.hash.clone(),
                    gets: vec![],
                });
                r.file.programs.len() - 1
            }
        };
        let get = skel_core::format::ProgramGet { item, vault_id };
        let rule = &mut r.file.programs[i];
        if !rule.gets.contains(&get) {
            rule.gets.push(get);
        }
        u.rules.save(&home, &r.file)
    }

    /// Keeps a piped get's "until locked" answer.
    pub fn remember_piped(&mut self, piped: crate::gesture::Piped) {
        if let Some(u) = self.unlocked.as_mut() {
            u.piped.insert(piped);
        }
    }

    /// Keeps an Ask-mode "for 1 hour" answer for this command here.
    pub fn remember_hour(&mut self, folder: &Path, command: [u8; 32]) {
        if let Some(u) = self.unlocked.as_mut() {
            let now = now();
            u.hour.retain(|_, until| *until > now);
            u.hour
                .insert((folder.display().to_string(), command), now + ASK_HOUR);
        }
    }

    fn hour_ok(&self, folder: &Path, command: &[u8; 32]) -> bool {
        self.unlocked.as_ref().is_some_and(|u| {
            u.hour
                .get(&(folder.display().to_string(), *command))
                .is_some_and(|until| *until > now())
        })
    }

    /// What an agent's `skel run` of `argv` here would ask (R2): the
    /// command in Ask mode, a new MCP server command (`mcp`), or a
    /// sensitive vault this `session` hasn't OK'd.
    pub fn ask_state(
        &mut self,
        cwd: &Path,
        refs: &[(String, String)],
        argv: &[String],
        session: Option<(i32, u64)>,
        mcp: bool,
    ) -> Result<crate::gesture::AskState, RpcError> {
        use crate::gesture::{AskState, Asks};
        let Some(repo) = Self::repo_of(cwd)? else {
            return Ok(AskState::NotAsked);
        };
        let names = repo.config.wants.clone();
        let hour = self.hour_ok(cwd, &crate::gesture::command_hash(argv, &names));
        let home = self.cfg.home.clone();
        let u = self.me()?;
        let r = u.rules.load(&home)?;
        let grants = rules::grants(&r.file, &repo);
        let mode = rules::mode(&r.file, &repo);
        let mcp_ok = rules::rule_for(&r.file, &repo)
            .is_some_and(|x| x.mcp.iter().any(|m| m.covers(argv, &names)));
        let facts = |asked| run::Facts {
            class: Class::Agent,
            wants: &names,
            grants: &grants,
            mode,
            explicit: refs,
            asked,
        };
        let (ask_mode, sources) = match run::decide(&facts(false)) {
            run::Decision::Serve { sources, .. } => (false, sources),
            run::Decision::NeedsAsk => match run::decide(&facts(true)) {
                run::Decision::Serve { sources, .. } => (true, sources),
                _ => return Ok(AskState::NotAsked),
            },
            _ => return Ok(AskState::NotAsked),
        };
        let sensitive: Vec<String> = sensitive_in(&sources, &r.file.sensitive);
        let pending: Vec<(String, String)> = sensitive
            .iter()
            .filter(|v| !session.is_some_and(|s| u.sensitive_ok.contains(&(s, (*v).clone()))))
            .map(|v| {
                let name = u
                    .vaults
                    .get(v)
                    .map_or_else(|| v.clone(), |x| x.name.clone());
                (v.clone(), name)
            })
            .collect();
        if !mcp && !ask_mode && sensitive.is_empty() {
            return Ok(AskState::NotAsked);
        }
        let command = if mcp { !mcp_ok } else { ask_mode && !hour };
        if !command && pending.is_empty() {
            return Ok(AskState::Approved);
        }
        Ok(AskState::Needed(Asks {
            names,
            command: command && !mcp,
            mcp: command && mcp,
            sensitive: pending,
        }))
    }

    /// Keeps an OK for sensitive vaults for this agent session.
    pub fn remember_sensitive(&mut self, session: (i32, u64), vaults: &[String]) {
        if let Some(u) = self.unlocked.as_mut() {
            for v in vaults {
                u.sensitive_ok.insert((session, v.clone()));
            }
        }
    }

    /// Keeps an OK for an MCP server command in this repo, in home rules,
    /// so it asks once, and again only when the command changes.
    /// `names`: the `want`s the prompt showed; other wants ask again.
    pub fn remember_mcp(
        &mut self,
        cwd: &Path,
        argv: &[String],
        names: &[String],
    ) -> Result<(), RpcError> {
        let repo = Self::need_repo(cwd)?;
        let home = self.cfg.home.clone();
        let u = self.me()?;
        let mut r = u.rules.load(&home)?;
        unchanged(&r)?;
        let rule = rules::rule_mut(&mut r.file, &repo);
        let server = skel_core::format::McpServer::new(argv, names);
        if !rule.mcp.contains(&server) {
            rule.mcp.push(server);
        }
        u.rules.save(&home, &r.file)
    }

    /// Marks the home vault `name` sensitive, or not (D18).
    pub fn set_sensitive(&mut self, name: &str, on: bool) -> Result<(), RpcError> {
        let home = self.cfg.home.clone();
        let u = self.me()?;
        let id = u
            .vaults
            .values()
            .find(|v| v.name == name)
            .map(|v| v.id.clone())
            .ok_or_else(|| rpc(Code::NotFound, format!("no vault named `{name}`")))?;
        let mut r = u.rules.load(&home)?;
        unchanged(&r)?;
        r.file.sensitive.retain(|v| *v != id);
        if on {
            r.file.sensitive.push(id);
        }
        u.rules.save(&home, &r.file)
    }

    /// Whether the home vault `name` is marked sensitive.
    pub fn is_sensitive(&mut self, name: &str) -> Result<bool, RpcError> {
        let home = self.cfg.home.clone();
        let u = self.me()?;
        let r = u.rules.load(&home)?;
        Ok(u.vaults
            .values()
            .any(|v| v.name == name && r.file.sensitive.contains(&v.id)))
    }

    /// `skel run`: values for the child, within scope (R2).
    pub fn run_prepare(
        &mut self,
        cwd: &Path,
        class: Class,
        refs: &[(String, String)],
    ) -> Result<Prepared, RpcError> {
        self.run_prepare_asked(cwd, class, refs, &[], None, None, false)
    }

    /// [`Self::run_prepare`] for `argv`. `asked_for`: the
    /// [`crate::gesture::command_hash`] you just OK'd in skeletald's
    /// window (Ask mode); it counts only if argv and names still match.
    /// For an agent, `session` and `mcp` are as [`crate::peer::Peer`] has
    /// them: an MCP server command and sensitive vaults need their OKs on
    /// record first.
    #[allow(clippy::too_many_arguments)]
    pub fn run_prepare_asked(
        &mut self,
        cwd: &Path,
        class: Class,
        refs: &[(String, String)],
        argv: &[String],
        asked_for: Option<[u8; 32]>,
        session: Option<(i32, u64)>,
        mcp: bool,
    ) -> Result<Prepared, RpcError> {
        let repo = Self::repo_of(cwd)?;
        let home = self.cfg.home.clone();
        let chosen = repo.as_ref().and_then(|r| self.chosen_env(&r.id));
        let command = crate::gesture::command_hash(
            argv,
            repo.as_ref().map_or(&[][..], |r| &r.config.wants[..]),
        );
        let hour = self.hour_ok(cwd, &command);
        let u = self.me()?;
        let r = u.rules.load(&home)?;
        let (wants, grants, mode, id) = match &repo {
            Some(repo) => (
                repo.config.wants.clone(),
                rules::grants(&r.file, repo),
                rules::mode(&r.file, repo),
                Some(repo.id.clone()),
            ),
            None => (vec![], vec![], r.file.default_mode, None),
        };
        if class == Class::Agent && repo.is_none() {
            return Err(rpc(
                Code::Refused,
                "agents can only run things inside a repo with a skeletal.kdl (R2)",
            ));
        }
        let mcp_ok = repo.as_ref().is_some_and(|repo| {
            rules::rule_for(&r.file, repo)
                .is_some_and(|x| x.mcp.iter().any(|m| m.covers(argv, &repo.config.wants)))
        });
        let agent = class == Class::Agent;
        if agent && mcp && !mcp_ok {
            return Err(rpc(
                Code::Refused,
                "a new or changed MCP server command needs your OK once",
            ));
        }
        let asked = if agent && mcp {
            mcp_ok
        } else {
            asked_for == Some(command) || hour
        };
        let unserved: Vec<String> = repo
            .as_ref()
            .and_then(|r| r.config.env(chosen.as_deref()))
            .map(|e| e.vars.iter().map(|(n, _)| n.clone()).collect())
            .unwrap_or_default();
        let facts = run::Facts {
            class,
            wants: &wants,
            grants: &grants,
            mode,
            explicit: refs,
            asked,
        };
        let sources = match run::decide(&facts) {
            run::Decision::NeedsAsk => {
                return Err(rpc(
                    Code::Refused,
                    "this repo's agent mode is ask, and the command wasn't approved",
                ));
            }
            run::Decision::NeedsGrant(needs) => {
                return Ok((
                    RunPrepareResult {
                        values: None,
                        scrub: false,
                        needs,
                        repo: id,
                        unserved,
                    },
                    None,
                ));
            }
            run::Decision::Refused(why) => {
                let mut e = rpc(Code::Refused, why);
                if r.changed {
                    e = e.fix("agents.skel.kdl was changed outside Skeletal and isn't in force; run `skel agents accept` to review it");
                } else if r.ignored {
                    e = e.fix("Skeletal's copy of your home rules didn't check out, so they're ignored; approve again from your terminal");
                }
                return Err(e);
            }
            run::Decision::Serve { sources, scrub } => (sources, scrub),
        };
        let (sources, scrub) = sources;
        if agent {
            for v in sensitive_in(&sources, &r.file.sensitive) {
                if !session.is_some_and(|s| u.sensitive_ok.contains(&(s, v.clone()))) {
                    let name = u.vaults.get(&v).map_or(v.clone(), |x| x.name.clone());
                    return Err(rpc(
                        Code::Refused,
                        format!(
                            "{name} is a sensitive vault: it needs your OK once per agent session"
                        ),
                    ));
                }
            }
        }
        let mut pairs: Vec<(String, Zeroizing<Vec<u8>>)> = Vec::new();
        for s in sources {
            match s {
                run::Source::Want { name, vault_id } => {
                    let value = want_value(u, &home, &name, &vault_id)?;
                    pairs.push((name, value));
                }
                run::Source::Explicit { name, path } => {
                    let (vname, item, field) = split_path(&path)?;
                    let v = u
                        .vaults
                        .values_mut()
                        .find(|v| v.name == vname)
                        .ok_or_else(|| rpc(Code::NotFound, format!("no vault named `{vname}`")))?;
                    v.refresh(&home)?;
                    let field = match field {
                        Some(f) => f,
                        None => v
                            .item(&item)
                            .map(|i| i.kind.main_field().to_owned())
                            .ok_or_else(|| {
                                rpc(Code::NotFound, format!("no item `{item}` in {vname}"))
                            })?,
                    };
                    pairs.push((name, v.open_field(&item, &field)?));
                }
            }
        }
        let enc = secret::encode_pairs(pairs.iter().map(|(k, v)| (k.as_str(), &v[..])))
            .ok_or_else(|| {
                rpc(
                    Code::Invalid,
                    "a value holds a NUL byte, so it can't go in an environment variable",
                )
            })?;
        Ok((
            RunPrepareResult {
                values: Some(0),
                scrub,
                needs: vec![],
                repo: id,
                unserved,
            },
            Some(enc),
        ))
    }
}

/// The shell hook's answer, and the values to send with it.
pub type Resolved = (EnvResolveResult, Option<Zeroizing<Vec<u8>>>);

/// What the shell hook loads in a repo, split by why.
#[derive(Debug, Default)]
struct ShellPlan {
    /// Allowed for the shell, from the vault it was allowed from.
    load: Vec<skel_core::format::HomeGrant>,
    /// Approved for the repo but not (or not from this vault) for the
    /// shell.
    waiting: Vec<skel_core::format::HomeGrant>,
    /// Names from sensitive vaults: never loaded on cd.
    sensitive: Vec<String>,
}

/// BLAKE3 context for [`hook_digest`] (X-6: one context per use).
const HOOK_CONTEXT: &str = "skeletal/hook-digest/v1";

/// Stands for one shell hook answer: the repo's folder, names and values,
/// and what's left out. Keyed with a key that never leaves skeletald, so
/// a digest can't be used to test a guessed value. Every part is
/// length-prefixed so no two answers hash alike.
fn hook_digest(
    key: &[u8; 32],
    repo: &rules::Repo,
    pairs: &[(String, Zeroizing<Vec<u8>>)],
    left_out: &[&[String]],
) -> String {
    use zeroize::Zeroize;
    let k = Zeroizing::new(blake3::derive_key(HOOK_CONTEXT, key));
    let mut h = blake3::Hasher::new_keyed(&k);
    let mut part = |b: &[u8]| {
        h.update(&(b.len() as u64).to_le_bytes());
        h.update(b);
    };
    part(repo.root.as_os_str().as_encoded_bytes());
    part(repo.id.as_bytes());
    part(&(pairs.len() as u64).to_le_bytes());
    for (n, v) in pairs {
        part(n.as_bytes());
        part(v);
    }
    for list in left_out {
        part(&(list.len() as u64).to_le_bytes());
        for n in *list {
            part(n.as_bytes());
        }
    }
    let out = h.finalize().to_hex().to_string();
    // The hasher has taken in every value.
    h.zeroize();
    out
}

/// The value an approved `want` gets: the main field of the item in
/// `vault_id` exported as `name`.
fn want_value(
    u: &mut Unlocked,
    home: &Home,
    name: &str,
    vault_id: &str,
) -> Result<Zeroizing<Vec<u8>>, RpcError> {
    let (v, item) = want_item(u, home, name, vault_id)?;
    let field = item.kind.main_field();
    v.open_field(&item.name, field)
}

/// The vault and item an approved `want` comes from.
fn want_item<'a>(
    u: &'a mut Unlocked,
    home: &Home,
    name: &str,
    vault_id: &str,
) -> Result<(&'a mut Vault, skel_core::format::Item), RpcError> {
    let v = u.vaults.get_mut(vault_id).ok_or_else(|| {
        rpc(
            Code::NotFound,
            format!("the vault approved for {name} is gone"),
        )
    })?;
    v.refresh(home)?;
    let it = v
        .items()
        .iter()
        .find(|i| i.env.as_deref() == Some(name))
        .cloned()
        .ok_or_else(|| {
            rpc(
                Code::NotFound,
                format!("no item in {} is exported as {name} any more", v.name),
            )
        })?;
    Ok((v, it))
}

/// A change on top of rules edited outside Skeletal would save over
/// those edits, so it waits until they're accepted or discarded.
fn unchanged(r: &rules::Rules) -> Result<(), RpcError> {
    if r.changed {
        return Err(rpc(
            Code::Conflict,
            "agents.skel.kdl was changed outside Skeletal",
        )
        .fix("run `skel agents accept` to review the changes, or `skel agents discard`"));
    }
    Ok(())
}

/// The sensitive vaults among `sources`, each once.
fn sensitive_in(sources: &[run::Source], sensitive: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for s in sources {
        if let run::Source::Want { vault_id, .. } = s
            && sensitive.contains(vault_id)
            && !out.contains(vault_id)
        {
            out.push(vault_id.clone());
        }
    }
    out
}

fn plain_text(values: &[Value]) -> String {
    values
        .iter()
        .map(|v| match v {
            Value::String(s) => s.clone(),
            Value::Integer(n) => n.to_string(),
            Value::Float(x) => x.to_string(),
            Value::Bool(b) => b.to_string(),
            Value::Ref(r) => r.to_string(),
            Value::Sealed(_) => String::new(),
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn vault_by_id_in<'a>(
    vaults: &'a mut BTreeMap<String, Vault>,
    id: &str,
) -> Result<&'a mut Vault, RpcError> {
    vaults
        .get_mut(id)
        .ok_or_else(|| rpc(Code::NotFound, "that vault isn't one of yours"))
}

fn vault_by_id<'a>(u: &'a mut Unlocked, id: &str) -> Result<&'a mut Vault, RpcError> {
    u.vaults
        .get_mut(id)
        .ok_or_else(|| rpc(Code::NotFound, "that vault isn't one of yours"))
}

/// One sealed value to record: field, sealed text, version, and its key
/// in the editor's unsaved seals.
type SavedWrite = (String, String, u32, [u8; 32]);

/// Can a saved item be recorded without a gesture (E1)? `Some` with the
/// sealed values to record, or `None` when it must wait for "Accept".
fn judge_saved(
    v: &Vault,
    vault_id: &str,
    new: &skel_core::format::Item,
    before: Option<&skel_core::format::Item>,
    seals: &BTreeMap<[u8; 32], EditorSeal>,
) -> Option<Vec<SavedWrite>> {
    if before.is_some_and(|b| b.kind != new.kind) {
        return None;
    }
    let mut writes = Vec::new();
    for f in &new.fields {
        let old = before.and_then(|b| b.field(&f.name));
        if old.is_some_and(|o| o.values == f.values) {
            continue;
        }
        if f.name == "url" || f.values.iter().any(|x| matches!(x, Value::Ref(_))) {
            return None;
        }
        let sealed: Vec<&String> = f
            .values
            .iter()
            .filter_map(|x| match x {
                Value::Sealed(t) => Some(t),
                _ => None,
            })
            .collect();
        match sealed.as_slice() {
            [] => {
                // A plain value replacing a sealed one drops a secret.
                if old.is_some_and(|o| o.values.iter().any(|x| matches!(x, Value::Sealed(_)))) {
                    return None;
                }
            }
            [text] if f.values.len() == 1 => {
                let key = *blake3::hash(text.as_bytes()).as_bytes();
                let s = seals.get(&key)?;
                if s.vault != vault_id
                    || s.item != new.name
                    || s.field != f.name
                    || s.version <= v.version_of(&new.name, &f.name)
                {
                    return None;
                }
                writes.push((f.name.clone(), (*text).clone(), s.version, key));
            }
            _ => return None,
        }
    }
    // A secret field taken out is a delete, which takes a gesture (V1).
    if let Some(b) = before {
        for f in &b.fields {
            if new.field(&f.name).is_none()
                && f.values.iter().any(|x| matches!(x, Value::Sealed(_)))
            {
                return None;
            }
        }
    }
    Some(writes)
}
