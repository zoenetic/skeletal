//! The socket server: one thread per connection, `hello` first, then
//! policy by caller class before any method runs (SPEC-003).

use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use skel_core::policy::Class;
use skel_proto::methods::*;
use skel_proto::secret;
use skel_proto::{Code, Conn, Request, Response, RpcError};
use zeroize::Zeroizing;

use crate::audit::AuditLog;
use crate::keyholder::Keyholder;
use crate::peer::{self, Peer};
use crate::vault::rpc;

const MAX_CONNECTIONS: usize = 64;
/// Callers that aren't `skel` share at most half the slots, so a flood of
/// idle connections from other programs can't lock `skel` out.
const MAX_NOT_TERMINAL: usize = MAX_CONNECTIONS / 2;
/// A connection must say hello quickly; after that it may idle longer.
const BEFORE_HELLO: Duration = Duration::from_secs(5);
const IDLE: Duration = Duration::from_secs(600);

#[derive(Debug, Clone)]
pub struct Server {
    pub keyholder: Arc<Mutex<Keyholder>>,
    /// Every call is written here before it's answered (KH-8).
    pub audit: Arc<AuditLog>,
    /// Draws Skeletal's own prompts (K1). Used by gestures and approvals.
    pub prompter: Arc<dyn crate::prompt::Prompter>,
    /// Holds back floods of failed calls (see [`Refusals`]).
    pub refusals: Arc<Refusals>,
    /// Set when logind asked for the keys to go while a request held them
    /// (see [`crate::session::drop_keys`]).
    pub drop_pending: Arc<std::sync::atomic::AtomicBool>,
    /// The installed `skel` binary: callers running it are `terminal`.
    pub skel_exe: String,
    /// Installed paths of Skeletal's desktop helpers and language server.
    pub helpers: skel_core::policy::Helpers,
    pub uid: u32,
    /// Tests only: pretend every caller is this class.
    #[cfg(test)]
    pub force_class: Option<Class>,
}

static OPEN: AtomicUsize = AtomicUsize::new(0);
static OPEN_NOT_TERMINAL: AtomicUsize = AtomicUsize::new(0);

/// Tells the caller why it's being turned away, instead of a silent close.
fn turn_away(stream: UnixStream, why: &str) {
    let _ = stream.set_write_timeout(Some(Duration::from_secs(1)));
    let mut conn = Conn::new(stream);
    let resp = Response::err(
        0,
        rpc(Code::Refused, why).fix("close some connections and try again"),
    );
    let _ = send(&mut conn, &resp, vec![]);
}

/// Holds one connection slot of a class; frees it when dropped.
struct Slot(&'static AtomicUsize);

impl Slot {
    fn take(counter: &'static AtomicUsize, max: usize) -> Option<Slot> {
        if counter.fetch_add(1, Ordering::SeqCst) >= max {
            counter.fetch_sub(1, Ordering::SeqCst);
            return None;
        }
        Some(Slot(counter))
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

fn class_of(c: Class) -> CallerClass {
    match c {
        Class::Terminal => CallerClass::Terminal,
        Class::Agent => CallerClass::Agent,
        Class::Helper => CallerClass::Helper,
        Class::Lsp => CallerClass::Lsp,
        Class::Popup => CallerClass::Popup,
        Class::Other => CallerClass::Other,
    }
}

/// The popup edits one item's existing fields and nothing structural
/// (D38): no new items or fields, no type or env change, and a sealed
/// field stays sealed (a plain one stays plain). Renames, moves and new
/// fields belong in the editor.
pub(crate) fn popup_put_ok(
    kh: &mut crate::keyholder::Keyholder,
    p: &ItemPutParams,
    values: &[(String, Zeroizing<Vec<u8>>)],
) -> Result<(), RpcError> {
    let no =
        |why: &str| Err(rpc(Code::Refused, why.to_owned()).fix("make that change in your editor"));
    if p.create || p.item_type.is_some() || p.env.is_some() {
        return no("the popup only changes fields an item already has");
    }
    let (vault, item, field) = crate::vault::split_path(&p.path)?;
    if field.is_some() {
        return Err(rpc(
            Code::Invalid,
            "give the item (vault/item); fields go in the values",
        ));
    }
    let Some(info) = kh.item_info(&vault, &item)? else {
        return Err(rpc(Code::NotFound, format!("no item `{}`", p.path)));
    };
    if info.flagged {
        return no("this item was changed outside Skeletal");
    }
    let has = |name: &str, sealed: bool| {
        info.fields
            .iter()
            .any(|f| f.name == name && f.sealed == sealed)
    };
    if !p.plain.keys().all(|n| has(n, false)) || !values.iter().all(|(n, _)| has(n, true)) {
        return no("the popup only changes fields an item already has");
    }
    Ok(())
}

/// What each class may call (SPEC-003 section 3; M1 subset).
pub fn allowed(class: Class, root: bool, method: &str) -> bool {
    if root {
        // V7: root only ever unlocks.
        return matches!(method, "hello" | "unlock.password");
    }
    match class {
        Class::Terminal => true,
        // I1: agents get `run` only (run.prepare lands with `skel run`).
        Class::Agent => matches!(method, "hello" | "status" | "run.prepare"),
        // The panel applet: state and the Lock button, never values.
        Class::Helper => matches!(method, "hello" | "status" | "lock" | "applet.state"),
        // V3: the language server gets metadata only.
        Class::Lsp => matches!(
            method,
            "hello"
                | "status"
                | "doc.meta"
                | "doc.seal"
                | "doc.saved"
                | "doc.accept"
                | "doc.rename"
        ),
        // The search popup: lists, copies and shows (gestures decide
        // which ask), and saves one item's existing fields (M3 Q1, D38).
        Class::Popup => matches!(
            method,
            "hello" | "status" | "vault.list" | "item.list" | "item.get" | "item.put"
        ),
        // A-Q1 asks once per program; until prompts exist, refuse.
        Class::Other => matches!(method, "hello" | "status"),
    }
}

impl Server {
    pub fn serve(&self, listener: UnixListener) -> std::io::Result<()> {
        for stream in listener.incoming() {
            let stream = match stream {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("skeletald: accept failed: {e}");
                    continue;
                }
            };
            let Some(slot) = Slot::take(&OPEN, MAX_CONNECTIONS) else {
                turn_away(stream, "skeletald has too many connections open");
                continue;
            };
            let me = self.clone();
            std::thread::spawn(move || {
                let _slot = slot;
                me.connection(stream);
            });
        }
        Ok(())
    }

    pub fn connection(&self, stream: UnixStream) {
        #[allow(unused_mut)]
        let mut peer = match peer::inspect(&stream, &self.skel_exe, &self.helpers) {
            Ok(p) => p,
            Err(_) => return,
        };
        #[cfg(test)]
        if let Some(c) = self.force_class {
            peer.class = c;
        }
        // Same user only; root only for unlock (V7).
        if peer.uid != self.uid && peer.uid != 0 {
            return;
        }
        let _not_terminal = if peer.class == Class::Terminal {
            None
        } else {
            match Slot::take(&OPEN_NOT_TERMINAL, MAX_NOT_TERMINAL) {
                Some(s) => Some(s),
                None => {
                    turn_away(stream, "too many connections from programs other than skel");
                    return;
                }
            }
        };
        let _ = stream.set_read_timeout(Some(BEFORE_HELLO));
        let timeouts = stream.try_clone().ok();
        let mut conn = Conn::new(stream);
        let mut said_hello = false;
        loop {
            let body = match conn.recv() {
                Ok(Some(b)) => b,
                _ => return,
            };
            let req: Request = match serde_json::from_slice(&body) {
                Ok(r) => r,
                Err(e) => {
                    let resp =
                        Response::err(0, RpcError::new(Code::Parse, format!("bad request: {e}")));
                    let _ = send(&mut conn, &resp, vec![]);
                    return;
                }
            };
            let fds = match conn.take_fds(usize::from(req.fds)) {
                Ok(f) => f,
                Err(_) => return,
            };
            conn.clear_fds();
            let mut note = Note::from_params(&req.params);
            let (mut resp, mut out) = if !said_hello && req.method != "hello" {
                (
                    Response::err(req.id, rpc(Code::NoHello, "say hello first")),
                    vec![],
                )
            } else if !allowed(peer.class, peer.uid == 0 && self.uid != 0, &req.method) {
                let e = if peer.class == Class::Agent {
                    rpc(Code::Refused, format!("agents can't call {}", req.method))
                        .fix("agents get values only through `skel run`")
                } else {
                    rpc(
                        Code::Refused,
                        format!("{} isn't allowed for this program", req.method),
                    )
                    .fix("use the `skel` command")
                };
                (Response::err(req.id, e), vec![])
            } else {
                // Don't start anything the log can't record (KH-8).
                let r = match self
                    .audit_ready(&req.method)
                    .and_then(|()| self.dispatch(&peer, &req, fds, &mut note))
                {
                    Ok((resp, out)) => (resp, out),
                    Err(e) => (Response::err(req.id, e), vec![]),
                };
                // A drop asked for while this request ran (an unlock, say)
                // happens now, before anything else can use the keys.
                if self.drop_pending.load(std::sync::atomic::Ordering::SeqCst) {
                    let mut kh = self.keyholder.lock().unwrap_or_else(|e| e.into_inner());
                    if crate::session::apply_pending(&mut *kh, &self.drop_pending) {
                        eprintln!("skeletald: locked (after a request that was running)");
                    }
                }
                r
            };
            if req.method == "hello" && resp.error.is_none() && !said_hello {
                said_hello = true;
                if let Some(s) = &timeouts {
                    let _ = s.set_read_timeout(Some(IDLE));
                }
            }
            if let Err(e) = self.record(&peer, &req.method, resp.error.as_ref(), note) {
                // Too late to undo a change, but never too late to keep a
                // value back.
                eprintln!("skeletald: couldn't write the audit log: {e}");
                // Fail closed: nothing that carries a value leaves unlogged.
                if !out.is_empty() {
                    out.clear();
                    resp = Response::err(
                        req.id,
                        rpc(
                            Code::Internal,
                            "couldn't write the audit log, so nothing was handed out",
                        )
                        .fix("check the disk isn't full, then try again"),
                    );
                }
            }
            if send(&mut conn, &resp, out).is_err() {
                return;
            }
        }
    }

    fn dispatch(
        &self,
        peer: &Peer,
        req: &Request,
        fds: Vec<OwnedFd>,
        note: &mut Note,
    ) -> Result<(Response, Vec<OwnedFd>), RpcError> {
        let id = req.id;
        let fd_arg = |i: Fd| -> Result<Zeroizing<Vec<u8>>, RpcError> {
            let fd = fds
                .get(usize::from(i))
                .ok_or_else(|| rpc(Code::Invalid, "a value was promised by fd but not sent"))?;
            secret::from_fd(fd)
                .map_err(|e| rpc(Code::Invalid, format!("couldn't read the value: {e}")))
        };
        // The caller's folder, read from /proc, not taken from the client.
        let cwd = || {
            crate::rules::caller_cwd(peer.pid)
                .ok_or_else(|| rpc(Code::Internal, "can't see the caller's folder"))
        };
        // V1: a gesture first, with no lock held while the prompt is up.
        let mut approved_grants = None;
        let mut approved_rules = None;
        // Ask mode: the folder and command the OK was given for.
        let mut asked_in = None;
        if let crate::gesture::Need::Ask {
            show,
            remember,
            grants,
            agent,
            rules,
        } = crate::gesture::need(&self.keyholder, peer, req, &self.skel_exe)?
        {
            let choice = crate::gesture::ask(&*self.prompter, *show)?;
            approved_grants = grants;
            approved_rules = rules;
            if let Some(ok) = agent {
                let mut kh = self.keyholder.lock().unwrap_or_else(|e| e.into_inner());
                if choice == "hour" {
                    kh.remember_hour(&ok.dir, ok.command);
                }
                if let Some((argv, names)) = &ok.mcp {
                    kh.remember_mcp(&ok.dir, argv, names)?;
                }
                if let Some((session, vaults)) = &ok.sensitive {
                    kh.remember_sensitive(*session, vaults);
                }
                asked_in = Some((ok.dir, ok.command));
            }
            match (remember, choice.as_str()) {
                (Some(crate::gesture::Remember::UntilLocked(piped)), "lock") => {
                    let mut kh = self.keyholder.lock().unwrap_or_else(|e| e.into_inner());
                    kh.remember_piped(piped);
                }
                (Some(crate::gesture::Remember::Always(program, path)), "always") => {
                    // The file may have changed while the prompt was up:
                    // keep the rule only for what's there now. Either
                    // way you said yes to this get, so a rule that can't
                    // be kept only means the next one asks again.
                    if peer.program().as_ref() == Some(&program) {
                        let mut kh = self.keyholder.lock().unwrap_or_else(|e| e.into_inner());
                        if let Err(e) = kh.remember_program(&program, &path) {
                            eprintln!("skeletald: \"Always\" not kept: {}", e.message);
                        }
                    } else {
                        eprintln!("skeletald: \"Always\" not kept: the program changed");
                    }
                }
                _ => {}
            }
        }
        // It asks with no lock held, so it takes the lock itself.
        if req.method == DocSeal::NAME {
            return self.doc_seal(peer, req);
        }
        if req.method == DocAccept::NAME {
            return self.doc_accept(peer, req);
        }
        if req.method == DocRename::NAME {
            return self.doc_rename(peer, req);
        }
        let mut kh = self.keyholder.lock().unwrap_or_else(|e| e.into_inner());
        crate::session::apply_pending(&mut *kh, &self.drop_pending);
        match req.method.as_str() {
            Hello::NAME => {
                let p: HelloParams = req.params()?;
                if p.api != skel_proto::API {
                    return Err(rpc(
                        Code::Version,
                        format!(
                            "skel speaks API {}, skeletald speaks {}",
                            p.api,
                            skel_proto::API
                        ),
                    )
                    .fix("update skel and skeletald to the same version"));
                }
                let session = skel_core::ids::base32(&rand16()?);
                ok(
                    id,
                    &HelloResult {
                        service_version: env!("CARGO_PKG_VERSION").into(),
                        api: skel_proto::API,
                        caller_class: class_of(peer.class),
                        session_id: session,
                        features: vec![],
                    },
                )
            }
            Status::NAME => {
                let _: Empty = req.params()?;
                let locked = kh.is_locked();
                let vaults = if locked { vec![] } else { kh.vaults()? };
                ok(
                    id,
                    &StatusResult {
                        initialised: kh.initialised(),
                        locked,
                        device: kh.device(),
                        chip: kh.initialised().then(|| "software".to_owned()),
                        vaults,
                        caller_class: class_of(peer.class),
                    },
                )
            }
            Init::NAME => {
                let p: InitParams = req.params()?;
                let pw = fd_arg(p.password)?;
                let (vault_id, device_id, words) = kh.init(&p.vault, &pw)?;
                let fd = secret::to_fd(words.as_bytes())
                    .map_err(|e| rpc(Code::Internal, e.to_string()))?;
                let r = InitResult {
                    vault_id,
                    device_id,
                    recovery: 0,
                };
                Ok((Response::ok(id, &r, 1), vec![fd]))
            }
            Lock::NAME => {
                let _: Empty = req.params()?;
                kh.lock();
                ok(id, &Empty {})
            }
            UnlockPassword::NAME => {
                let p: UnlockPasswordParams = req.params()?;
                let pw = fd_arg(p.password)?;
                kh.unlock_password(&pw)?;
                ok(id, &Empty {})
            }
            VaultList::NAME => {
                let _: Empty = req.params()?;
                ok(id, &kh.vaults()?)
            }
            ItemMove::NAME => {
                let p: ItemMoveParams = req.params()?;
                ok(id, &kh.move_item(&p.path, &p.to)?)
            }
            DocSaved::NAME => {
                let p: DocSavedParams = req.params()?;
                ok(id, &kh.doc_saved(&p.vault)?)
            }
            DocMetaGet::NAME => {
                let p: DocMetaParams = req.params()?;
                ok(id, &kh.doc_meta(&p.vault)?)
            }
            ItemList::NAME => {
                let p: ItemListParams = req.params()?;
                ok(id, &kh.list(&p)?)
            }
            ItemGet::NAME => {
                let p: ItemGetParams = req.params()?;
                let v = kh.get(&p.path)?;
                let fd = secret::to_fd(&v).map_err(|e| rpc(Code::Internal, e.to_string()))?;
                Ok((Response::ok(id, &ValueResult { value: 0 }, 1), vec![fd]))
            }
            ItemPut::NAME => {
                let p: ItemPutParams = req.params()?;
                let values = match p.values {
                    None => vec![],
                    Some(i) => secret::decode_pairs(&fd_arg(i)?)
                        .ok_or_else(|| rpc(Code::Invalid, "values aren't `field=value` pairs"))?,
                };
                // `kh` stays locked from this check to the write, so
                // nothing changes the item in between.
                if peer.class == Class::Popup {
                    popup_put_ok(&mut kh, &p, &values)?;
                }
                ok(
                    id,
                    &WriteResult {
                        version: kh.put(&p, values)?,
                    },
                )
            }
            ItemGenerate::NAME => {
                let p: ItemGenerateParams = req.params()?;
                ok(
                    id,
                    &WriteResult {
                        version: kh.generate(&p)?,
                    },
                )
            }
            ItemHistory::NAME => {
                let p: PathParams = req.params()?;
                ok(id, &kh.history(&p.path)?)
            }
            ItemRestore::NAME => {
                let p: ItemRestoreParams = req.params()?;
                ok(
                    id,
                    &WriteResult {
                        version: kh.restore(&p.path, p.version)?,
                    },
                )
            }
            ItemDelete::NAME => {
                let p: PathParams = req.params()?;
                kh.delete(&p.path)?;
                ok(id, &Empty {})
            }
            ItemPurge::NAME => {
                let p: PathParams = req.params()?;
                ok(id, &kh.purge(&p.path)?)
            }
            BackupList::NAME => {
                let p: PathParams = req.params()?;
                ok(id, &kh.backup_list(&p.path)?)
            }
            BackupRestore::NAME => {
                let p: BackupRestoreParams = req.params()?;
                ok(
                    id,
                    &WriteResult {
                        version: kh.backup_restore(&p.vault, &p.day)?,
                    },
                )
            }
            RunPrepare::NAME => {
                let p: RunPrepareParams = req.params()?;
                let refs: Vec<(String, String)> =
                    p.refs.into_iter().map(|r| (r.name, r.path)).collect();
                for (n, _) in &refs {
                    if !skel_core::format::is_env_name(n) {
                        return Err(rpc(Code::Invalid, format!("`{n}` isn't a variable name")));
                    }
                }
                let dir = cwd()?;
                note.target = Some(dir.display().to_string());
                note.command = skel_core::audit::short_command(&p.argv);
                // An OK counts only for the folder it was given in, and
                // the command and names it showed.
                let asked_for = asked_in.filter(|(d, _)| *d == dir).map(|(_, c)| c);
                let (r, values) = kh.run_prepare_asked(
                    &dir,
                    peer.class,
                    &refs,
                    &p.argv,
                    asked_for,
                    peer.session,
                    peer.mcp,
                )?;
                match values {
                    Some(v) => {
                        note.names = secret_names(&v);
                        let fd =
                            secret::to_fd(&v).map_err(|e| rpc(Code::Internal, e.to_string()))?;
                        Ok((Response::ok(id, &r, 1), vec![fd]))
                    }
                    None => ok(id, &r),
                }
            }
            RulesAllow::NAME => {
                let p: RulesAllowParams = req.params()?;
                let dir = crate::gesture::allow_folder(p.folder.as_deref(), cwd)?;
                note.target = Some(dir.display().to_string());
                if p.names.len() > MAX_NAMES {
                    return Err(rpc(Code::Invalid, "too many names at once"));
                }
                if let Some(bad) = p.names.iter().find(|n| !skel_core::format::is_env_name(n)) {
                    return Err(rpc(
                        Code::Invalid,
                        format!("`{}` isn't a variable name", printable(bad)),
                    ));
                }
                note.names = p.names.clone();
                match approved_grants {
                    // What the prompt showed, not a second lookup.
                    Some(g) => kh.apply_allow(&dir, g)?,
                    None => kh.rules_allow(&dir, &p.names, p.vault.as_deref())?,
                }
                ok(id, &Empty {})
            }
            EnvResolve::NAME => {
                let p: EnvResolveParams = req.params()?;
                let dir = cwd()?;
                note.target = Some(dir.display().to_string());
                let (r, values) = kh.env_resolve(&dir, &p.have)?;
                // A prompt where nothing changed isn't worth a log line.
                note.quiet = r.digest == p.have;
                match values {
                    Some(v) => {
                        note.names = secret_names(&v);
                        let fd =
                            secret::to_fd(&v).map_err(|e| rpc(Code::Internal, e.to_string()))?;
                        Ok((Response::ok(id, &r, 1), vec![fd]))
                    }
                    None => ok(id, &r),
                }
            }
            HookAllow::NAME => {
                let _: Empty = req.params()?;
                let dir = cwd()?;
                note.target = Some(dir.display().to_string());
                // Exactly what the prompt showed.
                let grants = approved_grants.ok_or_else(|| rpc(Code::Refused, "not approved"))?;
                let names: Vec<String> = grants.iter().map(|g| g.env.clone()).collect();
                note.names = names.clone();
                kh.hook_allow_apply(&dir, grants)?;
                ok(id, &HookAllowResult { names })
            }
            HookDeny::NAME => {
                let _: Empty = req.params()?;
                let dir = cwd()?;
                note.target = Some(dir.display().to_string());
                kh.hook_deny(&dir)?;
                ok(id, &Empty {})
            }
            RulesMode::NAME => {
                let p: RulesModeParams = req.params()?;
                if p.default {
                    kh.set_mode(None, &p.mode)?;
                } else {
                    let dir = cwd()?;
                    note.target = Some(dir.display().to_string());
                    kh.set_mode(Some(&dir), &p.mode)?;
                }
                ok(id, &Empty {})
            }
            VaultSensitive::NAME => {
                let p: VaultSensitiveParams = req.params()?;
                note.target = Some(p.vault.clone());
                kh.set_sensitive(&p.vault, p.on)?;
                ok(id, &Empty {})
            }
            RulesAccept::NAME => {
                // Exactly the rules whose changes the prompt showed. The
                // file is rewritten to match, so a later edit is dropped.
                let file = approved_rules.ok_or_else(|| rpc(Code::Refused, "not approved"))?;
                kh.rules_accept(&file)?;
                ok(id, &Empty {})
            }
            RulesDiscard::NAME => {
                kh.rules_discard()?;
                ok(id, &Empty {})
            }
            WantList::NAME => {
                let _: Empty = req.params()?;
                ok(id, &kh.want_list(&cwd()?)?)
            }
            WantRevoke::NAME => {
                let p: WantRevokeParams = req.params()?;
                if p.names.is_empty() || p.names.len() > MAX_NAMES {
                    return Err(rpc(Code::Invalid, "name 1 to 64 variables"));
                }
                note.target = Some(p.folder.clone().unwrap_or_else(|| p.repo.clone()));
                note.names = p.names.clone();
                kh.want_revoke(&p.repo, p.folder.as_deref(), &p.names)?;
                ok(id, &Empty {})
            }
            AgentsList::NAME => {
                let p: AgentsListParams = req.params()?;
                drop(kh);
                ok(id, &self.agents_list(&p)?)
            }
            EnvUse::NAME => {
                let p: EnvUseParams = req.params()?;
                note.target = Some(cwd()?.display().to_string());
                ok(id, &kh.env_use(&cwd()?, p.env)?)
            }
            AuditList::NAME => {
                let p: AuditListParams = req.params()?;
                drop(kh);
                ok(id, &self.audit_list(&p)?)
            }
            AppletStateGet::NAME => {
                let _: Empty = req.params()?;
                let (initialised, locked) = (kh.initialised(), kh.is_locked());
                drop(kh);
                ok(id, &self.applet_state(initialised, locked)?)
            }
            other => Err(rpc(Code::Invalid, format!("unknown method `{other}`"))),
        }
    }
}

fn ok<T: serde::Serialize>(id: u64, r: &T) -> Result<(Response, Vec<OwnedFd>), RpcError> {
    Ok((Response::ok(id, r, 0), vec![]))
}

fn rand16() -> Result<[u8; 16], RpcError> {
    let mut b = [0u8; 16];
    skel_core::crypto::fill_random(&mut b).map_err(|e| rpc(Code::Internal, e.to_string()))?;
    Ok(b)
}

fn send(conn: &mut Conn, resp: &Response, fds: Vec<OwnedFd>) -> std::io::Result<()> {
    let body = serde_json::to_vec(resp).map_err(std::io::Error::other)?;
    let borrowed: Vec<_> = fds.iter().map(|f| f.as_fd()).collect();
    conn.send(&body, &borrowed)
}

/// What a call was about, for its audit entry. Never values.
#[derive(Debug, Default)]
pub struct Note {
    target: Option<String>,
    names: Vec<String>,
    command: Option<String>,
    /// Succeeded with nothing worth logging.
    quiet: bool,
}

impl Note {
    /// The item path or vault named in the params, if any. Params never
    /// hold values (those travel as fds), so this reads names only.
    fn from_params(params: &serde_json::Value) -> Note {
        let pick = |k: &str| params.get(k).and_then(|v| v.as_str()).map(printable);
        Note {
            target: pick("path").or_else(|| pick("vault")),
            ..Note::default()
        }
    }
}

/// Keeps a name readable in the log: control characters become `?` and
/// it's cut at 256 bytes.
fn printable(s: &str) -> String {
    let mut out: String = s
        .chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect();
    if out.len() > 256 {
        let mut end = 256;
        while !out.is_char_boundary(end) {
            end -= 1;
        }
        out.truncate(end);
    }
    out
}

/// The variable names in a `NAME=value\0…` buffer, without copying values.
fn secret_names(buf: &[u8]) -> Vec<String> {
    buf.split(|b| *b == 0)
        .filter_map(|kv| {
            let eq = kv.iter().position(|b| *b == b'=')?;
            std::str::from_utf8(&kv[..eq]).ok().map(str::to_owned)
        })
        .collect()
}

/// Most agent rows the applet is sent.
const MAX_APPLET_AGENTS: usize = 20;
/// Rows `skel agents` shows at most.
const MAX_AGENT_ROWS: usize = 200;

/// Most variable names one call may name.
const MAX_NAMES: usize = 64;

/// Failed calls logged per caller kind per minute. Past that they're
/// counted, and one entry sums them up when the minute ends, so a loop of
/// refused calls (from one process or many) can't flood the log and push
/// older entries out. Terminals get a much larger budget, so a person
/// mistyping a passphrase is always logged but a looping script isn't.
const REFUSALS_PER_MINUTE: u32 = 30;
const TERMINAL_REFUSALS_PER_MINUTE: u32 = 600;
const REFUSAL_WINDOW: std::time::Duration = std::time::Duration::from_secs(60);

/// Who a budget belongs to: user and caller kind.
type Caller = (u32, &'static str);

/// Per-caller failure counts: window start, logged, held back.
#[derive(Debug, Default)]
pub struct Refusals(Mutex<std::collections::HashMap<Caller, (std::time::Instant, u32, u32)>>);

impl Refusals {
    /// Whether to log this failure (false: it's counted instead).
    fn admit(&self, who: Caller, now: std::time::Instant) -> bool {
        let budget = if who.1 == CallerClass::Terminal.as_str() {
            TERMINAL_REFUSALS_PER_MINUTE
        } else {
            REFUSALS_PER_MINUTE
        };
        let mut m = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let e = m.entry(who).or_insert((now, 0, 0));
        if now.duration_since(e.0) >= REFUSAL_WINDOW {
            // `due` writes the count before this runs.
            *e = (now, 0, 0);
        }
        if e.1 < budget {
            e.1 += 1;
            true
        } else {
            e.2 += 1;
            false
        }
    }

    /// Callers whose minute has ended with failures held back, and how
    /// many; their windows close.
    fn due(&self, now: std::time::Instant) -> Vec<(Caller, u32)> {
        let mut m = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let mut out = Vec::new();
        m.retain(|who, (start, _, held)| {
            if now.duration_since(*start) < REFUSAL_WINDOW {
                return true;
            }
            if *held > 0 {
                out.push((*who, *held));
            }
            false
        });
        out
    }

    /// Puts back counts that couldn't be written, to try again later.
    fn restore(&self, who: Caller, held: u32, now: std::time::Instant) {
        let mut m = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let e = m.entry(who).or_insert((now, 0, 0));
        e.2 = e.2.saturating_add(held);
    }
}

/// Writes one entry for each caller whose minute ended with failures held
/// back. Called on every logged call, and once a minute from a timer so a
/// count is written even when nothing else happens.
pub fn flush_refusals(audit: &AuditLog, refusals: &Refusals) -> std::io::Result<()> {
    let now = std::time::Instant::now();
    let mut due = refusals.due(now).into_iter();
    while let Some(((uid, class), held)) = due.next() {
        let r = audit.record(skel_core::audit::Entry {
            time: crate::keyholder::now(),
            class: class.to_owned(),
            method: "refusals".into(),
            target: Some(format!("uid {uid}")),
            command: Some(format!("{held} more failed calls not logged")),
            outcome: "SKEL-E320".into(),
            ..skel_core::audit::Entry::default()
        });
        if let Err(e) = r {
            refusals.restore((uid, class), held, now);
            for (who, held) in due {
                refusals.restore(who, held, now);
            }
            return Err(e);
        }
    }
    Ok(())
}

/// Who an agent's entry ran under; older entries only have skel's exe.
fn agent_name(e: &skel_core::audit::Entry) -> String {
    match &e.agent {
        Some(a) => a.clone(),
        None => e.exe.rsplit('/').next().unwrap_or(&e.exe).to_owned(),
    }
}

/// Allowed calls not written to the audit log (refusals always are).
/// `doc.meta` runs on every open and save in an editor and gives names
/// and ages only: a deliberate exception, written into SPEC-003's Audit
/// section for Oz to confirm.
fn quiet(method: &str) -> bool {
    matches!(method, "hello" | "status" | "doc.meta")
}

impl Server {
    /// Rename from the editor: check, ask with no lock held, then rename.
    /// Cancelled: no vaults changed.
    fn doc_rename(&self, peer: &Peer, req: &Request) -> Result<(Response, Vec<OwnedFd>), RpcError> {
        let id = req.id;
        {
            let mut kh = self.keyholder.lock().unwrap_or_else(|e| e.into_inner());
            crate::session::apply_pending(&mut *kh, &self.drop_pending);
        }
        let p: DocRenameParams = req.params()?;
        let (vault, refs) = {
            let mut kh = self.keyholder.lock().unwrap_or_else(|e| e.into_inner());
            kh.rename_check(&p.vault, &p.item, &p.to)?
        };
        let from = format!("{vault}/{}", p.item);
        let show =
            crate::gesture::rename_show(peer, &from, &format!("{vault}/{}", p.to), refs.clone());
        if !crate::gesture::ask_yes(&*self.prompter, show, "rename")? {
            return ok(id, &MoveResult { vaults: Vec::new() });
        }
        // Only what was shown: refs added or gone while the prompt was
        // open mean another look.
        let mut kh = self.keyholder.lock().unwrap_or_else(|e| e.into_inner());
        if kh.rename_check(&p.vault, &p.item, &p.to)?.1 != refs {
            return Err(rpc(
                Code::Conflict,
                format!("the refs to {from} changed while you were asked"),
            )
            .fix("rename it again"));
        }
        ok(id, &kh.rename(&p.vault, &p.item, &p.to)?)
    }

    /// "Accept these changes": check, ask with no lock held, then accept
    /// only if the file is still what was shown.
    fn doc_accept(&self, peer: &Peer, req: &Request) -> Result<(Response, Vec<OwnedFd>), RpcError> {
        let id = req.id;
        {
            let mut kh = self.keyholder.lock().unwrap_or_else(|e| e.into_inner());
            crate::session::apply_pending(&mut *kh, &self.drop_pending);
        }
        let p: DocAcceptParams = req.params()?;
        let (vault, changes, shown) = {
            let mut kh = self.keyholder.lock().unwrap_or_else(|e| e.into_inner());
            kh.doc_accept_check(&p)?
        };
        let Some(changes) = changes else {
            return ok(id, &DocAcceptResult { accepted: true });
        };
        let path = format!("{vault}/{}", p.item);
        if !crate::gesture::ask_yes(
            &*self.prompter,
            crate::gesture::accept_item_show(peer, &path, changes),
            "accept",
        )? {
            return ok(id, &DocAcceptResult { accepted: false });
        }
        let mut kh = self.keyholder.lock().unwrap_or_else(|e| e.into_inner());
        kh.doc_accept(&p, &shown)?;
        ok(id, &DocAcceptResult { accepted: true })
    }

    /// `doc.seal`: check, ask (the hidden entry, or the replace OK) with no
    /// lock held, then seal.
    fn doc_seal(&self, peer: &Peer, req: &Request) -> Result<(Response, Vec<OwnedFd>), RpcError> {
        let id = req.id;
        {
            let mut kh = self.keyholder.lock().unwrap_or_else(|e| e.into_inner());
            crate::session::apply_pending(&mut *kh, &self.drop_pending);
        }
        let p: DocSealParams = req.params()?;
        // Check first, then ask with no lock held, then seal.
        let (vault, has_value, recipe) = {
            let mut kh = self.keyholder.lock().unwrap_or_else(|e| e.into_inner());
            kh.doc_seal_check(&p)?
        };
        let path = format!("{vault}/{}#{}", p.item, p.field);
        let cancelled = || ok(id, &DocSealResult { sealed: None });
        let value = match p.how {
            SealHow::Set => {
                let show = crate::gesture::entry_show(peer, &path, has_value);
                match crate::gesture::ask_value(&*self.prompter, show)? {
                    Some(v) => v,
                    None => return cancelled(),
                }
            }
            SealHow::Generate => {
                if has_value
                    && !crate::gesture::ask_yes(
                        &*self.prompter,
                        crate::gesture::replace_show(peer, &path),
                        "replace",
                    )?
                {
                    return cancelled();
                }
                let r = recipe.unwrap_or_default();
                let v = skel_core::generate::generate(&r)
                    .map_err(|e| rpc(Code::Invalid, e.to_string()))?;
                Zeroizing::new(v.as_bytes().to_vec())
            }
        };
        let mut kh = self.keyholder.lock().unwrap_or_else(|e| e.into_inner());
        ok(
            id,
            &DocSealResult {
                sealed: Some(kh.doc_seal(&p, &value, has_value)?),
            },
        )
    }

    /// Writes the call's audit entry, plus one line on stderr for the
    /// journal. Who, what, allowed or refused; never values (T7, X-5).
    fn record(
        &self,
        peer: &Peer,
        method: &str,
        err: Option<&RpcError>,
        note: Note,
    ) -> std::io::Result<()> {
        let outcome = err.map_or("ok", |e| e.data.skel.as_str());
        let class = class_of(peer.class).as_str();
        // The shell hook asks at every prompt: routine successes stay out
        // of the journal as well as the log.
        if err.is_none() && (quiet(method) || note.quiet) {
            return Ok(());
        }
        eprintln!(
            "skeletald: {class} pid={} exe={} {method} {outcome}",
            peer.pid, peer.exe
        );
        flush_refusals(&self.audit, &self.refusals)?;
        if err.is_some()
            && !self
                .refusals
                .admit((peer.uid, class), std::time::Instant::now())
        {
            return Ok(());
        }
        self.audit
            .record(skel_core::audit::Entry {
                seq: 0,
                time: crate::keyholder::now(),
                class: class.to_owned(),
                pid: peer.pid,
                exe: peer.exe.clone(),
                method: printable(method),
                target: note.target,
                names: note.names,
                command: note.command,
                outcome: outcome.to_owned(),
                agent: (peer.class == Class::Agent)
                    .then(|| peer.agent.clone())
                    .flatten(),
            })
            .map(|_| ())
    }

    /// Refuses up front when the audit log can't be written, so a change
    /// isn't made unlogged. Routine reads skip the check.
    fn audit_ready(&self, method: &str) -> Result<(), RpcError> {
        // Reading the log changes nothing, and is how you'd find out why
        // it can't be written.
        if quiet(method) || method == "audit.list" {
            return Ok(());
        }
        self.audit.writable().map_err(|e| {
            rpc(
                Code::Internal,
                format!("can't write the audit log ({e}), so nothing was done"),
            )
            .fix("check ~/.skeletal/state can be written, then try again")
        })
    }

    /// Agent activity in the last 24 hours, read from the audit log.
    fn applet_state(&self, initialised: bool, locked: bool) -> Result<AppletState, RpcError> {
        let r = self
            .audit
            .read()
            .map_err(|e| rpc(Code::Internal, format!("couldn't read the audit log: {e}")))?;
        let since = crate::keyholder::now() - 24 * 60 * 60;
        // One row per (program, folder): a map, so a flood of folders
        // costs one pass, not one scan per entry.
        let mut rows: std::collections::HashMap<(String, String), AgentActivity> =
            std::collections::HashMap::new();
        let mut runs_today = 0u32;
        for e in r.entries.iter().map(|l| &l.entry) {
            if e.time < since
                || e.class != "agent"
                || e.method != "run.prepare"
                || e.outcome != "ok"
            {
                continue;
            }
            runs_today = runs_today.saturating_add(1);
            let agent = agent_name(e);
            let folder = e.target.clone().unwrap_or_default();
            let a = rows
                .entry((agent.clone(), folder.clone()))
                .or_insert(AgentActivity {
                    agent,
                    folder,
                    runs: 0,
                    last: e.time,
                });
            a.runs = a.runs.saturating_add(1);
            a.last = a.last.max(e.time);
        }
        let mut agents: Vec<AgentActivity> = rows.into_values().collect();
        agents.sort_by(|a, b| b.last.cmp(&a.last).then_with(|| a.folder.cmp(&b.folder)));
        agents.truncate(MAX_APPLET_AGENTS);
        Ok(AppletState {
            initialised,
            locked,
            agents,
            runs_today,
            log_broken: r.broken_at.is_some(),
        })
    }

    /// Each agent program and folder since `p.since` (24 hours without
    /// it), from the audit log, with the mode in force there now.
    fn agents_list(&self, p: &AgentsListParams) -> Result<Vec<AgentRow>, RpcError> {
        let r = self
            .audit
            .read()
            .map_err(|e| rpc(Code::Internal, format!("couldn't read the audit log: {e}")))?;
        let since = p
            .since
            .unwrap_or_else(|| crate::keyholder::now() - 24 * 60 * 60);
        let mut rows: std::collections::HashMap<
            (String, String),
            (AgentRow, std::collections::BTreeSet<String>),
        > = std::collections::HashMap::new();
        for e in r.entries.iter().map(|l| &l.entry) {
            if e.time < since || e.class != "agent" || e.method != "run.prepare" {
                continue;
            }
            let agent = agent_name(e);
            let folder = e.target.clone().unwrap_or_default();
            let (row, names) = rows
                .entry((agent.clone(), folder.clone()))
                .or_insert_with(|| {
                    (
                        AgentRow {
                            agent,
                            folder,
                            repo: None,
                            mode: None,
                            runs: 0,
                            refused: 0,
                            values: Vec::new(),
                            last: e.time,
                        },
                        std::collections::BTreeSet::new(),
                    )
                });
            if e.outcome == "ok" {
                row.runs = row.runs.saturating_add(1);
                if names.len() < MAX_NAMES {
                    names.extend(e.names.iter().cloned());
                }
            } else if [Code::Refused.id(), Code::NeedsApproval.id()].contains(&e.outcome.as_str()) {
                // Policy said no. Locked, invalid and internal errors
                // aren't refusals.
                row.refused = row.refused.saturating_add(1);
            }
            row.last = row.last.max(e.time);
        }
        let mut out: Vec<AgentRow> = rows
            .into_values()
            .map(|(mut row, names)| {
                row.values = names.into_iter().take(MAX_NAMES).collect();
                row
            })
            .collect();
        out.sort_by(|a, b| b.last.cmp(&a.last).then_with(|| a.folder.cmp(&b.folder)));
        out.truncate(MAX_AGENT_ROWS);
        let folders: Vec<&std::path::Path> = out
            .iter()
            .map(|r| std::path::Path::new(&r.folder))
            .collect();
        let modes = self
            .keyholder
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .modes_at(&folders);
        for (row, m) in out.iter_mut().zip(modes) {
            if let Some((repo, mode)) = m {
                row.repo = Some(repo);
                row.mode = Some(mode.as_str().to_owned());
            }
        }
        Ok(out)
    }

    fn audit_list(&self, p: &AuditListParams) -> Result<AuditListResult, RpcError> {
        let r = self
            .audit
            .read()
            .map_err(|e| rpc(Code::Internal, format!("couldn't read the audit log: {e}")))?;
        let mut entries: Vec<AuditEntry> = r
            .entries
            .into_iter()
            .map(|l| l.entry)
            .filter(|e| p.since.is_none_or(|t| e.time >= t))
            .filter(|e| match (&p.target, &e.target) {
                (None, _) => true,
                (Some(want), Some(t)) => t.starts_with(want.as_str()),
                (Some(_), None) => false,
            })
            .map(|e| AuditEntry {
                seq: e.seq,
                time: e.time,
                class: e.class,
                pid: e.pid,
                exe: e.exe,
                method: e.method,
                target: e.target,
                names: e.names,
                command: e.command,
                outcome: e.outcome,
                agent: e.agent,
            })
            .collect();
        if let Some(n) = p.limit {
            let n = n as usize;
            if entries.len() > n {
                entries.drain(..entries.len() - n);
            }
        }
        Ok(AuditListResult {
            entries,
            broken_at: r.broken_at,
        })
    }
}

#[cfg(test)]
mod refusal_tests {
    use super::*;
    use std::time::{Duration, Instant};

    #[test]
    fn a_budget_is_per_caller_kind_and_sums_up_when_the_minute_ends() {
        let r = Refusals::default();
        let t0 = Instant::now();
        let agent = (1000, "agent");
        let logged = (0..40).filter(|_| r.admit(agent, t0)).count();
        assert_eq!(logged, REFUSALS_PER_MINUTE as usize);
        // Another kind of caller has its own budget.
        assert!(r.admit((1000, "other"), t0));
        // Nothing is due until the minute ends.
        assert!(r.due(t0 + Duration::from_secs(30)).is_empty());
        let later = t0 + REFUSAL_WINDOW;
        assert_eq!(r.due(later), vec![(agent, 10)]);
        // The window starts afresh, and nothing is summed twice.
        assert!(r.admit(agent, later));
        assert!(r.due(later).is_empty());
    }

    #[test]
    fn terminals_get_a_larger_budget() {
        let r = Refusals::default();
        let t0 = Instant::now();
        let logged = (0..1000)
            .filter(|_| r.admit((1000, "terminal"), t0))
            .count();
        assert_eq!(logged, TERMINAL_REFUSALS_PER_MINUTE as usize);
    }

    #[test]
    fn a_count_that_couldnt_be_written_is_kept() {
        let r = Refusals::default();
        let t0 = Instant::now();
        let agent = (1000, "agent");
        for _ in 0..35 {
            r.admit(agent, t0);
        }
        let later = t0 + REFUSAL_WINDOW;
        let due = r.due(later);
        assert_eq!(due, vec![(agent, 5)]);
        r.restore(agent, 5, later);
        assert_eq!(r.due(later + REFUSAL_WINDOW), vec![(agent, 5)]);
    }
}
