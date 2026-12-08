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
    /// Set when logind asked for the keys to go while a request held them
    /// (see [`crate::session::drop_keys`]).
    pub drop_pending: Arc<std::sync::atomic::AtomicBool>,
    /// The installed `skel` binary: callers running it are `terminal`.
    pub skel_exe: String,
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
        Class::Other => CallerClass::Other,
    }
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
        let mut peer = match peer::inspect(&stream, &self.skel_exe) {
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
            let (resp, out) = if !said_hello && req.method != "hello" {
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
                let r = match self.dispatch(&peer, &req, fds) {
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
            audit(&peer, &req.method, resp.error.as_ref());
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
            ItemList::NAME => {
                let p: ItemListParams = req.params()?;
                ok(id, &kh.list(&p)?)
            }
            ItemGet::NAME => {
                let p: PathParams = req.params()?;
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
                let (r, values) = kh.run_prepare(&cwd()?, peer.class, &refs)?;
                match values {
                    Some(v) => {
                        let fd =
                            secret::to_fd(&v).map_err(|e| rpc(Code::Internal, e.to_string()))?;
                        Ok((Response::ok(id, &r, 1), vec![fd]))
                    }
                    None => ok(id, &r),
                }
            }
            RulesAllow::NAME => {
                let p: RulesAllowParams = req.params()?;
                kh.rules_allow(&cwd()?, &p.names, p.vault.as_deref())?;
                ok(id, &Empty {})
            }
            RulesMode::NAME => {
                let p: RulesModeParams = req.params()?;
                kh.rules_mode(&cwd()?, &p.mode)?;
                ok(id, &Empty {})
            }
            EnvUse::NAME => {
                let p: EnvUseParams = req.params()?;
                ok(id, &kh.env_use(&cwd()?, p.env)?)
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

/// One line per call: who, what, allowed or refused. Never values (T7).
fn audit(peer: &Peer, method: &str, err: Option<&RpcError>) {
    let outcome = err.map_or("ok", |e| e.data.skel.as_str());
    eprintln!(
        "skeletald: {} pid={} exe={} {method} {outcome}",
        class_of(peer.class).as_str(),
        peer.pid,
        peer.exe
    );
}
