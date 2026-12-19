//! Skeletal's search popup on COSMIC (UI-3, design P2).
//!
//! Your shortcut runs `skel-popup`. The first run stays in the background;
//! later runs only tell it to open or close (libcosmic's single instance,
//! over D-Bus), so it opens at once and keeps serving a copied value.
//!
//! It opens like COSMIC's own launcher: a layer surface over everything,
//! with the keyboard, a search field on top. Below it, the items on the
//! left and the selected one's fields on the right, at a fixed size.
//!
//! What it may do is skeletald's call, not this program's: skeletald
//! knows it by its installed path, and copies without asking only when
//! COSMIC started it from the shortcut. Not the installed one, it says so
//! and does nothing. Search
//! and the preview's rules live in `skel-pick`, shared with other
//! desktops. The list has no values: Enter asks skeletald for one.
//!
//! Once skeletald has answered, the popup makes itself non-dumpable, so
//! other programs of yours can't trace it (see [`Conns`]).
//!
//! A copied value is served from here, never handed to a clipboard
//! tool: the popup offers it to whoever pastes, marked for clipboard
//! managers to skip, and wipes it after 30 seconds.
//!
//! `skel-popup --item vault/item#field` opens it on that item, with that
//! field picked (#field is optional), as when an editor's sealed value is
//! clicked. Opened that way, or started by anything but the shortcut,
//! every copy asks with Skeletal's prompt: no shortcut press stands
//! behind it. skeletald holds the second case to that itself.
//!
//! Ctrl+E changes the fields shown, in place (J10): plain ones start
//! filled in, sealed ones start empty and stay as they are unless typed
//! over. Enter saves, Esc puts it back. Generate gives a sealed field a
//! new value from its recipe. Anything else about an item is changed in
//! the editor.
//!
//! A sealed field's dots can be shown, after Skeletal's prompt; the value
//! stays until the popup closes or another item is picked.

use std::borrow::Cow;
use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::Duration;

use cosmic::app::{Core, CosmicFlags, Settings, Task};
use cosmic::dbus_activation::Details;
use cosmic::iced::clipboard::mime::AsMimeTypes;
use cosmic::iced::event::wayland::LayerEvent;
use cosmic::iced::keyboard::{self, Key, key::Named};
use cosmic::iced::platform_specific::runtime::wayland::layer_surface::SctkLayerSurfaceSettings;
use cosmic::iced::platform_specific::shell::commands::layer_surface::{
    Anchor, KeyboardInteractivity, destroy_layer_surface,
};
use cosmic::iced::runtime::core::event::{PlatformSpecific, wayland};
use cosmic::iced::runtime::core::window::Id as SurfaceId;
use cosmic::iced::{Alignment, Border, Color, Length, Subscription, event};
use cosmic::surface::action::{LiveSettings, app_layer_shell};
use cosmic::widget::{self, divider, scrollable, text, text_input};
use cosmic::{Element, theme};
use skel_pick::{Action, Hit, Index, Preview, Shown, Special};
use skel_proto::methods::{
    Base, CallerClass, EVERY_VALUE_ASKS, Empty, GetTo, ItemCode, ItemGenerate, ItemGenerateParams,
    ItemGet, ItemGetParams, ItemInfo, ItemList, ItemListParams, ItemPut, ItemPutParams, Status,
    VaultList,
};
use skel_proto::{Client, Code};
use zeroize::Zeroizing;

const ID: &str = "dev.skeletal.Popup";

/// The window's size: fixed, like the design. The list takes the left
/// part; the preview the rest.
const WIDTH: f32 = 720.;
const HEIGHT: f32 = 440.;
const LIST: f32 = 300.;

/// How long a copied value can be pasted.
const CLEAR_AFTER: Duration = Duration::from_secs(30);
/// How long "Copied" shows when the popup came back to copy.
const COPIED_FOR: Duration = Duration::from_millis(900);
/// How long to wait to get the keyboard back after Skeletal's prompt.
const REFOCUS_FOR: Duration = Duration::from_secs(5);

/// What the items came with.
#[derive(Debug, Clone)]
struct Loaded {
    items: Arc<Vec<ItemInfo>>,
    /// Vaults marked sensitive: copying from one asks in Skeletal's
    /// prompt first.
    sensitive: Arc<HashSet<String>>,
}

/// What the popup last heard from skeletald.
#[derive(Debug, Clone, Default)]
enum Seen {
    #[default]
    Loading,
    Items(Loaded),
    Locked,
    NotSetUp,
    /// skeletald doesn't count this program as the popup: started some
    /// other way than the shortcut, or not the installed one.
    NotShortcut,
    Unreachable,
    /// Couldn't go non-dumpable, or something already traces it.
    Unsafe(String),
}

#[derive(Debug, Clone)]
enum Message {
    /// What skeletald said, for the opening it was asked in.
    Seen(u64, Seen),
    Query(String),
    /// Up or Down.
    Move(isize),
    Select(usize),
    /// Enter: copy the selected item's main field.
    Copy,
    /// What skeletald gave for copy number N.
    Got(u64, Result<Offer, Failed>),
    /// Hide, if this is still the same opening.
    HideAfter(u64),
    /// Give up on getting the keyboard back, if still waiting.
    GiveUp(u64),
    /// Esc: stop changing, or close.
    Escape,
    /// Ctrl+E: change the selected item's fields.
    Edit,
    /// Tab while changing.
    Next,
    Typed(usize, Typed),
    /// Show or hide what was typed in a sealed field.
    Peek(usize),
    /// Enter while changing.
    Save,
    Saved(Result<(), Failed>),
    /// Show a sealed field's value, after Skeletal's prompt.
    Reveal(String),
    /// What skeletald gave for show number N.
    Revealed(u64, Result<Offer, Failed>),
    /// Replace the sealed field at this place in the form with a new
    /// value from its recipe.
    Generate(usize),
    /// Copy number N's value was wiped.
    Cleared(u64),
    /// Closed: go, if started by another program and nothing is left.
    Leave,
    Layer(LayerEvent, SurfaceId),
}

/// What was typed in a field. iced hands each keystroke's text over as a
/// `String` and clones messages, so this wipes its copy when dropped and
/// never prints it. The text input keeps the value it's given as well;
/// that copy is iced's and goes when the edit ends.
#[derive(Clone)]
struct Typed(Zeroizing<String>);

impl std::fmt::Debug for Typed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Typed(…)")
    }
}

/// Why a copy didn't happen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Failed {
    Locked,
    Gone,
    /// Refused or not approved.
    No,
    /// Changed elsewhere since it was listed.
    Conflict,
    ReadOnly,
    Unreachable,
}

/// One field being changed.
struct Change {
    name: String,
    sealed: bool,
    /// Plain: what it was. Sealed: empty.
    was: String,
    /// Sealed: its version when listed. A save is refused if it moved.
    version: Option<u32>,
    now: Zeroizing<String>,
    /// Sealed and not shown.
    hidden: bool,
    id: widget::Id,
}

/// The item being changed: its fields as the preview showed them.
struct Editing {
    vault: String,
    item: String,
    fields: Vec<Change>,
    /// Sent and not answered yet.
    saving: bool,
}

/// What a save sends: changed plain fields, typed sealed ones, and what
/// each held when listed.
#[derive(Default)]
struct Changes {
    plain: BTreeMap<String, String>,
    sealed: Vec<(String, Zeroizing<String>)>,
    base: BTreeMap<String, Base>,
}

/// The fields that changed. A sealed field left empty is unchanged:
/// clearing one isn't a thing the popup does.
fn changes(fields: &[Change]) -> Changes {
    let mut c = Changes::default();
    for f in fields {
        if f.sealed {
            if f.now.is_empty() {
                continue;
            }
            c.sealed.push((f.name.clone(), f.now.clone()));
            c.base.insert(f.name.clone(), Base::Sealed(f.version));
        } else if *f.now != f.was {
            c.plain.insert(f.name.clone(), f.now.to_string());
            c.base.insert(f.name.clone(), Base::Plain(f.was.clone()));
        }
    }
    c
}

/// `name=value\0…` for the sealed fields. A value with a NUL in it can't
/// be sent.
fn sealed_pairs(sealed: &[(String, Zeroizing<String>)]) -> Result<Zeroizing<Vec<u8>>, Failed> {
    skel_proto::secret::encode_pairs(sealed.iter().map(|(n, v)| (n.as_str(), v.as_bytes())))
        .ok_or(Failed::No)
}

/// A copied value. Offered to whoever pastes, as text, while it lasts.
#[derive(Clone)]
struct Offer(Arc<Mutex<Zeroizing<Vec<u8>>>>);

impl std::fmt::Debug for Offer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Offer(…)")
    }
}

/// Text types, as COSMIC's own apps offer them.
const TEXT: &[&str] = &[
    "text/plain;charset=utf-8",
    "text/plain",
    "UTF8_STRING",
    "STRING",
    "TEXT",
];
/// Tells clipboard managers not to keep it (KDE's hint, which others
/// read too).
const HINT: &str = "x-kde-passwordManagerHint";

impl Offer {
    fn new(v: Zeroizing<Vec<u8>>) -> Offer {
        Offer(Arc::new(Mutex::new(v)))
    }

    /// Wipes the value. Pasting after this gets nothing; whatever was
    /// copied since stays as it is.
    fn wipe(&self) {
        let mut v = self.0.lock().unwrap_or_else(|e| e.into_inner());
        *v = Zeroizing::new(Vec::new());
    }
}

impl AsMimeTypes for Offer {
    fn available(&self) -> Cow<'static, [String]> {
        let mut all: Vec<String> = TEXT.iter().map(|&t| t.to_owned()).collect();
        all.push(HINT.to_owned());
        Cow::Owned(all)
    }

    fn as_bytes(&self, mime: &str) -> Option<Cow<'static, [u8]>> {
        if mime == HINT {
            return Some(Cow::Borrowed(b"secret"));
        }
        if !TEXT.contains(&mime) {
            return None;
        }
        let v = self.0.lock().unwrap_or_else(|e| e.into_inner());
        // The clipboard writes this copy out and drops it.
        (!v.is_empty()).then(|| Cow::Owned(v.to_vec()))
    }
}

/// What to do with skeletald's answer to a copy.
#[derive(Debug)]
enum Settled {
    /// Not the copy waited for (closed and asked again since): ignored,
    /// and a value in it dropped, which wipes it.
    Stale,
    /// The copy waited for, with nothing to do (not approved in the
    /// prompt).
    Nothing,
    Locked,
    Note(Failed),
    /// The popup is open with the keyboard: copy now.
    Paste(Offer),
    /// The popup closed for the prompt: open again to copy.
    Return(Offer),
}

fn settle(was: &Copying, n: u64, r: Result<Offer, Failed>) -> Settled {
    match (was, r) {
        (Copying::Here(m), Ok(o)) if *m == n => Settled::Paste(o),
        (Copying::Here(m), Err(Failed::Locked)) if *m == n => Settled::Locked,
        (Copying::Here(m), Err(f)) if *m == n => Settled::Note(f),
        (Copying::Away(m), Ok(o)) if *m == n => Settled::Return(o),
        (Copying::Away(m), Err(_)) if *m == n => Settled::Nothing,
        _ => Settled::Stale,
    }
}

/// Where a copy has got to.
#[derive(Debug, Clone, Default)]
enum Copying {
    #[default]
    Idle,
    /// Copy number N asked, with the popup open.
    Here(u64),
    /// Copy number N asked, with the popup closed for Skeletal's prompt.
    Away(u64),
    /// Got it while closed: the popup opens again, since only the window
    /// with the keyboard may set the clipboard.
    Back(Offer),
    /// Copied; "Copied" shows for a moment.
    Done,
}

/// The action a run with `--item` passes to the running popup.
const OPEN_ITEM: &str = "item";

/// Single-instance arguments: the item to open on, if any. A later run
/// passes it to the running popup as the action [`OPEN_ITEM`].
#[derive(Debug, Clone, Default)]
struct Args {
    action: Option<String>,
    item: Option<String>,
}

impl CosmicFlags for Args {
    type SubCommand = String;
    type Args = Vec<String>;

    fn action(&self) -> Option<&String> {
        self.action.as_ref()
    }

    fn args(&self) -> Vec<&str> {
        self.item.iter().map(String::as_str).collect()
    }
}

/// An item another program asked the popup to open on.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Target {
    vault: String,
    item: String,
    field: Option<String>,
}

/// `vault/item` or `vault/item#field`, nothing odd in it.
fn target(arg: &str) -> Option<Target> {
    if arg.len() > 512 || arg.chars().any(char::is_control) {
        return None;
    }
    let (path, field) = match arg.split_once('#') {
        Some((p, f)) => (p, Some(f)),
        None => (arg, None),
    };
    let (vault, item) = path.split_once('/')?;
    let plain = |s: &str| !s.is_empty() && !s.contains(['/', '#']);
    (plain(vault) && plain(item) && field.is_none_or(plain)).then(|| Target {
        vault: vault.to_owned(),
        item: item.to_owned(),
        field: field.map(str::to_owned),
    })
}

/// The command line: nothing, or `--item PATH`.
fn args(argv: &[String]) -> Option<Args> {
    match argv {
        [] => Some(Args::default()),
        [flag, path] if flag == "--item" && target(path).is_some() => Some(Args {
            action: Some(OPEN_ITEM.to_owned()),
            item: Some(path.clone()),
        }),
        _ => None,
    }
}

/// What Enter copies: the field another program picked if there is one,
/// else the item's main field. The field a 2FA code comes from gives the
/// code, never the secret.
fn what_to_copy(picked: Option<String>, primary: Option<Action>) -> Option<(String, bool)> {
    match (picked, primary) {
        (Some(f), Some(Action::CopyCode { field })) if f == field => Some((field, true)),
        (Some(f), _) => Some((f, false)),
        (None, Some(Action::Copy { field })) => Some((field, false)),
        (None, Some(Action::CopyCode { field })) => Some((field, true)),
        (None, None) => None,
    }
}

/// skeletald said every value asks: started by another program, not the
/// shortcut. Set when connecting.
static EVERY_ASKS: AtomicBool = AtomicBool::new(false);

/// How many connections the popup keeps: one for the list and one for a
/// value, so the list still loads while Skeletal's prompt is up.
const CONNS: usize = 2;

/// The popup's connections to skeletald.
///
/// Once it has them, the popup makes itself non-dumpable, so another
/// program of yours can't trace it and take values or keystrokes. After
/// that skeletald can't read which program a new connection comes from,
/// so none is made: when the last one is lost (skeletald restarted), the
/// popup goes once nothing it copied is left, and the shortcut's next
/// press starts a fresh one.
struct Conns {
    /// Where skeletald listens.
    socket: Option<PathBuf>,
    idle: Vec<Client>,
    /// Connections made and not lost, idle or in use.
    live: usize,
    /// Non-dumpable now.
    sealed: bool,
}

impl Conns {
    fn new(socket: Option<PathBuf>) -> Conns {
        Conns {
            socket,
            idle: Vec::new(),
            live: 0,
            sealed: false,
        }
    }

    /// No connection left, and none can be made.
    fn spent(&self) -> bool {
        self.sealed && self.live == 0
    }

    /// One that was taken and lost.
    fn lose(&mut self) {
        self.live = self.live.saturating_sub(1);
    }

    /// Takes an idle connection, or makes one while that's still safe.
    fn take(&mut self) -> Result<Client, Seen> {
        if let Some(c) = self.idle.pop() {
            return Ok(c);
        }
        if self.sealed {
            return Err(Seen::Unreachable);
        }
        let c = connect(self.socket.as_deref())?;
        self.live += 1;
        Ok(c)
    }

    /// Puts a connection back; one more than needed is closed.
    fn keep(&mut self, c: Client) {
        if self.idle.len() < CONNS {
            self.idle.push(c);
        } else {
            self.lose();
        }
    }

    /// Makes the rest of the connections, then goes non-dumpable. Called
    /// once skeletald has said this is the popup.
    fn seal(&mut self, seal: fn() -> std::io::Result<()>) -> Result<(), Sealing> {
        if self.sealed {
            return Ok(());
        }
        while self.live < CONNS {
            let c = connect(self.socket.as_deref()).map_err(|_| Sealing::Lost)?;
            self.live += 1;
            self.idle.push(c);
        }
        seal().map_err(Sealing::Unsafe)?;
        self.sealed = true;
        Ok(())
    }
}

/// Why the popup didn't go non-dumpable.
#[derive(Debug)]
enum Sealing {
    /// A connection couldn't be made: try again next time.
    Lost,
    /// Couldn't, or something already traces it: the popup won't run.
    Unsafe(std::io::Error),
}

/// The connections, and a signal for a call waiting on a busy one.
struct Pool {
    conns: Mutex<Conns>,
    /// One was put back or lost.
    freed: Condvar,
}

/// How long a call waits for a busy connection: about as long as
/// Skeletal's prompt waits for an answer.
const BUSY_FOR: Duration = Duration::from_secs(120);

impl Pool {
    fn new(socket: Option<PathBuf>) -> Shared {
        Arc::new(Pool {
            conns: Mutex::new(Conns::new(socket)),
            freed: Condvar::new(),
        })
    }

    fn lock(&self) -> MutexGuard<'_, Conns> {
        self.conns.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Takes a connection. Once sealed, both can be in use (a value
    /// waiting on Skeletal's prompt, and the list): then this waits for
    /// one, rather than call skeletald gone.
    fn take<'a>(
        &'a self,
        mut g: MutexGuard<'a, Conns>,
    ) -> (MutexGuard<'a, Conns>, Result<Client, Seen>) {
        let until = std::time::Instant::now() + BUSY_FOR;
        loop {
            let busy = g.sealed && g.idle.is_empty() && g.live > 0;
            let left = until.saturating_duration_since(std::time::Instant::now());
            if !busy || left.is_zero() {
                let r = g.take();
                return (g, r);
            }
            g = self
                .freed
                .wait_timeout(g, left)
                .map(|(g, _)| g)
                .unwrap_or_else(|e| e.into_inner().0);
        }
    }

    /// Puts a connection back, and wakes a call waiting for one.
    fn keep(&self, g: &mut Conns, c: Client) {
        g.keep(c);
        self.freed.notify_all();
    }

    /// One taken and lost; a call waiting may now give up.
    fn lose(&self, g: &mut Conns) {
        g.lose();
        self.freed.notify_all();
    }
}

type Shared = Arc<Pool>;

/// Goes non-dumpable, then checks nothing was already tracing it: a
/// tracer that attached before stays attached.
fn seal() -> std::io::Result<()> {
    rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable)?;
    let status = std::fs::read_to_string("/proc/self/status")?;
    if traced(&status) {
        return Err(std::io::Error::other("another program is tracing this one"));
    }
    Ok(())
}

/// Whether /proc/self/status names a tracer. Unreadable counts as yes.
fn traced(status: &str) -> bool {
    status
        .lines()
        .find_map(|l| l.strip_prefix("TracerPid:"))
        .is_none_or(|p| p.trim() != "0")
}

struct Popup {
    core: Core,
    window: SurfaceId,
    open: bool,
    conn: Shared,
    seen: Seen,
    index: Option<Index>,
    query: String,
    hits: Vec<Hit>,
    sel: usize,
    input: widget::Id,
    sensitive: Arc<HashSet<String>>,
    copying: Copying,
    /// What was last copied, to wipe if another copy replaces it.
    offer: Option<Offer>,
    /// Counts openings, so an answer or timer from an earlier one does
    /// nothing.
    opening: u64,
    /// Counts copies asked for, so a late answer isn't taken for a
    /// later one.
    asked: u64,
    /// What the last copy or save did, until the selection or query
    /// changes.
    note: Option<&'static str>,
    editing: Option<Editing>,
    /// Opened on an item by another program: the item to pick once the
    /// list comes.
    target: Option<Target>,
    /// The field picked with it; Enter copies it.
    field: Option<String>,
    /// This opening was another program's doing: every copy asks.
    asks: bool,
    /// Started by another program: goes when closed, once nothing it
    /// copied is left to paste, so the shortcut's next press starts a
    /// popup of its own.
    leave: bool,
    /// Show number N, asked for this field, waiting on Skeletal's prompt.
    revealing: Option<(u64, Target)>,
    /// The value shown in place of the dots.
    revealed: Option<Revealed>,
}

fn main() -> cosmic::iced::Result {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let Some(args) = args(&argv) else {
        eprintln!("usage: skel-popup [--item vault/item[#field]]");
        std::process::exit(2);
    };
    let settings = Settings::default()
        .no_main_window(true)
        .exit_on_close(false);
    cosmic::app::run_single_instance::<Popup>(settings, args)
}

/// Connects as this user's popup. Refuses a socket another user owns.
fn connect(socket: Option<&Path>) -> Result<Client, Seen> {
    let path = socket.ok_or(Seen::Unreachable)?;
    let stream = std::os::unix::net::UnixStream::connect(path).map_err(|_| Seen::Unreachable)?;
    let peer = rustix::net::sockopt::socket_peercred(&stream).map_err(|_| Seen::Unreachable)?;
    if peer.uid != rustix::process::getuid() {
        return Err(Seen::Unreachable);
    }
    let mut c = Client::from_stream(stream);
    let hello = c
        .hello("skel-popup", env!("CARGO_PKG_VERSION"))
        .map_err(|_| Seen::Unreachable)?;
    if hello.caller_class != CallerClass::Popup {
        return Err(Seen::NotShortcut);
    }
    let asks = hello.features.iter().any(|f| f == EVERY_VALUE_ASKS);
    EVERY_ASKS.store(asks, Ordering::Relaxed);
    Ok(c)
}

/// Asks skeletald for the items. A connection that fails is dropped and
/// another tried once. The first time skeletald answers as the popup's,
/// the popup goes non-dumpable.
fn load(shared: &Shared) -> Seen {
    load_sealing(shared, seal)
}

/// [`load`], going non-dumpable with `seal`.
fn load_sealing(shared: &Shared, seal: fn() -> std::io::Result<()>) -> Seen {
    let mut conns = shared.lock();
    for _ in 0..2 {
        let (g, taken) = shared.take(conns);
        conns = g;
        let mut c = match taken {
            Ok(c) => c,
            Err(seen) => return seen,
        };
        let Ok((status, _)) = c.call::<Status>(&Empty {}, &[]) else {
            shared.lose(&mut conns);
            continue;
        };
        let seen = if !status.initialised {
            Seen::NotSetUp
        } else if status.locked {
            Seen::Locked
        } else {
            let items = c.call::<ItemList>(&ItemListParams::default(), &[]);
            let vaults = c.call::<VaultList>(&Empty {}, &[]);
            match (items, vaults) {
                (Ok((items, _)), Ok((vaults, _))) => Seen::Items(Loaded {
                    items: Arc::new(items),
                    sensitive: Arc::new(
                        vaults
                            .into_iter()
                            .filter(|v| v.sensitive)
                            .map(|v| v.name)
                            .collect(),
                    ),
                }),
                _ => {
                    shared.lose(&mut conns);
                    continue;
                }
            }
        };
        shared.keep(&mut conns, c);
        return match conns.seal(seal) {
            Ok(()) => seen,
            Err(Sealing::Lost) => Seen::Unreachable,
            // The connections go with it; the popup won't run.
            Err(Sealing::Unsafe(e)) => {
                conns.idle.clear();
                conns.live = 0;
                Seen::Unsafe(e.to_string())
            }
        };
    }
    Seen::Unreachable
}

/// Takes a connection out for a call. It's taken, not locked, for the
/// call: a sensitive vault's prompt can take a while, and the list can
/// still load on the other connection meanwhile.
fn take(shared: &Shared) -> Result<Client, Failed> {
    let (g, taken) = shared.take(shared.lock());
    drop(g);
    taken.map_err(|_| Failed::Unreachable)
}

/// Puts a connection back.
fn keep(shared: &Shared, c: Client) {
    shared.keep(&mut shared.lock(), c);
}

/// No connection left and none can be made: the popup goes once
/// nothing it copied is left. A list loading now isn't waited for: it
/// has a connection.
fn spent(shared: &Shared) -> bool {
    match shared.conns.try_lock() {
        Ok(c) => c.spent(),
        Err(std::sync::TryLockError::Poisoned(e)) => e.into_inner().spent(),
        Err(std::sync::TryLockError::WouldBlock) => false,
    }
}

/// What an error means here. Keeps the connection unless it was lost.
fn failed(shared: &Shared, c: Client, e: &skel_proto::RpcError) -> Failed {
    let f = match e.kind() {
        Some(Code::Locked) => Failed::Locked,
        Some(Code::NotFound) => Failed::Gone,
        Some(Code::Conflict) => Failed::Conflict,
        Some(Code::ReadOnly) => Failed::ReadOnly,
        // Lost, or out of step with skeletald: drop it.
        Some(Code::Internal | Code::Parse) | None => {
            drop(c);
            shared.lose(&mut shared.lock());
            return Failed::Unreachable;
        }
        Some(_) => Failed::No,
    };
    keep(shared, c);
    f
}

/// Asks skeletald for `path`'s value for the clipboard, or with `code`
/// the current 2FA code from it. Never asked twice: a sensitive vault's
/// prompt would show again.
fn get(shared: &Shared, path: String, to: GetTo, code: bool, ask: bool) -> Result<Offer, Failed> {
    let mut c = take(shared)?;
    let params = ItemGetParams { path, to, ask };
    let r = if code {
        c.call::<ItemCode>(&params, &[]).map(|(_, fds)| fds)
    } else {
        c.call::<ItemGet>(&params, &[]).map(|(_, fds)| fds)
    };
    match r {
        Ok(fds) => {
            keep(shared, c);
            let fd = fds.into_iter().next().ok_or(Failed::Unreachable)?;
            let v = skel_proto::secret::from_fd(&fd).map_err(|_| Failed::Unreachable)?;
            Ok(Offer::new(v))
        }
        Err(e) => Err(failed(shared, c, &e)),
    }
}

/// Saves changed fields of `vault/item`: plain ones as text, sealed ones
/// in a sealed memfd. skeletald refuses it if any of them changed since
/// the list was fetched.
fn put(shared: &Shared, path: String, ch: Changes) -> Result<(), Failed> {
    let fd = if ch.sealed.is_empty() {
        None
    } else {
        let pairs = sealed_pairs(&ch.sealed)?;
        Some(skel_proto::secret::to_fd(&pairs).map_err(|_| Failed::Unreachable)?)
    };
    let mut c = take(shared)?;
    let params = ItemPutParams {
        path,
        plain: ch.plain,
        values: fd.as_ref().map(|_| 0),
        base: ch.base,
        ..Default::default()
    };
    let fds: Vec<_> = fd.iter().map(std::os::fd::AsFd::as_fd).collect();
    match c.call::<ItemPut>(&params, &fds) {
        Ok(_) => {
            keep(shared, c);
            Ok(())
        }
        Err(e) => Err(failed(shared, c, &e)),
    }
}

/// Replaces `vault/item#field`'s value with a new one from the field's
/// recipe. skeletald refuses anything but a sealed field the item has.
fn generate(shared: &Shared, path: String) -> Result<(), Failed> {
    let mut c = take(shared)?;
    let params = ItemGenerateParams {
        path,
        item_type: None,
        recipe: None,
    };
    match c.call::<ItemGenerate>(&params, &[]) {
        Ok(_) => {
            keep(shared, c);
            Ok(())
        }
        Err(e) => Err(failed(shared, c, &e)),
    }
}

/// A sealed value shown on screen, until the popup closes or another
/// item is picked.
struct Revealed {
    vault: String,
    item: String,
    field: String,
    value: Zeroizing<String>,
}

impl std::fmt::Debug for Revealed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Revealed({}/{}#{})", self.vault, self.item, self.field)
    }
}

/// What a failure says under the preview.
fn says(f: Failed) -> &'static str {
    match f {
        Failed::Gone => "It's gone: search again",
        Failed::No => "Not done",
        Failed::Conflict => "Changed elsewhere: try again",
        Failed::ReadOnly => "This vault can't be changed here",
        Failed::Locked | Failed::Unreachable => "Skeletal didn't answer",
    }
}

/// A task that waits, then sends `m`.
fn after(d: Duration, m: Message) -> Task<Message> {
    Task::perform(
        async move {
            let _ = tokio::task::spawn_blocking(move || std::thread::sleep(d)).await;
        },
        move |()| cosmic::Action::App(m.clone()),
    )
}

/// Whether an answer fetched for opening `n` still counts: an answer that
/// arrives after the popup closed, or for an earlier opening, is dropped.
fn current(open: bool, opening: u64, n: u64) -> bool {
    open && n == opening
}

impl Popup {
    fn fetch(&self) -> Task<Message> {
        let shared = self.conn.clone();
        let opening = self.opening;
        Task::perform(
            async move {
                tokio::task::spawn_blocking(move || load(&shared))
                    .await
                    .unwrap_or(Seen::Unreachable)
            },
            move |s| cosmic::Action::App(Message::Seen(opening, s)),
        )
    }

    fn show(&mut self) -> Task<Message> {
        if self.open {
            return Task::none();
        }
        self.seen = Seen::Loading;
        self.note = None;
        Task::batch([
            self.open_surface(),
            self.fetch(),
            text_input::focus(self.input.clone()),
        ])
    }

    fn open_surface(&mut self) -> Task<Message> {
        self.open = true;
        self.opening += 1;
        let window = self.window;
        cosmic::surface::surface_task(app_layer_shell(
            |_: &Popup| LiveSettings {
                padding: None,
                corners: None,
                blur: None,
            },
            move |_: &mut Popup| SctkLayerSurfaceSettings {
                id: window,
                keyboard_interactivity: KeyboardInteractivity::Exclusive,
                // No anchor: centred on the active output.
                anchor: Anchor::empty(),
                namespace: "skeletal-popup".into(),
                size: Some((Some(WIDTH as u32), Some(HEIGHT as u32))),
                exclusive_zone: -1,
                ..Default::default()
            },
            None,
        ))
    }

    fn hide(&mut self) -> Task<Message> {
        // Nothing found or typed outlives the popup being open.
        self.query.clear();
        self.hits.clear();
        self.index = None;
        self.sel = 0;
        self.note = None;
        // Typed and shown values go with it.
        self.editing = None;
        self.revealed = None;
        self.target = None;
        self.field = None;
        // Closed before skeletald answered: don't copy after all.
        if matches!(self.copying, Copying::Here(_) | Copying::Done) {
            self.copying = Copying::Idle;
        }
        if !self.open {
            return Task::none();
        }
        self.open = false;
        // Run the wrong way: go, so the next shortcut starts a popup
        // skeletald will talk to.
        if matches!(self.seen, Seen::NotShortcut) {
            std::process::exit(0);
        }
        // The list goes too, not only what was found in it.
        self.seen = Seen::Loading;
        Task::batch([destroy_layer_surface(self.window), self.leave_later()])
    }

    /// Checks soon whether to go: after whatever this update starts (a
    /// paste, a prompt) has begun.
    fn leave_later(&self) -> Task<Message> {
        if self.leaving() && !self.open {
            after(Duration::from_millis(200), Message::Leave)
        } else {
            Task::none()
        }
    }

    /// Goes when closed with nothing left to paste: started by another
    /// program, or skeletald was lost after the popup went non-dumpable.
    fn leaving(&self) -> bool {
        self.leave || spent(&self.conn)
    }

    /// Picks the item another program asked for, as if searched for.
    fn pick(&mut self, t: Target) {
        self.query = t.item.clone();
        self.search();
        let Some(ix) = &self.index else {
            return;
        };
        let items = ix.items();
        if let Some(i) = self
            .hits
            .iter()
            .position(|h| items[h.item].vault == t.vault && items[h.item].name == t.item)
        {
            self.sel = i;
            self.field = t.field;
        }
    }

    fn search(&mut self) {
        self.hits = self
            .index
            .as_ref()
            .map(|ix| ix.search(&self.query))
            .unwrap_or_default();
        self.sel = 0;
    }

    fn selected(&self) -> Option<&ItemInfo> {
        let ix = self.index.as_ref()?;
        self.hits.get(self.sel).map(|h| &ix.items()[h.item])
    }

    fn copy(&mut self) -> Task<Message> {
        if self.editing.is_some() || !matches!(self.copying, Copying::Idle) {
            return Task::none();
        }
        let Some(it) = self.selected() else {
            return Task::none();
        };
        let p = skel_pick::preview(it);
        // Changed outside Skeletal: check it in the editor first (F3).
        if p.flagged {
            return Task::none();
        }
        let picked = self
            .field
            .clone()
            .filter(|f| it.fields.iter().any(|x| x.name == *f));
        let Some((field, code)) = what_to_copy(picked, p.primary) else {
            return Task::none();
        };
        let path = format!("{}/{}#{}", it.vault, it.name, field);
        // No shortcut press behind this opening: Skeletal's prompt asks.
        let prompted = self.asks || EVERY_ASKS.load(Ordering::Relaxed);
        let sensitive = self.sensitive.contains(&it.vault) || prompted;
        let shared = self.conn.clone();
        self.asked += 1;
        let n = self.asked;
        let ask = Task::perform(
            async move {
                tokio::task::spawn_blocking(move || {
                    get(&shared, path, GetTo::Clipboard, code, prompted)
                })
                .await
                .unwrap_or(Err(Failed::Unreachable))
            },
            move |r| cosmic::Action::App(Message::Got(n, r)),
        );
        if sensitive {
            // Skeletal's prompt asks first; the popup would cover it and
            // keep the keyboard.
            let hide = self.hide();
            self.copying = Copying::Away(n);
            Task::batch([hide, ask])
        } else {
            self.copying = Copying::Here(n);
            ask
        }
    }

    /// Puts `offer` on the clipboard: the popup has the keyboard now.
    /// Then runs `next`, and wipes the value later.
    fn paste_ready(&mut self, offer: Offer, next: Task<Message>) -> Task<Message> {
        if let Some(old) = self.offer.replace(offer.clone()) {
            old.wipe();
        }
        let wipe = offer.clone();
        let n = self.asked;
        let clear = Task::perform(
            async move {
                let _ = tokio::task::spawn_blocking(move || {
                    std::thread::sleep(CLEAR_AFTER);
                    wipe.wipe();
                })
                .await;
            },
            move |()| cosmic::Action::App(Message::Cleared(n)),
        );
        Task::batch([
            cosmic::iced::clipboard::write_data(offer).chain(next),
            clear,
        ])
    }

    fn got(&mut self, n: u64, r: Result<Offer, Failed>) -> Task<Message> {
        let offer = match settle(&self.copying, n, r) {
            Settled::Stale => return Task::none(),
            Settled::Nothing => {
                self.copying = Copying::Idle;
                return self.leave_later();
            }
            Settled::Locked => {
                self.copying = Copying::Idle;
                self.seen = Seen::Locked;
                self.index = None;
                self.hits.clear();
                return self.leave_later();
            }
            Settled::Note(f) => {
                self.copying = Copying::Idle;
                self.note = Some(says(f));
                return self.leave_later();
            }
            Settled::Paste(offer) if self.open => {
                self.copying = Copying::Idle;
                let hide = self.hide();
                return self.paste_ready(offer, hide);
            }
            Settled::Paste(offer) | Settled::Return(offer) => offer,
        };
        // Open again to get the keyboard back; copy when it comes.
        let mut tasks = Vec::new();
        if self.open {
            tasks.push(self.hide());
        }
        self.copying = Copying::Back(offer);
        self.seen = Seen::Loading;
        tasks.push(self.open_surface());
        tasks.push(after(REFOCUS_FOR, Message::GiveUp(self.opening)));
        Task::batch(tasks)
    }

    fn edit(&mut self) -> Task<Message> {
        // Started by another program: changes belong in the editor.
        if self.editing.is_some()
            || !matches!(self.copying, Copying::Idle)
            || EVERY_ASKS.load(Ordering::Relaxed)
        {
            return Task::none();
        }
        let Some(it) = self.selected() else {
            return Task::none();
        };
        let p = skel_pick::preview(it);
        if p.flagged {
            return Task::none();
        }
        let fields: Vec<Change> = p
            .rows
            .iter()
            .filter_map(|r| {
                let f = it.fields.iter().find(|f| f.name == r.field)?;
                let was = if f.sealed {
                    String::new()
                } else {
                    f.plain.clone().unwrap_or_default()
                };
                Some(Change {
                    name: f.name.clone(),
                    sealed: f.sealed,
                    version: f.version,
                    now: Zeroizing::new(was.clone()),
                    was,
                    hidden: f.sealed,
                    id: widget::Id::unique(),
                })
            })
            .collect();
        let Some(first) = fields.first().map(|f| f.id.clone()) else {
            return Task::none();
        };
        let (vault, item) = (it.vault.clone(), it.name.clone());
        self.note = None;
        // Whatever is saved or generated now, a shown value would be old.
        self.revealed = None;
        self.editing = Some(Editing {
            vault,
            item,
            fields,
            saving: false,
        });
        text_input::focus(first)
    }

    /// Asks skeletald to show `field` of the selected item. Skeletal's
    /// prompt always asks first, so the popup gets out of its way and
    /// opens again on the same item with the value in place.
    fn reveal(&mut self, field: String) -> Task<Message> {
        if self.editing.is_some()
            || !matches!(self.copying, Copying::Idle)
            || self.revealing.is_some()
        {
            return Task::none();
        }
        let Some(it) = self.selected() else {
            return Task::none();
        };
        if it.flagged || !it.fields.iter().any(|f| f.name == field && f.sealed) {
            return Task::none();
        }
        let t = Target {
            vault: it.vault.clone(),
            item: it.name.clone(),
            field: Some(field),
        };
        let path = format!(
            "{}/{}#{}",
            t.vault,
            t.item,
            t.field.as_deref().unwrap_or("")
        );
        let ask = self.asks;
        let shared = self.conn.clone();
        self.asked += 1;
        let n = self.asked;
        let task = Task::perform(
            async move {
                tokio::task::spawn_blocking(move || get(&shared, path, GetTo::Screen, false, ask))
                    .await
                    .unwrap_or(Err(Failed::Unreachable))
            },
            move |r| cosmic::Action::App(Message::Revealed(n, r)),
        );
        let hide = self.hide();
        self.revealing = Some((n, t));
        Task::batch([hide, task])
    }

    /// Opens again on the item, showing the value; or, refused or
    /// cancelled, stays closed.
    fn shown(&mut self, n: u64, r: Result<Offer, Failed>) -> Task<Message> {
        let Some((m, t)) = self.revealing.take() else {
            return Task::none();
        };
        if m != n {
            self.revealing = Some((m, t));
            return Task::none();
        }
        let Ok(offer) = r else {
            return self.leave_later();
        };
        if self.open {
            // Opened again meanwhile: the value isn't shown there.
            return Task::none();
        }
        let value = {
            let v = offer.0.lock().unwrap_or_else(|e| e.into_inner());
            Zeroizing::new(String::from_utf8_lossy(&v).into_owned())
        };
        offer.wipe();
        self.revealed = Some(Revealed {
            vault: t.vault.clone(),
            item: t.item.clone(),
            field: t.field.clone().unwrap_or_default(),
            value,
        });
        self.target = Some(t);
        self.show()
    }

    /// Replaces the sealed field at `i` in the form with a new value
    /// from its recipe, then closes the form as a save does.
    fn generate(&mut self, i: usize) -> Task<Message> {
        let Some(e) = self.editing.as_mut().filter(|e| !e.saving) else {
            return Task::none();
        };
        // Typed changes would be lost: save or cancel them first.
        let ch = changes(&e.fields);
        if !ch.plain.is_empty() || !ch.sealed.is_empty() {
            return Task::none();
        }
        let Some(f) = e.fields.get(i).filter(|f| f.sealed) else {
            return Task::none();
        };
        e.saving = true;
        let sensitive = self.sensitive.contains(&e.vault);
        let path = format!("{}/{}#{}", e.vault, e.item, f.name);
        let shared = self.conn.clone();
        let ask = Task::perform(
            async move {
                tokio::task::spawn_blocking(move || generate(&shared, path))
                    .await
                    .unwrap_or(Err(Failed::Unreachable))
            },
            |r| cosmic::Action::App(Message::Saved(r)),
        );
        if sensitive {
            Task::batch([self.hide(), ask])
        } else {
            ask
        }
    }

    fn save(&mut self) -> Task<Message> {
        let Some(e) = self.editing.as_mut().filter(|e| !e.saving) else {
            return Task::none();
        };
        let ch = changes(&e.fields);
        if ch.plain.is_empty() && ch.sealed.is_empty() {
            self.editing = None;
            return text_input::focus(self.input.clone());
        }
        // Kept until skeletald answers, so a failed save can be tried
        // again without typing it all over.
        e.saving = true;
        let sensitive = self.sensitive.contains(&e.vault);
        let path = format!("{}/{}", e.vault, e.item);
        let shared = self.conn.clone();
        let ask = Task::perform(
            async move {
                tokio::task::spawn_blocking(move || put(&shared, path, ch))
                    .await
                    .unwrap_or(Err(Failed::Unreachable))
            },
            |r| cosmic::Action::App(Message::Saved(r)),
        );
        if sensitive {
            // Skeletal's prompt asks first: get out of its way. Saved
            // or not, the prompt was the answer.
            Task::batch([self.hide(), ask])
        } else {
            ask
        }
    }
}

impl cosmic::Application for Popup {
    type Executor = cosmic::SingleThreadExecutor;
    type Flags = Args;
    type Message = Message;
    const APP_ID: &'static str = ID;

    fn core(&self) -> &Core {
        &self.core
    }

    fn core_mut(&mut self) -> &mut Core {
        &mut self.core
    }

    fn init(mut core: Core, args: Args) -> (Self, Task<Message>) {
        let target = args.item.as_deref().and_then(target);
        core.set_keyboard_nav(false);
        let mut app = Popup {
            core,
            window: SurfaceId::unique(),
            open: false,
            conn: Pool::new(skel_proto::paths::socket()),
            seen: Seen::Loading,
            index: None,
            query: String::new(),
            hits: Vec::new(),
            sel: 0,
            input: widget::Id::unique(),
            sensitive: Arc::default(),
            copying: Copying::Idle,
            offer: None,
            opening: 0,
            asked: 0,
            note: None,
            editing: None,
            asks: target.is_some(),
            leave: target.is_some(),
            target,
            field: None,
            revealing: None,
            revealed: None,
        };
        // The first run is a press of the shortcut too.
        let task = app.show();
        (app, task)
    }

    fn update(&mut self, message: Message) -> Task<Message> {
        match message {
            // Whatever opening asked: the popup won't run traced.
            Message::Seen(_, Seen::Unsafe(e)) => {
                eprintln!("skel-popup: won't run where other programs can read it ({e})");
                std::process::exit(1);
            }
            Message::Seen(n, _) if !current(self.open, self.opening, n) => {}
            Message::Seen(_, s) => {
                if let Seen::Items(l) = &s {
                    // Keep the same item selected when the list comes
                    // again, as after a save.
                    let was = self.selected().map(|i| (i.vault.clone(), i.name.clone()));
                    self.index = Some(Index::new(l.items.as_ref().clone()));
                    self.sensitive = l.sensitive.clone();
                    self.search();
                    if let (Some((v, n)), Some(ix)) = (was, &self.index) {
                        let items = ix.items();
                        if let Some(i) = self
                            .hits
                            .iter()
                            .position(|h| items[h.item].vault == v && items[h.item].name == n)
                        {
                            self.sel = i;
                        }
                    }
                    if let Some(t) = self.target.take().filter(|_| self.editing.is_none()) {
                        self.pick(t);
                    }
                } else {
                    self.index = None;
                    self.hits.clear();
                }
                self.seen = s;
            }
            Message::Query(q) => {
                if self.editing.is_some() {
                    return Task::none();
                }
                self.query = q;
                self.note = None;
                self.field = None;
                self.revealed = None;
                self.search();
            }
            Message::Move(by) => {
                if self.editing.is_none() && !self.hits.is_empty() {
                    let last = self.hits.len() - 1;
                    self.sel = self.sel.saturating_add_signed(by).min(last);
                    self.note = None;
                    self.field = None;
                    self.revealed = None;
                }
            }
            Message::Select(i) => {
                if self.editing.is_none() && i < self.hits.len() {
                    if i != self.sel {
                        self.revealed = None;
                    }
                    self.sel = i;
                    self.note = None;
                    self.field = None;
                }
            }
            Message::Escape => {
                if self.editing.take().is_some() {
                    return text_input::focus(self.input.clone());
                }
                return self.hide();
            }
            Message::Edit => return self.edit(),
            Message::Next => {
                if self.editing.is_some() {
                    return cosmic::iced::runtime::widget::operation::focus_next();
                }
            }
            Message::Typed(i, Typed(v)) => {
                if let Some(f) = self.editing.as_mut().and_then(|e| e.fields.get_mut(i)) {
                    f.now = v;
                }
            }
            Message::Peek(i) => {
                if let Some(f) = self.editing.as_mut().and_then(|e| e.fields.get_mut(i)) {
                    f.hidden = !f.hidden;
                }
            }
            Message::Save => return self.save(),
            Message::Reveal(field) => return self.reveal(field),
            Message::Revealed(n, r) => return self.shown(n, r),
            Message::Generate(i) => return self.generate(i),
            Message::Saved(r) => {
                if !self.open {
                    return Task::none();
                }
                self.note = Some(match r {
                    Ok(()) => "Saved",
                    Err(f) => says(f),
                });
                match r {
                    // Changed elsewhere: show what it is now. The list and
                    // preview show the new plain values after a save too.
                    Ok(()) | Err(Failed::Conflict) => {
                        self.editing = None;
                        return Task::batch([self.fetch(), text_input::focus(self.input.clone())]);
                    }
                    // Anything else: what was typed is still there to try
                    // again, or Esc.
                    Err(_) => {
                        if let Some(e) = &mut self.editing {
                            e.saving = false;
                        }
                    }
                }
            }
            Message::Copy => return self.copy(),
            Message::Got(n, r) => return self.got(n, r),
            Message::HideAfter(n) if n == self.opening => return self.hide(),
            Message::GiveUp(n) if n == self.opening => {
                if matches!(self.copying, Copying::Back(_)) {
                    self.copying = Copying::Idle;
                    return self.hide();
                }
            }
            Message::HideAfter(_) | Message::GiveUp(_) => {}
            Message::Cleared(n) => {
                // Only the latest copy's wipe empties the clipboard.
                if n == self.asked {
                    self.offer = None;
                    return self.leave_later();
                }
            }
            Message::Leave => {
                if self.leaving()
                    && !self.open
                    && self.offer.is_none()
                    && matches!(self.copying, Copying::Idle)
                    && self.revealing.is_none()
                {
                    std::process::exit(0);
                }
            }
            Message::Layer(LayerEvent::Focused, id) if id == self.window => {
                if let Copying::Back(offer) = std::mem::take(&mut self.copying) {
                    self.copying = Copying::Done;
                    let later = after(COPIED_FOR, Message::HideAfter(self.opening));
                    return self.paste_ready(offer, later);
                }
            }
            Message::Layer(LayerEvent::Unfocused, id) if id == self.window => {
                return self.hide();
            }
            Message::Layer(..) => {}
        }
        Task::none()
    }

    fn dbus_activation(&mut self, msg: cosmic::dbus_activation::Message) -> Task<Message> {
        match msg.msg {
            // The shortcut again: open, or close if open.
            Details::Activate => {
                if self.open || matches!(self.copying, Copying::Back(_)) {
                    self.hide()
                } else {
                    self.asks = false;
                    self.target = None;
                    self.show()
                }
            }
            // Another program, maybe an editor: open on that item. Anyone
            // can send this, so every copy in this opening asks.
            Details::ActivateAction { action, args } if action == OPEN_ITEM => {
                let Some(t) = args.first().and_then(|a| target(a)) else {
                    return Task::none();
                };
                if self.editing.is_some() || !matches!(self.copying, Copying::Idle) {
                    return Task::none();
                }
                self.target = Some(t);
                self.asks = true;
                if self.open { self.fetch() } else { self.show() }
            }
            _ => Task::none(),
        }
    }

    fn subscription(&self) -> Subscription<Message> {
        event::listen_raw(|e, _, _| match e {
            cosmic::iced::Event::PlatformSpecific(PlatformSpecific::Wayland(
                wayland::Event::Layer(e, _, id),
            )) => Some(Message::Layer(e, id)),
            cosmic::iced::Event::Keyboard(keyboard::Event::KeyPressed {
                key, modifiers, ..
            }) => match key {
                Key::Character(c) if modifiers.control() && c.as_str() == "e" => {
                    Some(Message::Edit)
                }
                Key::Named(Named::Tab) => Some(Message::Next),
                Key::Named(Named::ArrowDown) => Some(Message::Move(1)),
                Key::Named(Named::ArrowUp) => Some(Message::Move(-1)),
                Key::Named(Named::PageDown) => Some(Message::Move(8)),
                Key::Named(Named::PageUp) => Some(Message::Move(-8)),
                Key::Named(Named::Escape) => Some(Message::Escape),
                _ => None,
            },
            _ => None,
        })
    }

    fn view(&self) -> Element<'_, Message> {
        // No main window: everything is on the layer surface.
        widget::Space::new().into()
    }

    fn view_window(&self, id: SurfaceId) -> Element<'_, Message> {
        if id != self.window {
            return widget::Space::new().into();
        }
        let space_m = theme::active().cosmic().spacing.space_m;

        let search = text_input::search_input("Search", &self.query)
            .id(self.input.clone())
            .on_input(Message::Query)
            .on_submit(|_| Message::Copy)
            .width(Length::Fill)
            .always_active();

        let body: Element<'_, Message> = match (&self.seen, &self.copying) {
            (_, Copying::Back(_)) => centred(""),
            (_, Copying::Done) => centred("Copied"),
            (seen, _) => self.body(seen),
        };

        let content = widget::column::with_children(vec![search.into(), body])
            .spacing(space_m)
            .width(Length::Fill)
            .height(Length::Fill);

        self.frame(content.into())
    }
}

impl Popup {
    fn body<'a>(&'a self, seen: &'a Seen) -> Element<'a, Message> {
        let space_s = theme::active().cosmic().spacing.space_s;
        match seen {
            Seen::Items(_) if self.hits.is_empty() => centred(if self.query.is_empty() {
                "Nothing saved yet"
            } else {
                "No matches"
            }),
            Seen::Items(_) => widget::row::with_children(vec![
                self.list(),
                divider::vertical::default().into(),
                self.preview(),
            ])
            .spacing(space_s)
            .height(Length::Fill)
            .into(),
            Seen::Loading => centred(""),
            Seen::Locked => centred("Skeletal is locked"),
            Seen::NotSetUp => centred("Skeletal isn't set up yet"),
            Seen::NotShortcut => centred("Open this with its keyboard shortcut"),
            // Went non-dumpable, so it can't connect again: a fresh
            // popup can, once this one has gone.
            Seen::Unreachable if spent(&self.conn) => {
                centred("Skeletal restarted: open this again")
            }
            Seen::Unreachable => centred("Skeletal isn't running"),
            Seen::Unsafe(_) => centred(""),
        }
    }

    fn frame<'a>(&self, content: Element<'a, Message>) -> Element<'a, Message> {
        // Drawn like COSMIC's launcher: the background colour, a thin
        // border, rounded corners.
        widget::container(content)
            .width(Length::Fixed(WIDTH))
            .height(Length::Fixed(HEIGHT))
            .padding([24, 32])
            .class(theme::Container::Custom(Box::new(|theme| {
                let t = theme.cosmic();
                let radii = t.radius_s().map(|x| if x < 4.0 { x } else { x + 4.0 });
                widget::container::Style {
                    text_color: Some(t.on_bg_color().into()),
                    icon_color: Some(t.on_bg_color().into()),
                    background: Some(Color::from(t.background(theme.transparent).base).into()),
                    border: Border {
                        radius: radii.into(),
                        width: 1.0,
                        color: t.bg_divider().into(),
                    },
                    ..Default::default()
                }
            })))
            .into()
    }
}

fn centred(s: &str) -> Element<'_, Message> {
    widget::container(text::body(s)).center(Length::Fill).into()
}

impl Popup {
    fn list(&self) -> Element<'_, Message> {
        let Some(ix) = &self.index else {
            return widget::Space::new().into();
        };
        let radius = theme::active().cosmic().corner_radii.radius_s;
        let rows = self.hits.iter().enumerate().map(|(i, h)| {
            let it = &ix.items()[h.item];
            let row = widget::column::with_children(vec![
                text::body(it.name.as_str()).into(),
                text::caption(format!("{} · {}", it.vault, it.item_type.replace('-', " "))).into(),
            ]);
            widget::button::custom(row)
                .class(theme::Button::ListItem(radius))
                .selected(i == self.sel)
                .on_press(Message::Select(i))
                .width(Length::Fill)
                .padding([4, 8])
                .into()
        });
        scrollable(widget::column::with_children(rows.collect::<Vec<_>>()).spacing(2))
            .width(Length::Fixed(LIST))
            .height(Length::Fill)
            .into()
    }

    fn preview<'a>(&'a self) -> Element<'a, Message> {
        let Some(it) = self.selected() else {
            return widget::Space::new().into();
        };
        let p: Preview = skel_pick::preview(it);
        let space_xxs = theme::active().cosmic().spacing.space_xxs;
        let mut col = widget::column::with_capacity(12).spacing(space_xxs);
        col = col.push(text::title4(p.name));
        let mut sub = format!("{} · {}", p.kind, p.vault);
        if let Some(env) = &p.env {
            sub.push_str(" · ");
            sub.push_str(env);
        }
        col = col.push(text::caption(sub));
        if p.flagged {
            col = col.push(text::body(
                "Changed outside Skeletal: check it in your editor",
            ));
        }
        fn row<'a>(label: String, value: Cow<'a, str>, pad: u16) -> Element<'a, Message> {
            widget::column::with_children(vec![
                text::caption(label).into(),
                text::body(value).into(),
            ])
            .padding([pad, 0, 0, 0])
            .into()
        }
        let field = |label: String, value: Cow<'a, str>| row(label, value, space_xxs);
        if let Some(e) = &self.editing {
            let ch = changes(&e.fields);
            let nothing_typed = !e.saving && ch.plain.is_empty() && ch.sealed.is_empty();
            for (i, f) in e.fields.iter().enumerate() {
                let input = if f.sealed {
                    text_input::secure_input(
                        "Unchanged",
                        f.now.as_str(),
                        Some(Message::Peek(i)),
                        f.hidden,
                    )
                } else {
                    text_input::text_input("", f.now.as_str())
                };
                let input = input
                    .id(f.id.clone())
                    .on_input(move |v| Message::Typed(i, Typed(Zeroizing::new(v))))
                    .on_submit(|_| Message::Save)
                    .width(Length::Fill);
                // A sealed field can get a new value from its recipe,
                // once nothing typed would be lost.
                let line: Element<'_, Message> = if f.sealed {
                    widget::row::with_children(vec![
                        input.into(),
                        widget::button::text("Generate")
                            .on_press_maybe(nothing_typed.then_some(Message::Generate(i)))
                            .into(),
                    ])
                    .spacing(space_xxs)
                    .align_y(Alignment::Center)
                    .into()
                } else {
                    input.into()
                };
                col = col.push(
                    widget::column::with_children(vec![
                        text::caption(f.name.as_str()).into(),
                        line,
                    ])
                    .spacing(space_xxs)
                    .padding([space_xxs, 0, 0, 0]),
                );
            }
        } else {
            for r in p.rows {
                let masked = matches!(r.shown, Shown::Masked);
                let shown = self
                    .revealed
                    .as_ref()
                    .filter(|v| v.vault == it.vault && v.item == it.name && v.field == r.field);
                // A shown value is lent to the text widget, not copied
                // here; the widget's own copy isn't wiped (U3).
                let v: Cow<'_, str> = match (r.shown, shown) {
                    (Shown::Masked, Some(v)) => Cow::Borrowed(v.value.as_str()),
                    (Shown::Plain(s), _) => Cow::Owned(s),
                    (Shown::Masked, None) => Cow::Borrowed("••••••••"),
                    (Shown::Empty, _) => Cow::Borrowed("—"),
                };
                let name = r.field.clone();
                let one: Element<'_, Message> = if self.field.as_deref() == Some(r.field.as_str()) {
                    // The field another program asked for: Enter copies it.
                    widget::column::with_children(vec![
                        text::caption_heading(r.field).into(),
                        text::heading(v).into(),
                    ])
                    .padding([space_xxs, 0, 0, 0])
                    .into()
                } else {
                    field(r.field, v)
                };
                // Dots can be shown, after Skeletal's prompt; the same
                // control as COSMIC's password fields.
                col = col.push(if masked && shown.is_none() && !p.flagged {
                    widget::row::with_children(vec![
                        widget::container(one).width(Length::Fill).into(),
                        widget::button::custom(
                            widget::icon::from_name("document-properties-symbolic").size(16),
                        )
                        .class(theme::Button::Icon)
                        .on_press(Message::Reveal(name))
                        .padding(8)
                        .into(),
                    ])
                    .align_y(Alignment::Center)
                    .into()
                } else {
                    one
                });
            }
        }
        if let Some(Special::Code { .. }) = p.special {
            col = col.push(field("2FA code".into(), "••• •••".into()));
        }
        if p.more > 0 {
            col = col.push(text::caption(format!("+ {} more", p.more)));
        }
        // What Enter does, or what it just did.
        let changes = if EVERY_ASKS.load(Ordering::Relaxed) {
            ""
        } else {
            " · Ctrl+E changes"
        };
        let picked = self
            .field
            .as_ref()
            .filter(|f| it.fields.iter().any(|x| x.name == **f));
        let foot = match (self.note, &p.primary) {
            (Some(n), _) => Some(n.to_owned()),
            (None, _) if p.flagged => None,
            (None, _) if self.editing.is_some() => Some("Enter saves · Esc cancels".to_owned()),
            (None, Some(Action::CopyCode { field })) if picked == Some(field) => {
                Some(format!("Enter copies the 2FA code{changes}"))
            }
            (None, _) if picked.is_some() => Some(format!(
                "Enter copies {}{changes}",
                picked.map_or("", |f| f.as_str())
            )),
            (None, Some(Action::Copy { field })) => Some(format!("Enter copies {field}{changes}")),
            (None, Some(Action::CopyCode { .. })) => {
                Some(format!("Enter copies the 2FA code{changes}"))
            }
            (None, _) if changes.is_empty() => None,
            (None, _) => Some("Ctrl+E changes".to_owned()),
        };
        let mut pane = widget::column::with_capacity(2).push(
            widget::container(scrollable(col))
                .width(Length::Fill)
                .height(Length::Fill)
                .align_y(Alignment::Start),
        );
        if let Some(foot) = foot {
            pane = pane.push(text::caption(foot));
        }
        pane.width(Length::Fill).height(Length::Fill).into()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn offer(v: &str) -> Offer {
        Offer::new(Zeroizing::new(v.as_bytes().to_vec()))
    }

    fn text(o: &Offer) -> Option<Vec<u8>> {
        o.as_bytes("text/plain;charset=utf-8")
            .map(|b| b.into_owned())
    }

    #[test]
    fn only_plain_item_paths_open_the_popup() {
        let t = |v: &str, i: &str, f: Option<&str>| Target {
            vault: v.into(),
            item: i.into(),
            field: f.map(Into::into),
        };
        assert_eq!(target("work/github"), Some(t("work", "github", None)));
        assert_eq!(
            target("work/github#token"),
            Some(t("work", "github", Some("token")))
        );
        for bad in [
            "",
            "work",
            "/github",
            "work/",
            "work/a/b",
            "work/github#",
            "work/github#a#b",
            "work/git\nhub",
            &format!("work/{}", "x".repeat(600)),
        ] {
            assert_eq!(target(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn the_command_line_is_nothing_or_one_item() {
        let a = |v: &[&str]| args(&v.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>());
        let none = a(&[]).expect("bare");
        assert_eq!((none.action, none.item), (None, None));
        let one = a(&["--item", "work/github#token"]).expect("item");
        assert_eq!(one.action.as_deref(), Some(OPEN_ITEM));
        assert_eq!(one.args(), ["work/github#token"]);
        assert!(a(&["--item"]).is_none());
        assert!(a(&["--item", "nope"]).is_none());
        assert!(a(&["--other", "work/github"]).is_none());
        assert!(a(&["--item", "work/a", "--item", "work/b"]).is_none());
    }

    #[test]
    fn enter_copies_the_picked_field_or_the_main_one() {
        let copy = |f: &str| Some(Action::Copy { field: f.into() });
        let code = |f: &str| Some(Action::CopyCode { field: f.into() });
        let pick = |f: &str| Some(f.to_owned());
        assert_eq!(
            what_to_copy(None, copy("password")),
            Some(("password".into(), false))
        );
        assert_eq!(
            what_to_copy(pick("username"), copy("password")),
            Some(("username".into(), false))
        );
        // A 2FA secret picked gives the code, not the secret.
        assert_eq!(
            what_to_copy(pick("secret"), code("secret")),
            Some(("secret".into(), true))
        );
        assert_eq!(
            what_to_copy(None, code("secret")),
            Some(("secret".into(), true))
        );
        assert_eq!(
            what_to_copy(pick("label"), code("secret")),
            Some(("label".into(), false))
        );
        assert_eq!(what_to_copy(None, None), None);
    }

    #[test]
    fn an_offer_gives_text_until_wiped() {
        let o = offer("hunter2");
        assert_eq!(text(&o).as_deref(), Some(&b"hunter2"[..]));
        for t in TEXT {
            assert!(o.available().iter().any(|a| a == t));
        }
        // Clipboard managers are told to skip it.
        assert!(o.available().iter().any(|a| a == HINT));
        assert_eq!(o.as_bytes(HINT).as_deref(), Some(&b"secret"[..]));
        assert_eq!(o.as_bytes("image/png"), None);
        // Its Debug never shows the value.
        assert!(!format!("{o:?}").contains("hunter2"));
        // A clone (the clipboard's) is wiped with it.
        let held = o.clone();
        o.wipe();
        assert_eq!(text(&held), None);
        assert_eq!(held.as_bytes(HINT).as_deref(), Some(&b"secret"[..]));
    }

    #[test]
    fn only_the_copy_waited_for_counts() {
        let ok = || Ok(offer("x"));
        assert!(matches!(
            settle(&Copying::Here(2), 2, ok()),
            Settled::Paste(_)
        ));
        assert!(matches!(
            settle(&Copying::Away(2), 2, ok()),
            Settled::Return(_)
        ));
        // Closed, opened, asked again: the first answer is stale.
        assert!(matches!(settle(&Copying::Here(2), 1, ok()), Settled::Stale));
        assert!(matches!(settle(&Copying::Away(2), 1, ok()), Settled::Stale));
        // Closed with nothing waiting.
        for was in [Copying::Idle, Copying::Done, Copying::Back(offer("y"))] {
            assert!(matches!(settle(&was, 1, ok()), Settled::Stale));
        }
        // Failures say why when the popup is open; a "no" in the prompt
        // is nothing to report.
        assert!(matches!(
            settle(&Copying::Here(3), 3, Err(Failed::Locked)),
            Settled::Locked
        ));
        assert!(matches!(
            settle(&Copying::Here(3), 3, Err(Failed::Gone)),
            Settled::Note(Failed::Gone)
        ));
        assert!(matches!(
            settle(&Copying::Away(3), 3, Err(Failed::No)),
            Settled::Nothing
        ));
        assert!(matches!(
            settle(&Copying::Here(3), 2, Err(Failed::No)),
            Settled::Stale
        ));
    }

    #[test]
    fn only_answers_for_this_opening_count() {
        assert!(current(true, 3, 3));
        assert!(!current(true, 3, 2), "from an earlier opening");
        assert!(!current(false, 3, 3), "closed meanwhile");
        assert!(!current(false, 3, 2));
    }

    fn field(name: &str, sealed: bool, was: &str, now: &str) -> Change {
        Change {
            name: name.into(),
            sealed,
            was: was.into(),
            version: sealed.then_some(4),
            now: Zeroizing::new(now.into()),
            hidden: sealed,
            id: widget::Id::unique(),
        }
    }

    #[test]
    fn a_save_sends_only_what_changed() {
        let ch = changes(&[
            field("username", false, "oz", "oz"),
            field("url", false, "a.example", "b.example"),
            field("password", true, "", ""),
            field("totp", true, "", "JBSWY3DP"),
        ]);
        // An unchanged plain field and an empty sealed one stay out: an
        // empty box never clears a secret.
        assert_eq!(ch.plain.len(), 1);
        assert_eq!(ch.plain["url"], "b.example");
        let names: Vec<_> = ch.sealed.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(names, ["totp"]);
        // Each changed field says what it was, so a change made elsewhere
        // meanwhile is refused rather than saved over.
        assert_eq!(ch.base.len(), 2);
        assert_eq!(ch.base["url"], Base::Plain("a.example".into()));
        assert_eq!(ch.base["totp"], Base::Sealed(Some(4)));
        // Nothing typed: nothing to send.
        let none = changes(&[
            field("username", false, "oz", "oz"),
            field("password", true, "", ""),
        ]);
        assert!(none.plain.is_empty() && none.sealed.is_empty() && none.base.is_empty());
    }

    #[test]
    fn a_secret_with_a_nul_is_not_sent() {
        let ok = [("password".to_owned(), Zeroizing::new("a b".to_owned()))];
        assert_eq!(
            sealed_pairs(&ok).ok().as_deref().map(Vec::as_slice),
            Some(&b"password=a b\0"[..])
        );
        let nul = [("password".to_owned(), Zeroizing::new("a\0b".to_owned()))];
        assert!(matches!(sealed_pairs(&nul), Err(Failed::No)));
        assert_eq!(says(Failed::No), "Not done");
        assert_eq!(says(Failed::Conflict), "Changed elsewhere: try again");
    }

    #[test]
    fn a_shown_value_is_never_printed() {
        let r = Revealed {
            vault: "work".into(),
            item: "github".into(),
            field: "password".into(),
            value: Zeroizing::new("hunter2".into()),
        };
        assert!(!format!("{r:?}").contains("hunter2"));
    }

    #[test]
    fn typed_text_is_never_printed() {
        let m = Message::Typed(0, Typed(Zeroizing::new("hunter2".into())));
        assert!(!format!("{m:?}").contains("hunter2"));
    }

    /// A stand-in for skeletald: answers as `class`, with one item in a
    /// sensitive vault. Counts connections and can drop them all.
    struct Fake {
        _dir: tempfile::TempDir,
        socket: PathBuf,
        accepted: Arc<std::sync::atomic::AtomicUsize>,
        open: Arc<Mutex<Vec<std::os::unix::net::UnixStream>>>,
    }

    impl Fake {
        fn start(class: CallerClass) -> Fake {
            use std::sync::atomic::AtomicUsize;
            let dir = tempfile::tempdir().unwrap();
            let socket = dir.path().join("skeletald.sock");
            let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
            let accepted = Arc::new(AtomicUsize::new(0));
            let open: Arc<Mutex<Vec<std::os::unix::net::UnixStream>>> = Arc::default();
            let (a, o) = (accepted.clone(), open.clone());
            std::thread::spawn(move || {
                for stream in listener.incoming() {
                    let Ok(stream) = stream else { return };
                    a.fetch_add(1, Ordering::SeqCst);
                    o.lock().unwrap().push(stream.try_clone().unwrap());
                    std::thread::spawn(move || serve(skel_proto::Conn::new(stream), class));
                }
            });
            Fake {
                _dir: dir,
                socket,
                accepted,
                open,
            }
        }

        fn accepted(&self) -> usize {
            self.accepted.load(Ordering::SeqCst)
        }

        /// As when skeletald restarts.
        fn drop_all(&self) {
            for s in self.open.lock().unwrap().drain(..) {
                let _ = s.shutdown(std::net::Shutdown::Both);
            }
        }

        fn conns(&self) -> Shared {
            Pool::new(Some(self.socket.clone()))
        }
    }

    fn serve(mut conn: skel_proto::Conn, class: CallerClass) {
        use skel_proto::methods::{FieldInfo, HelloResult, StatusResult, VaultInfo};
        while let Ok(Some(body)) = conn.recv() {
            let req: skel_proto::Request = serde_json::from_slice(&body).unwrap();
            let id = req.id;
            let resp = match req.method.as_str() {
                "hello" => skel_proto::Response::ok(
                    id,
                    &HelloResult {
                        service_version: "test".into(),
                        api: skel_proto::API,
                        caller_class: class,
                        session_id: "s".into(),
                        features: vec![],
                    },
                    0,
                ),
                "status" => skel_proto::Response::ok(
                    id,
                    &StatusResult {
                        initialised: true,
                        locked: false,
                        device: None,
                        chip: None,
                        vaults: vec![],
                        caller_class: class,
                    },
                    0,
                ),
                "item.list" => skel_proto::Response::ok(
                    id,
                    &vec![ItemInfo {
                        vault: "work".into(),
                        name: "github".into(),
                        item_type: "login".into(),
                        env: None,
                        tags: vec![],
                        fields: vec![FieldInfo {
                            name: "password".into(),
                            sealed: true,
                            plain: None,
                            version: Some(1),
                            generate: false,
                        }],
                        flagged: false,
                    }],
                    0,
                ),
                "vault.list" => skel_proto::Response::ok(
                    id,
                    &vec![VaultInfo {
                        id: "vlt_1".into(),
                        name: "work".into(),
                        kind: "home".into(),
                        format: 1,
                        read_only: false,
                        items: 1,
                        sensitive: true,
                    }],
                    0,
                ),
                m => skel_proto::Response::err(
                    id,
                    skel_proto::RpcError::new(Code::Refused, format!("{m}?")),
                ),
            };
            let body = serde_json::to_vec(&resp).unwrap();
            if conn.send(&body, &[]).is_err() {
                return;
            }
        }
    }

    /// Tests don't make themselves non-dumpable (but see
    /// `the_real_seal_makes_a_process_non_dumpable`).
    fn no_seal() -> std::io::Result<()> {
        Ok(())
    }

    #[test]
    fn the_list_loads_then_no_new_connection_is_made() {
        let fake = Fake::start(CallerClass::Popup);
        let shared = fake.conns();
        let Seen::Items(l) = load_sealing(&shared, no_seal) else {
            panic!("no list");
        };
        assert_eq!(l.items.len(), 1);
        assert_eq!(l.items[0].name, "github");
        assert!(l.sensitive.contains("work"));
        // Both connections made before going non-dumpable.
        {
            let c = shared.lock();
            assert!(c.sealed);
            assert_eq!((c.live, c.idle.len()), (2, 2));
        }
        assert_eq!(fake.accepted(), 2);
        // Loading again uses them.
        assert!(matches!(load_sealing(&shared, no_seal), Seen::Items(_)));
        assert_eq!(fake.accepted(), 2);
        assert!(!spent(&shared));
        // skeletald restarts: the popup doesn't dial a connection
        // skeletald couldn't place, and says it's spent.
        fake.drop_all();
        assert!(matches!(load_sealing(&shared, no_seal), Seen::Unreachable));
        assert!(matches!(take(&shared), Err(Failed::Unreachable)));
        assert_eq!(fake.accepted(), 2);
        assert!(spent(&shared));
    }

    #[test]
    fn a_program_that_isnt_the_popup_stays_as_it_was() {
        let fake = Fake::start(CallerClass::Other);
        let shared = fake.conns();
        assert!(matches!(load_sealing(&shared, no_seal), Seen::NotShortcut));
        let c = shared.lock();
        assert!(!c.sealed);
        assert_eq!(c.live, 0);
    }

    #[test]
    fn before_going_non_dumpable_a_lost_skeletald_is_tried_again() {
        let shared = Pool::new(Some("/nonexistent/sock".into()));
        assert!(matches!(load_sealing(&shared, no_seal), Seen::Unreachable));
        assert!(!spent(&shared));
        let none = Pool::new(None);
        assert!(matches!(load_sealing(&none, no_seal), Seen::Unreachable));
        assert!(!spent(&none));
    }

    #[test]
    fn only_an_untraced_status_passes() {
        assert!(!traced("Name:\tskel-popup\nTracerPid:\t0\nUid:\t1000\n"));
        assert!(traced("TracerPid:\t4242\n"));
        assert!(traced("Name:\tskel-popup\n"));
        assert!(traced(""));
    }

    #[test]
    fn a_busy_connection_is_waited_for_not_called_gone() {
        let fake = Fake::start(CallerClass::Popup);
        let shared = fake.conns();
        assert!(matches!(load_sealing(&shared, no_seal), Seen::Items(_)));
        // A value waiting on the prompt, and a reload, hold both.
        let a = take(&shared).unwrap();
        let b = take(&shared).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let s = shared.clone();
        std::thread::spawn(move || tx.send(take(&s).is_ok()).unwrap());
        assert!(rx.recv_timeout(Duration::from_millis(200)).is_err());
        assert!(!spent(&shared));
        keep(&shared, a);
        assert!(rx.recv_timeout(Duration::from_secs(5)).unwrap());
        // Both lost while one waits: it gives up at once.
        let (tx, rx) = std::sync::mpsc::channel();
        let s = shared.clone();
        std::thread::spawn(move || tx.send(take(&s).is_ok()).unwrap());
        assert!(rx.recv_timeout(Duration::from_millis(200)).is_err());
        drop(b);
        shared.lose(&mut shared.lock());
        assert!(rx.recv_timeout(Duration::from_millis(200)).is_err());
        shared.lose(&mut shared.lock());
        assert!(!rx.recv_timeout(Duration::from_secs(5)).unwrap());
        assert!(spent(&shared));
    }

    #[test]
    fn a_popup_that_cant_seal_refuses_to_run() {
        let fake = Fake::start(CallerClass::Popup);
        let shared = fake.conns();
        fn traced() -> std::io::Result<()> {
            Err(std::io::Error::other("another program is tracing this one"))
        }
        assert!(matches!(load_sealing(&shared, traced), Seen::Unsafe(_)));
        let c = shared.lock();
        assert!(!c.sealed);
        assert_eq!((c.live, c.idle.len()), (0, 0));
    }

    /// Runs the real seal in a child test process, since it can't be
    /// undone.
    #[test]
    fn the_real_seal_makes_a_process_non_dumpable() {
        const CHILD: &str = "SKEL_POPUP_SEAL_CHILD";
        if std::env::var_os(CHILD).is_some() {
            seal().unwrap();
            assert_eq!(
                rustix::process::dumpable_behavior().unwrap(),
                rustix::process::DumpableBehavior::NotDumpable
            );
            return;
        }
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "tests::the_real_seal_makes_a_process_non_dumpable",
            ])
            .env(CHILD, "1")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stdout)
        );
        assert!(String::from_utf8_lossy(&out.stdout).contains("1 passed"));
    }

    /// A popup with one login in its list, open, as if skeletald had
    /// answered.
    fn popup_with_login() -> Popup {
        use cosmic::Application;
        use skel_proto::methods::FieldInfo;
        let (mut app, _) = Popup::init(Core::default(), Args::default());
        let item = ItemInfo {
            vault: "work".into(),
            name: "github".into(),
            item_type: "login".into(),
            env: None,
            tags: vec![],
            fields: vec![FieldInfo {
                name: "password".into(),
                sealed: true,
                plain: None,
                version: Some(1),
                generate: false,
            }],
            flagged: false,
        };
        listed(&mut app, item);
        app
    }

    fn listed(app: &mut Popup, item: ItemInfo) {
        app.index = Some(Index::new(vec![item]));
        app.search();
    }

    #[test]
    fn a_shown_value_goes_with_the_item_or_a_change() {
        use cosmic::Application;
        let mut app = popup_with_login();
        let item = app.selected().unwrap().clone();
        assert!(app.open);
        let _ = app.reveal("password".into());
        // Out of the prompt's way.
        assert!(!app.open);
        let n = app.revealing.as_ref().unwrap().0;
        // A late answer for another show does nothing.
        let _ = app.shown(n + 1, Ok(offer("stale")));
        assert!(app.revealed.is_none());
        let _ = app.shown(n, Ok(offer("hunter2")));
        assert!(app.open);
        assert_eq!(app.revealed.as_ref().unwrap().value.as_str(), "hunter2");
        // Opens again on the same item and field.
        assert_eq!(
            app.target.as_ref().unwrap().field.as_deref(),
            Some("password")
        );

        // Searching again clears it.
        listed(&mut app, item.clone());
        let _ = app.update(Message::Query("git".into()));
        assert!(app.revealed.is_none());

        // So does starting a change: a new value would make it old.
        app.revealed = Some(Revealed {
            vault: "work".into(),
            item: "github".into(),
            field: "password".into(),
            value: Zeroizing::new("hunter2".into()),
        });
        let _ = app.edit();
        assert!(app.editing.is_some());
        assert!(app.revealed.is_none());

        // And closing.
        app.revealed = Some(Revealed {
            vault: "work".into(),
            item: "github".into(),
            field: "password".into(),
            value: Zeroizing::new("hunter2".into()),
        });
        let _ = app.hide();
        assert!(app.revealed.is_none());
    }

    #[test]
    fn a_refused_show_stays_closed() {
        let mut app = popup_with_login();
        let _ = app.reveal("password".into());
        let n = app.revealing.as_ref().unwrap().0;
        let _ = app.shown(n, Err(Failed::No));
        assert!(!app.open);
        assert!(app.revealed.is_none() && app.revealing.is_none());
    }

    #[test]
    fn generate_waits_until_nothing_typed_would_be_lost() {
        use cosmic::Application;
        let mut app = popup_with_login();
        let _ = app.edit();
        let _ = app.update(Message::Typed(0, Typed(Zeroizing::new("typed".into()))));
        let _ = app.generate(0);
        assert!(!app.editing.as_ref().unwrap().saving);
        let _ = app.update(Message::Typed(0, Typed(Zeroizing::new(String::new()))));
        let _ = app.generate(0);
        assert!(app.editing.as_ref().unwrap().saving);
    }
}
