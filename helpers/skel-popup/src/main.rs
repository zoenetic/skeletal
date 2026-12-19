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
//! knows it by its installed path, and only when COSMIC started it from
//! the shortcut. Run any other way, it says so and does nothing. Search
//! and the preview's rules live in `skel-pick`, shared with other
//! desktops. The list has no values: Enter asks skeletald for one.
//!
//! A copied value is served from here, never handed to a clipboard
//! tool: the popup offers it to whoever pastes, marked for clipboard
//! managers to skip, and wipes it after 30 seconds.
//!
//! Ctrl+E changes the fields shown, in place (J10): plain ones start
//! filled in, sealed ones start empty and stay as they are unless typed
//! over. Enter saves, Esc puts it back. Anything else about an item is
//! changed in the editor.

use std::borrow::Cow;
use std::collections::{BTreeMap, HashSet};
use std::sync::{Arc, Mutex};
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
    Base, CallerClass, Empty, GetTo, ItemCode, ItemGet, ItemGetParams, ItemInfo, ItemList,
    ItemListParams, ItemPut, ItemPutParams, Status, VaultList,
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

/// Single-instance arguments: none yet.
#[derive(Debug, Clone, Default)]
struct Args;

impl CosmicFlags for Args {
    type SubCommand = String;
    type Args = Vec<String>;
}

/// One connection, kept while the popup runs; made again if skeletald
/// restarts or drops it.
type Shared = Arc<Mutex<Option<Client>>>;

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
}

fn main() -> cosmic::iced::Result {
    let settings = Settings::default()
        .no_main_window(true)
        .exit_on_close(false);
    cosmic::app::run_single_instance::<Popup>(settings, Args)
}

/// Connects as this user's popup. Refuses a socket another user owns.
fn connect() -> Result<Client, Seen> {
    let path = skel_proto::paths::socket().ok_or(Seen::Unreachable)?;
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
    Ok(c)
}

/// Asks skeletald for the items, on the connection kept in `shared`.
/// A connection that fails is dropped and made once more.
fn load(shared: &Shared) -> Seen {
    let mut slot = shared.lock().unwrap_or_else(|e| e.into_inner());
    for _ in 0..2 {
        let mut c = match slot.take() {
            Some(c) => c,
            None => match connect() {
                Ok(c) => c,
                Err(seen) => return seen,
            },
        };
        let Ok((status, _)) = c.call::<Status>(&Empty {}, &[]) else {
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
                _ => continue,
            }
        };
        *slot = Some(c);
        return seen;
    }
    Seen::Unreachable
}

/// Takes the kept connection out, or makes one. It's taken, not
/// locked, for the call: a sensitive vault's prompt can take a while,
/// and the list can still load on a connection of its own meanwhile.
fn take(shared: &Shared) -> Result<Client, Failed> {
    let taken = shared.lock().unwrap_or_else(|e| e.into_inner()).take();
    match taken {
        Some(c) => Ok(c),
        None => connect().map_err(|_| Failed::Unreachable),
    }
}

/// Puts a connection back, unless the list made its own meanwhile.
fn keep(shared: &Shared, c: Client) {
    let mut slot = shared.lock().unwrap_or_else(|e| e.into_inner());
    if slot.is_none() {
        *slot = Some(c);
    }
}

/// What an error means here. Keeps the connection unless it was lost.
fn failed(shared: &Shared, c: Client, e: &skel_proto::RpcError) -> Failed {
    let f = match e.kind() {
        Some(Code::Locked) => Failed::Locked,
        Some(Code::NotFound) => Failed::Gone,
        Some(Code::Conflict) => Failed::Conflict,
        Some(Code::ReadOnly) => Failed::ReadOnly,
        // A lost connection: make a new one next time.
        Some(Code::Internal) | None => return Failed::Unreachable,
        Some(_) => Failed::No,
    };
    keep(shared, c);
    f
}

/// Asks skeletald for `path`'s value for the clipboard, or with `code`
/// the current 2FA code from it. Never asked twice: a sensitive vault's
/// prompt would show again.
fn get(shared: &Shared, path: String, code: bool) -> Result<Offer, Failed> {
    let mut c = take(shared)?;
    let params = ItemGetParams {
        path,
        to: GetTo::Clipboard,
    };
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
        // Typed values go with it.
        self.editing = None;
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
        destroy_layer_surface(self.window)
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
        let (field, code) = match p.primary {
            Some(Action::Copy { field }) => (field, false),
            Some(Action::CopyCode { field }) => (field, true),
            None => return Task::none(),
        };
        let path = format!("{}/{}#{}", it.vault, it.name, field);
        let sensitive = self.sensitive.contains(&it.vault);
        let shared = self.conn.clone();
        self.asked += 1;
        let n = self.asked;
        let ask = Task::perform(
            async move {
                tokio::task::spawn_blocking(move || get(&shared, path, code))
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
        let clear = Task::perform(
            async move {
                let _ = tokio::task::spawn_blocking(move || {
                    std::thread::sleep(CLEAR_AFTER);
                    wipe.wipe();
                })
                .await;
            },
            |()| cosmic::Action::None,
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
                return Task::none();
            }
            Settled::Locked => {
                self.copying = Copying::Idle;
                self.seen = Seen::Locked;
                self.index = None;
                self.hits.clear();
                return Task::none();
            }
            Settled::Note(f) => {
                self.copying = Copying::Idle;
                self.note = Some(says(f));
                return Task::none();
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
        if self.editing.is_some() || !matches!(self.copying, Copying::Idle) {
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
        self.editing = Some(Editing {
            vault,
            item,
            fields,
            saving: false,
        });
        text_input::focus(first)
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

    fn init(mut core: Core, _: Args) -> (Self, Task<Message>) {
        core.set_keyboard_nav(false);
        let mut app = Popup {
            core,
            window: SurfaceId::unique(),
            open: false,
            conn: Arc::default(),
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
        };
        // The first run is a press of the shortcut too.
        let task = app.show();
        (app, task)
    }

    fn update(&mut self, message: Message) -> Task<Message> {
        match message {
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
                self.search();
            }
            Message::Move(by) => {
                if self.editing.is_none() && !self.hits.is_empty() {
                    let last = self.hits.len() - 1;
                    self.sel = self.sel.saturating_add_signed(by).min(last);
                    self.note = None;
                }
            }
            Message::Select(i) => {
                if self.editing.is_none() && i < self.hits.len() {
                    self.sel = i;
                    self.note = None;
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
                    self.show()
                }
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
            Seen::Unreachable => centred("Skeletal isn't running"),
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

    fn preview(&self) -> Element<'_, Message> {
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
        let field = |label: String, value: String| -> Element<'_, Message> {
            widget::column::with_children(vec![
                text::caption(label).into(),
                text::body(value).into(),
            ])
            .padding([space_xxs, 0, 0, 0])
            .into()
        };
        if let Some(e) = &self.editing {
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
                col = col.push(
                    widget::column::with_children(vec![
                        text::caption(f.name.as_str()).into(),
                        input.into(),
                    ])
                    .spacing(space_xxs)
                    .padding([space_xxs, 0, 0, 0]),
                );
            }
        } else {
            for r in p.rows {
                let v = match r.shown {
                    Shown::Plain(s) => s,
                    Shown::Masked => "••••••••".into(),
                    Shown::Empty => "—".into(),
                };
                col = col.push(field(r.field, v));
            }
        }
        if let Some(Special::Code { .. }) = p.special {
            col = col.push(field("2FA code".into(), "••• •••".into()));
        }
        if p.more > 0 {
            col = col.push(text::caption(format!("+ {} more", p.more)));
        }
        // What Enter does, or what it just did.
        let foot = match (self.note, &p.primary) {
            (Some(n), _) => Some(n.to_owned()),
            (None, _) if p.flagged => None,
            (None, _) if self.editing.is_some() => Some("Enter saves · Esc cancels".to_owned()),
            (None, Some(Action::Copy { field })) => {
                Some(format!("Enter copies {field} · Ctrl+E changes"))
            }
            (None, Some(Action::CopyCode { .. })) => {
                Some("Enter copies the 2FA code · Ctrl+E changes".to_owned())
            }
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
    fn typed_text_is_never_printed() {
        let m = Message::Typed(0, Typed(Zeroizing::new("hunter2".into())));
        assert!(!format!("{m:?}").contains("hunter2"));
    }
}
