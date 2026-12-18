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
//! desktops. It never sees a value here: the list has none.

use std::sync::{Arc, Mutex};

use cosmic::app::{Core, CosmicFlags, Settings, Task};
use cosmic::dbus_activation::Details;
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
use cosmic::{Element, cosmic_theme, theme};
use skel_pick::{Hit, Index, Preview, Shown, Special};
use skel_proto::Client;
use skel_proto::methods::{CallerClass, Empty, ItemInfo, ItemList, ItemListParams, Status};

const ID: &str = "dev.skeletal.Popup";

/// The window's size: fixed, like the design. The list takes the left
/// part; the preview the rest.
const WIDTH: f32 = 720.;
const HEIGHT: f32 = 440.;
const LIST: f32 = 300.;

/// What the popup last heard from skeletald.
#[derive(Debug, Clone, Default)]
enum Seen {
    #[default]
    Loading,
    Items(Arc<Vec<ItemInfo>>),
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
    Hide,
    Layer(LayerEvent, SurfaceId),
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
    /// Counts openings, so an answer to an earlier one is dropped.
    opening: u64,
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
            match c.call::<ItemList>(&ItemListParams::default(), &[]) {
                Ok((items, _)) => Seen::Items(Arc::new(items)),
                Err(_) => continue,
            }
        };
        *slot = Some(c);
        return seen;
    }
    Seen::Unreachable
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
        self.open = true;
        self.opening += 1;
        self.seen = Seen::Loading;
        let window = self.window;
        let surface = cosmic::surface::surface_task(app_layer_shell(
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
        ));
        Task::batch([surface, self.fetch(), text_input::focus(self.input.clone())])
    }

    fn hide(&mut self) -> Task<Message> {
        // Nothing found or typed outlives the popup being open.
        self.query.clear();
        self.hits.clear();
        self.index = None;
        self.sel = 0;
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
            opening: 0,
        };
        // The first run is a press of the shortcut too.
        let task = app.show();
        (app, task)
    }

    fn update(&mut self, message: Message) -> Task<Message> {
        match message {
            Message::Seen(n, _) if !current(self.open, self.opening, n) => {}
            Message::Seen(_, s) => {
                if let Seen::Items(items) = &s {
                    self.index = Some(Index::new(items.as_ref().clone()));
                    self.search();
                } else {
                    self.index = None;
                    self.hits.clear();
                }
                self.seen = s;
            }
            Message::Query(q) => {
                self.query = q;
                self.search();
            }
            Message::Move(by) => {
                if !self.hits.is_empty() {
                    let last = self.hits.len() - 1;
                    self.sel = self.sel.saturating_add_signed(by).min(last);
                }
            }
            Message::Select(i) => {
                if i < self.hits.len() {
                    self.sel = i;
                }
            }
            Message::Hide => return self.hide(),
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
                if self.open {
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
            cosmic::iced::Event::Keyboard(keyboard::Event::KeyPressed { key, .. }) => match key {
                Key::Named(Named::ArrowDown) => Some(Message::Move(1)),
                Key::Named(Named::ArrowUp) => Some(Message::Move(-1)),
                Key::Named(Named::PageDown) => Some(Message::Move(8)),
                Key::Named(Named::PageUp) => Some(Message::Move(-8)),
                Key::Named(Named::Escape) => Some(Message::Hide),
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
        let cosmic_theme::Spacing {
            space_s, space_m, ..
        } = theme::active().cosmic().spacing;

        let search = text_input::search_input("Search", &self.query)
            .id(self.input.clone())
            .on_input(Message::Query)
            .width(Length::Fill)
            .always_active();

        let body: Element<'_, Message> = match &self.seen {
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
        };

        let content = widget::column::with_children(vec![search.into(), body])
            .spacing(space_m)
            .width(Length::Fill)
            .height(Length::Fill);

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
        for r in p.rows {
            let v = match r.shown {
                Shown::Plain(s) => s,
                Shown::Masked => "••••••••".into(),
                Shown::Empty => "—".into(),
            };
            col = col.push(field(r.field, v));
        }
        if let Some(Special::Code { .. }) = p.special {
            col = col.push(field("2FA code".into(), "••• •••".into()));
        }
        if p.more > 0 {
            col = col.push(text::caption(format!("+ {} more", p.more)));
        }
        widget::container(scrollable(col))
            .width(Length::Fill)
            .height(Length::Fill)
            .align_y(Alignment::Start)
            .into()
    }
}

#[cfg(test)]
mod tests {
    use super::current;

    #[test]
    fn only_answers_for_this_opening_count() {
        assert!(current(true, 3, 3));
        assert!(!current(true, 3, 2), "from an earlier opening");
        assert!(!current(false, 3, 3), "closed meanwhile");
        assert!(!current(false, 3, 2));
    }
}
