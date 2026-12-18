//! Skeletal's COSMIC panel applet (layout A6, canvas row "COSMIC applet:
//! layout options").
//!
//! Laid out like COSMIC's own network and sound applets: a status row with
//! the Lock button, then sections that fold. It only ever sees what
//! `applet.state` gives a helper (lock state and which agents ran where),
//! never values or the log itself; skeletald knows it by its path.

mod shortcut;

use std::time::Duration;

use cosmic::app::{Core, Task};
use cosmic::applet::{menu_button, padded_control};
use cosmic::iced::window::Id;
use cosmic::iced::{Alignment, Length, Rectangle, Subscription};
use cosmic::surface::action::{app_popup, destroy_popup};
use cosmic::widget::{self, button, divider, icon, text};
use cosmic::{Element, iced};
use skel_proto::Client;
use skel_proto::methods::{AgentActivity, AppletState, AppletStateGet, Empty, Lock, Status};

const ID: &str = "dev.skeletal.Applet";

/// How often the applet asks skeletald. With the popup closed it asks only
/// for the lock state (cheap), so the icon follows a lock from the
/// terminal; the agent summary, which reads the log, only while open.
const POLL: Duration = Duration::from_secs(5);

/// The popup's width, the same in every state.
const WIDTH: f32 = 360.;

fn main() -> iced::Result {
    cosmic::applet::run::<Applet>(())
}

/// What the applet last heard from skeletald.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
enum Seen {
    /// Not asked yet.
    #[default]
    Nothing,
    /// skeletald isn't running, or refused us.
    Unreachable,
    State(AppletState),
}

#[derive(Default)]
struct Applet {
    core: Core,
    popup: Option<Id>,
    seen: Seen,
    agents_open: bool,
}

#[derive(Debug, Clone)]
enum Message {
    Tick,
    /// A background job finished with nothing to show.
    Settled,
    Seen(Seen),
    /// Lock state only: (initialised, locked), or None if unreachable.
    Locked(Option<(bool, bool)>),
    Lock,
    /// Opens the popup and fetches its contents at once.
    Open(cosmic::surface::Action<Message>),
    ToggleAgents,
    PopupClosed(Id),
    Surface(cosmic::surface::Action<Message>),
}

/// Connects as this user's helper. Refuses a socket another user owns.
fn connect() -> Option<Client> {
    let path = skel_proto::paths::socket()?;
    let stream = std::os::unix::net::UnixStream::connect(path).ok()?;
    let peer = rustix::net::sockopt::socket_peercred(&stream).ok()?;
    if peer.uid != rustix::process::getuid() {
        return None;
    }
    let mut c = Client::from_stream(stream);
    c.hello("skel-applet", env!("CARGO_PKG_VERSION")).ok()?;
    Some(c)
}

fn fetch() -> Seen {
    connect()
        .and_then(|mut c| c.call::<AppletStateGet>(&Empty {}, &[]).ok())
        .map_or(Seen::Unreachable, |(s, _)| Seen::State(s))
}

fn status() -> Option<(bool, bool)> {
    let (s, _) = connect()?.call::<Status>(&Empty {}, &[]).ok()?;
    Some((s.initialised, s.locked))
}

fn lock() -> Seen {
    if let Some(mut c) = connect() {
        let _ = c.call::<Lock>(&Empty {}, &[]);
    }
    fetch()
}

/// Runs a blocking call off the UI thread.
fn blocking<T: Send + 'static>(f: fn() -> T, failed: T, then: fn(T) -> Message) -> Task<Message> {
    Task::perform(
        async move { tokio::task::spawn_blocking(f).await.unwrap_or(failed) },
        move |r| cosmic::Action::App(then(r)),
    )
}

fn full(f: fn() -> Seen) -> Task<Message> {
    blocking(f, Seen::Unreachable, Message::Seen)
}

impl cosmic::Application for Applet {
    type Executor = cosmic::SingleThreadExecutor;
    type Flags = ();
    type Message = Message;
    const APP_ID: &'static str = ID;

    fn core(&self) -> &Core {
        &self.core
    }

    fn core_mut(&mut self) -> &mut Core {
        &mut self.core
    }

    fn init(core: Core, _flags: ()) -> (Self, Task<Message>) {
        let app = Applet {
            core,
            agents_open: true,
            ..Default::default()
        };
        let start = Task::batch([
            blocking(status, None, Message::Locked),
            blocking(shortcut::ensure, (), |()| Message::Settled),
        ]);
        (app, start)
    }

    fn on_close_requested(&self, id: Id) -> Option<Message> {
        Some(Message::PopupClosed(id))
    }

    fn subscription(&self) -> Subscription<Message> {
        iced::time::every(POLL).map(|_| Message::Tick)
    }

    fn update(&mut self, message: Message) -> Task<Message> {
        match message {
            Message::Tick if self.popup.is_some() => return full(fetch),
            Message::Tick => return blocking(status, None, Message::Locked),
            Message::Settled => {}
            Message::Seen(s) => self.seen = s,
            Message::Locked(None) => self.seen = Seen::Unreachable,
            Message::Locked(Some((initialised, locked))) => match &mut self.seen {
                Seen::State(s) => (s.initialised, s.locked) = (initialised, locked),
                seen => {
                    *seen = Seen::State(AppletState {
                        initialised,
                        locked,
                        agents: vec![],
                        runs_today: 0,
                        log_broken: false,
                    })
                }
            },
            Message::Lock => return full(lock),
            Message::Open(a) => {
                return Task::batch([
                    cosmic::task::message(cosmic::Action::Surface(a)),
                    full(fetch),
                ]);
            }
            Message::ToggleAgents => self.agents_open = !self.agents_open,
            Message::PopupClosed(id) => {
                if self.popup == Some(id) {
                    self.popup = None;
                }
            }
            Message::Surface(a) => return cosmic::task::message(cosmic::Action::Surface(a)),
        }
        Task::none()
    }

    fn view(&self) -> Element<'_, Message> {
        let open = self.popup;
        let btn = self
            .core
            .applet
            .icon_button(panel_icon(&self.seen))
            .on_press_with_rectangle(move |offset, bounds| match open {
                Some(id) => Message::Surface(destroy_popup(id)),
                None => Message::Open(app_popup::<Applet>(
                    |_| Default::default(),
                    move |state: &mut Applet| {
                        let id = Id::unique();
                        state.popup = Some(id);
                        let main = state.core.main_window_id().unwrap_or(Id::NONE);
                        let mut s = state
                            .core
                            .applet
                            .get_popup_settings(main, id, None, None, None);
                        s.positioner.anchor_rect = Rectangle {
                            x: (bounds.x - offset.x) as i32,
                            y: (bounds.y - offset.y) as i32,
                            width: bounds.width as i32,
                            height: bounds.height as i32,
                        };
                        s
                    },
                    Some(Box::new(|state: &Applet| {
                        Element::from(state.core.applet.popup_container(state.popup_view()))
                            .map(cosmic::Action::App)
                    })),
                )),
            });
        Element::from(self.core.applet.applet_tooltip::<Message>(
            btn,
            "Skeletal",
            self.popup.is_some(),
            Message::Surface,
            None,
        ))
    }

    fn view_window(&self, _id: Id) -> Element<'_, Message> {
        self.popup_view()
    }

    fn style(&self) -> Option<iced::theme::Style> {
        Some(cosmic::applet::style())
    }
}

fn panel_icon(seen: &Seen) -> &'static str {
    match seen {
        Seen::State(s) if s.initialised && !s.locked => "changes-allow-symbolic",
        _ => "changes-prevent-symbolic",
    }
}

impl Applet {
    fn popup_view(&self) -> Element<'_, Message> {
        let mut col = widget::column::with_capacity(6)
            .padding([8, 0])
            .width(Length::Fixed(WIDTH));
        let s = match &self.seen {
            Seen::State(s) => s,
            Seen::Nothing => return col.into(),
            Seen::Unreachable => {
                return col
                    .push(padded_control(text::body("Skeletal isn't running")))
                    .into();
            }
        };
        if !s.initialised {
            return col
                .push(padded_control(text::body("Not set up yet")))
                .into();
        }

        // Status row: state on the left, Lock on the right.
        let (state, icon_name) = if s.locked {
            ("Locked", "changes-prevent-symbolic")
        } else {
            ("Unlocked", "changes-allow-symbolic")
        };
        let mut status = widget::row::with_capacity(4)
            .spacing(8)
            .align_y(Alignment::Center)
            .push(icon::from_name(icon_name).size(20).symbolic(true))
            .push(text::heading(state))
            .push(widget::space::horizontal());
        if !s.locked {
            status = status.push(button::standard("Lock").on_press(Message::Lock));
        }
        col = col.push(padded_control(status));

        if s.log_broken {
            col = col.push(padded_control(text::caption(
                "The activity log is damaged. Run skel log to see where.",
            )));
        }

        // Agents section, folded like COSMIC's own lists.
        col = col.push(padded_control(divider::horizontal::default()));
        let label = match s.runs_today {
            0 => "No agent runs today".to_string(),
            1 => "Agents · 1 run today".to_string(),
            n => format!("Agents · {n} runs today"),
        };
        if s.agents.is_empty() {
            return col.push(padded_control(text::body(label))).into();
        }
        let arrow = if self.agents_open {
            "go-down-symbolic"
        } else {
            "go-next-symbolic"
        };
        col = col.push(
            menu_button(
                widget::row::with_capacity(3)
                    .align_y(Alignment::Center)
                    .push(text::body(label))
                    .push(widget::space::horizontal())
                    .push(icon::from_name(arrow).size(16).symbolic(true)),
            )
            .on_press(Message::ToggleAgents),
        );
        if self.agents_open {
            for a in &s.agents {
                col = col.push(padded_control(agent_row(a)));
            }
        }
        col.into()
    }
}

fn agent_row(a: &AgentActivity) -> Element<'_, Message> {
    let runs = if a.runs == 1 {
        "1 run".to_string()
    } else {
        format!("{} runs", a.runs)
    };
    widget::row::with_capacity(3)
        .spacing(8)
        .align_y(Alignment::Center)
        .push(
            widget::column::with_capacity(2)
                .push(text::body(a.agent.as_str()))
                .push(text::caption(short_folder(&a.folder))),
        )
        .push(widget::space::horizontal())
        .push(text::caption(runs))
        .into()
}

/// The folder as people say it: `~/rnd/scrape`, not `/home/oz/rnd/scrape`.
fn short_folder(folder: &str) -> String {
    let home = std::env::var("HOME").unwrap_or_default();
    match folder.strip_prefix(home.as_str()) {
        Some(rest) if !home.is_empty() && (rest.is_empty() || rest.starts_with('/')) => {
            format!("~{rest}")
        }
        _ => folder.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_panel_icon_is_open_only_when_unlocked() {
        let state = |initialised, locked| {
            Seen::State(AppletState {
                initialised,
                locked,
                agents: vec![],
                runs_today: 0,
                log_broken: false,
            })
        };
        assert_eq!(panel_icon(&state(true, false)), "changes-allow-symbolic");
        for s in [
            state(true, true),
            state(false, false),
            Seen::Unreachable,
            Seen::Nothing,
        ] {
            assert_eq!(panel_icon(&s), "changes-prevent-symbolic");
        }
    }
}
