//! Skeletal's own prompt window on COSMIC (KH-6, K1, V1).
//!
//! skeletald starts this program with one end of a private socket pair as
//! its stdin (see `skel_proto::prompt`). It reads one `Show`, draws it,
//! and sends back one answer: the choice pressed. Closing the window, or
//! Escape, sends nothing, and skeletald counts that as "no".
//!
//! Focus starts on the first choice, which is always the safe one, so
//! Enter on a prompt you didn't expect does nothing harmful.
//!
//! An entry prompt (`Kind::Entry`, "Set value…" in an editor) also has a
//! hidden text field. What is typed there goes back to skeletald by file
//! descriptor with the save choice, never in a message, and Save takes a
//! pointer press like any approval.

use std::sync::{Arc, Mutex};

use cosmic::app::{Core, Settings, Task};
use cosmic::iced::{Event, Length, Limits, Size, Subscription, event, keyboard, window};
use cosmic::widget::{self, button, text};
use cosmic::{ApplicationExt, Element, cosmic_theme, executor};
use skel_proto::Conn;
use skel_proto::prompt::{Kind, Show, client};
use skel_proto::zeroize::Zeroizing;

/// Window size: fixed, so tiling floats it. The width is libcosmic's
/// dialog width.
const WIDTH: f32 = 570.;
/// Tallest the window gets; fits a 768-pixel-high screen with the panel.
const MAX_HEIGHT: f32 = 600.;
/// Icon size beside the title, as in COSMIC's dialogs.
const ICON: u16 = 64;

fn main() -> std::process::ExitCode {
    // Like skeletald: a same-user program can't ptrace this window and
    // answer through its socket (the flag doesn't survive exec, so each
    // program sets its own).
    if let Err(e) =
        rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable)
    {
        eprintln!("skel-prompt: can't stop other programs reading this one's memory ({e})");
        return std::process::ExitCode::from(2);
    }
    // Read what to show before any window exists: a program started by
    // hand, or a bad message, never gets as far as drawing.
    let started = client::from_stdin().and_then(|mut conn| {
        let (show, hash) = client::read_show(&mut conn)?;
        Ok((conn, show, hash))
    });
    let (conn, show, hash) = match started {
        Ok(s) => s,
        Err(e) => {
            eprintln!("skel-prompt: {e}");
            return std::process::ExitCode::from(2);
        }
    };
    let height = height(&show);
    // A fixed size (smallest = largest) is how COSMIC's tiling knows a
    // window is a dialog and floats it (cosmic-comp `is_dialog`), as other
    // tiling compositors do too.
    let size = Size::new(WIDTH, height);
    let settings = Settings::default()
        .size(size)
        .size_limits(Limits::new(size, size))
        .resizable(None)
        .exit_on_close(true);
    let flags = Flags(Arc::new(Mutex::new(Some(Pending { conn, show, hash }))));
    match cosmic::app::run::<Prompt>(settings, flags) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("skel-prompt: {e}");
            std::process::ExitCode::from(1)
        }
    }
}

/// The window's height for what it shows. Its size is fixed (see `main`),
/// so this makes room ahead of time, by a rough count of wrapped lines,
/// up to [`MAX_HEIGHT`]. Past that the text scrolls; the buttons never
/// leave the window (see `view`).
fn height(show: &Show) -> f32 {
    // Characters per line in the text column, beside the icon (about 440
    // pixels: 14-pixel text averages 7 pixels a letter, mono 8.4).
    const BODY: usize = 60;
    const MONO: usize = 52;
    // libcosmic's sizes (default spacing; `text::title3`, `body`,
    // `caption`, `monotext` line heights), as laid out in `view`.
    const PAD: f32 = 24.; // space_m, above and below
    const GAP: f32 = 16.; // space_s, between blocks
    const TITLE: f32 = 36. + 8.; // title3, then space_xxs
    const BODY_LINE: f32 = 21.;
    const MONO_LINE: f32 = 20.;
    const CAPTION: f32 = 17.;
    const BUTTONS: f32 = 32. + 32.; // space_l gap, then space_l buttons
    const FIELD: f32 = 32.; // a text input, then space_s above it
    let mut text = TITLE + GAP + CAPTION;
    if show.kind == Kind::Entry {
        text += GAP + FIELD;
    }
    if let Some(d) = &show.detail {
        text += BODY_LINE * lines(d, BODY);
    }
    if let Some(c) = &show.command {
        text += GAP + 2. * GAP + MONO_LINE * lines(c, MONO);
        if !c.is_ascii() {
            text += CAPTION;
        }
    }
    if !show.names.is_empty() {
        text += GAP + MONO_LINE * lines(&show.names.join("  "), MONO);
    }
    // The icon beside the text is the shortest the text row gets.
    (2. * PAD + text.max(f32::from(ICON)) + BUTTONS).min(MAX_HEIGHT)
}

/// Lines `s` takes when wrapped at `per` characters, counting each of its
/// own lines (a command may hold newlines).
fn lines(s: &str, per: usize) -> f32 {
    s.split('\n')
        .map(|l| l.chars().count().div_ceil(per).max(1))
        .sum::<usize>() as f32
}

/// What `main` read, handed to the window once.
struct Pending {
    conn: Conn,
    show: Show,
    hash: String,
}

#[derive(Clone)]
struct Flags(Arc<Mutex<Option<Pending>>>);

// `Debug` by hand: `Typed` holds what you typed, which never prints.
#[derive(Clone)]
enum Message {
    Choose(usize),
    Close,
    /// The window got keyboard focus.
    Focused,
    /// Enter was pressed (the only key that presses a button).
    Key,
    /// Whether the safe choice had focus when Enter was pressed.
    KeyOnSafe(bool),
    /// The hidden field changed (entry prompts only).
    Typed(String),
    /// Show or hide what's in the field.
    Reveal,
}

impl std::fmt::Debug for Message {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Message::Choose(i) => write!(f, "Choose({i})"),
            Message::Close => f.write_str("Close"),
            Message::Focused => f.write_str("Focused"),
            Message::Key => f.write_str("Key"),
            Message::KeyOnSafe(on) => write!(f, "KeyOnSafe({on})"),
            Message::Typed(_) => f.write_str("Typed(..)"),
            Message::Reveal => f.write_str("Reveal"),
        }
    }
}

struct Prompt {
    core: Core,
    show: Show,
    hash: String,
    conn: Option<Conn>,
    first: widget::Id,
    /// A key tried to press a choice that needs a click: say so.
    hint: bool,
    /// The hidden field (entry prompts only) and its id. Each new text
    /// wipes the one before (libcosmic's text input keeps its own copy,
    /// which this program can't wipe: it goes when the process exits,
    /// right after the answer).
    value: Zeroizing<String>,
    field: widget::Id,
    /// Whether the field shows what's typed (it starts hidden).
    shown: bool,
}

impl cosmic::Application for Prompt {
    type Executor = executor::Default;
    type Flags = Flags;
    type Message = Message;

    const APP_ID: &'static str = "dev.skeletal.Prompt";

    fn core(&self) -> &Core {
        &self.core
    }

    fn core_mut(&mut self) -> &mut Core {
        &mut self.core
    }

    fn init(core: Core, flags: Flags) -> (Self, Task<Message>) {
        let p = flags
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
            // `run` builds the app once; a second build would be a bug.
            .unwrap_or_else(|| std::process::exit(2));
        let first = widget::Id::unique();
        let mut app = Prompt {
            core,
            show: p.show,
            hash: p.hash,
            conn: Some(p.conn),
            first: first.clone(),
            hint: false,
            value: Zeroizing::new(String::new()),
            field: widget::Id::unique(),
            shown: false,
        };
        let title = match app.show.kind {
            Kind::Confirm => "Skeletal",
            Kind::Approve => "Skeletal: approve",
            Kind::Entry => "Skeletal: set a value",
        };
        // A dialog has no title bar: the window is all dialog, as in
        // COSMIC's own. The title still names it in the window switcher.
        app.core.window.show_headerbar = false;
        let mut tasks = vec![app.start_focus()];
        if let Some(id) = app.core.main_window_id() {
            tasks.push(app.set_window_title(title.into(), id));
            // Ask for keyboard focus, so the prompt can be answered without
            // the mouse. On COSMIC this is an xdg-activation request, which
            // cosmic-comp grants to unsandboxed programs; elsewhere it may
            // only mark the window as wanting attention.
            tasks.push(window::request_user_attention(
                id,
                Some(window::UserAttention::Critical),
            ));
        }
        (app, Task::batch(tasks))
    }

    fn update(&mut self, message: Message) -> Task<Message> {
        match message {
            Message::Choose(i) => {
                // One answer, then gone. If it can't be sent, skeletald sees
                // the socket close, which is also "no"; the exit status and
                // stderr say what went wrong (never the choice or the text).
                let (Some(mut conn), Some(c)) = (self.conn.take(), self.show.choices.get(i)) else {
                    eprintln!("skel-prompt: no such choice");
                    std::process::exit(1);
                };
                // An entry prompt's save choice sends the value with it (and
                // never sends an empty one: the button is off until then).
                let entry = self.show.kind == Kind::Entry && i == 1;
                if entry && self.value.is_empty() {
                    self.conn = Some(conn);
                    return Task::none();
                }
                let sent = if entry {
                    client::answer_value(
                        &mut conn,
                        &self.show,
                        &self.hash,
                        &c.id,
                        self.value.as_bytes(),
                    )
                } else {
                    client::answer(&mut conn, &self.show, &self.hash, &c.id)
                };
                if let Err(e) = sent {
                    eprintln!("skel-prompt: couldn't send the answer ({})", e.kind());
                    std::process::exit(1);
                }
                // Exit right away: that ends the copies this program can't
                // wipe (the text input's own). While it runs, other
                // programs can't read its memory (non-dumpable, see
                // `main`).
                std::process::exit(0);
            }
            Message::Typed(v) => {
                self.value = Zeroizing::new(v);
                Task::none()
            }
            Message::Reveal => {
                self.shown = !self.shown;
                Task::none()
            }
            Message::Close => std::process::exit(0),
            // Each time the window gets focus, it lands on the safe choice,
            // so Enter after switching back never picks a risky one.
            // (On an entry prompt it lands on the field instead.)
            Message::Focused => self.start_focus(),
            // A key press on the safe choice answers it (see `view`); on
            // any other, nothing happens, so explain why.
            Message::Key => {
                cosmic::iced::runtime::widget::operation::is_focused(self.first.clone())
                    .map(|on| cosmic::Action::App(Message::KeyOnSafe(on)))
            }
            Message::KeyOnSafe(on) => {
                self.hint |= !on;
                Task::none()
            }
        }
    }

    fn subscription(&self) -> Subscription<Message> {
        event::listen_with(|e, _, _| match e {
            Event::Window(window::Event::Focused) => Some(Message::Focused),
            Event::Keyboard(keyboard::Event::KeyPressed {
                key: keyboard::Key::Named(keyboard::key::Named::Enter),
                ..
            }) => Some(Message::Key),
            _ => None,
        })
    }

    fn on_escape(&mut self) -> Task<Message> {
        self.update(Message::Close)
    }

    fn view(&self) -> Element<'_, Message> {
        // The same layout as libcosmic's `widget::dialog` (polkit, "Save
        // changes?"): icon left of title, body and controls; the safe
        // choice alone on the left, the rest on the right. That widget
        // draws its own card, which inside a window would be a box in a
        // box, so the window itself is the card here.
        let cosmic_theme::Spacing {
            space_l,
            space_m,
            space_s,
            space_xxs,
            ..
        } = cosmic::theme::active().cosmic().spacing;
        let s = &self.show;

        let mut col = widget::column::with_capacity(8)
            .push(text::title3(s.title.as_str()))
            .push(widget::space::vertical().height(space_xxs));
        if let Some(d) = &s.detail {
            col = col.push(text::body(d.as_str()));
        }
        if let Some(cmd) = &s.command {
            col = col.push(widget::space::vertical().height(space_s)).push(
                widget::container(text::monotext(cmd.as_str()))
                    .padding(space_s)
                    .width(Length::Fill)
                    .class(cosmic::theme::Container::Card),
            );
            // Look-alike letters (Cyrillic `а` for `a`) draw like the real
            // ones; say so when there are any.
            if !cmd.is_ascii() {
                col = col.push(text::caption("Contains non-ASCII characters"));
            }
        }
        if !s.names.is_empty() {
            col = col
                .push(widget::space::vertical().height(space_s))
                .push(text::monotext(s.names.join("  ")));
        }
        if s.kind == Kind::Entry {
            // Typing and pasting work; copying out of it doesn't while it's
            // hidden. Enter here does nothing: Save takes a click.
            let field = widget::secure_input(
                "Value",
                self.value.as_str(),
                Some(Message::Reveal),
                !self.shown,
            )
            .id(self.field.clone())
            .on_input(Message::Typed);
            col = col
                .push(widget::space::vertical().height(space_s))
                .push(field);
        }
        col = col
            .push(widget::space::vertical().height(space_s))
            .push(text::caption(s.from.as_str()));

        let icon = widget::icon::from_name(icon_name(&s.choices))
            .size(ICON)
            .icon();
        let content = widget::row::with_capacity(2)
            .spacing(space_s)
            .push(icon)
            .push(col.width(Length::Fill));

        let mut buttons = widget::row::with_capacity(s.choices.len() + 3)
            .spacing(space_xxs)
            .align_y(cosmic::iced::Alignment::Center);
        for (i, (c, look)) in s.choices.iter().zip(looks(&s.choices)).enumerate() {
            let class = match look.style {
                Style::Destructive => cosmic::theme::Button::Destructive,
                Style::Suggested => cosmic::theme::Button::Suggested,
                Style::Standard => cosmic::theme::Button::Standard,
            };
            // Drawn like libcosmic's text buttons (`button::standard`),
            // which only take `on_press`.
            let label = widget::row::with_capacity(1)
                .push(
                    text(c.label.as_str())
                        .size(14)
                        .line_height(cosmic::iced::widget::text::LineHeight::Absolute(20.into())),
                )
                .padding([0, space_s])
                .height(Length::Fixed(space_l.into()))
                .align_y(cosmic::iced::Alignment::Center);
            let mut b = button::custom(label).padding(0).class(class);
            if look.focus {
                b = b.id(self.first.clone());
            }
            // Only the safe choice answers to Enter (and to a screen
            // reader's "click"): libcosmic sends both to `on_press`. Every
            // other choice needs a pointer press (`on_press_down`), since
            // other programs can type into this window (Q1).
            let empty = s.kind == Kind::Entry && i == 1 && self.value.is_empty();
            let b = if empty {
                b
            } else if look.keys {
                b.on_press(Message::Choose(i))
            } else {
                b.on_press_down(Message::Choose(i))
            };
            buttons = buttons.push(b);
            if i == 0 {
                buttons = buttons.push(widget::space::horizontal());
                if self.hint {
                    buttons = buttons
                        .push(text::caption(match s.kind {
                            Kind::Entry => "Click to save",
                            _ => "Click to approve",
                        }))
                        .push(widget::space::horizontal().width(Length::Fixed(space_xxs.into())));
                }
            }
        }

        widget::container(
            // The text scrolls when it doesn't fit, so the end of a long
            // command can always be read, and the buttons always show.
            widget::column::with_capacity(2)
                .spacing(space_l)
                .push(widget::scrollable(content).height(Length::Fill))
                .push(buttons),
        )
        .padding(space_m)
        .width(Length::Fill)
        .height(Length::Fill)
        .into()
    }
}

impl Prompt {
    /// Where focus goes when the window opens or comes back: the field on
    /// an entry prompt, the safe choice otherwise.
    fn start_focus(&self) -> Task<Message> {
        match self.show.kind {
            Kind::Entry => widget::text_input::focus(self.field.clone()),
            _ => button::focus(self.first.clone()),
        }
    }
}

/// The icon beside the title: a warning when any choice is risky (purge,
/// delete), a key otherwise, as in COSMIC's own dialogs.
fn icon_name(choices: &[skel_proto::prompt::Choice]) -> &'static str {
    if choices.iter().any(|c| c.danger) {
        "dialog-warning-symbolic"
    } else {
        "dialog-password-symbolic"
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Style {
    Standard,
    Suggested,
    Destructive,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Look {
    style: Style,
    focus: bool,
    /// Enter can choose it; otherwise only a pointer press can.
    keys: bool,
}

/// How each choice is drawn, in order: the first, which `Show::check`
/// makes sure is safe, has focus; risky ones are destructive; `primary`
/// only colours a button.
fn looks(choices: &[skel_proto::prompt::Choice]) -> Vec<Look> {
    choices
        .iter()
        .enumerate()
        .map(|(i, c)| Look {
            style: if c.danger {
                Style::Destructive
            } else if c.primary {
                Style::Suggested
            } else {
                Style::Standard
            },
            focus: i == 0 && !c.danger,
            keys: i == 0 && !c.danger,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use skel_proto::prompt::Choice;

    fn choice(id: &str, primary: bool, danger: bool) -> Choice {
        Choice {
            id: id.into(),
            label: id.into(),
            primary,
            danger,
        }
    }

    #[test]
    fn focus_is_on_the_safe_first_choice_only() {
        let l = looks(&[choice("cancel", false, false), choice("purge", false, true)]);
        assert_eq!(
            l,
            vec![
                Look {
                    style: Style::Standard,
                    focus: true,
                    keys: true,
                },
                Look {
                    style: Style::Destructive,
                    focus: false,
                    keys: false,
                },
            ]
        );
        let l = looks(&[choice("deny", false, false), choice("session", true, false)]);
        assert!(l[0].focus && !l[1].focus);
        // Approving takes a pointer press: Enter only ever denies.
        assert!(l[0].keys && !l[1].keys);
        assert_eq!(l[1].style, Style::Suggested);
        // A risky first choice never gets focus, even if one slips past.
        assert!(!looks(&[choice("purge", false, true)])[0].focus);
        assert!(!looks(&[choice("purge", false, true)])[0].keys);
    }

    #[test]
    fn height_counts_lines_and_stops_at_the_screen() {
        assert_eq!(lines("abc", 52), 1.);
        assert_eq!(lines("a\nb\nc", 52), 3.);
        assert_eq!(lines(&"é".repeat(60), 52), 2.);
        let show = |cmd: String| Show {
            version: skel_proto::prompt::VERSION,
            id: "p1".into(),
            kind: Kind::Approve,
            title: "claude wants to run this".into(),
            detail: None,
            command: Some(cmd),
            names: vec![],
            from: "claude".into(),
            choices: vec![choice("deny", false, false)],
        };
        let short = height(&show("deploy".into()));
        // Padding, title, gap, one-line card, gap, "from", gap, buttons:
        // no room left over.
        assert_eq!(short, 48. + 44. + 16. + 52. + 16. + 17. + 64.);
        let tall = height(&show("x\n".repeat(8)));
        assert!(tall > short);
        assert_eq!(height(&show("x\n".repeat(200))), MAX_HEIGHT);
    }

    #[test]
    fn an_entry_prompt_makes_room_for_its_field() {
        let mut show = Show {
            version: skel_proto::prompt::VERSION,
            id: "p1".into(),
            kind: Kind::Confirm,
            title: "Value for work/api".into(),
            detail: None,
            command: None,
            names: vec![],
            from: "skel-lsp".into(),
            choices: vec![choice("cancel", false, false), choice("save", true, false)],
        };
        let plain = height(&show);
        show.kind = Kind::Entry;
        assert_eq!(height(&show), plain + 16. + 32.);
        // Save is never reachable by keys.
        assert!(!looks(&show.choices)[1].keys);
    }
}
