//! Skeletal's own prompt window on COSMIC (KH-6, K1, V1).
//!
//! skeletald starts this program with one end of a private socket pair as
//! its stdin (see `skel_proto::prompt`). It reads one `Show`, draws it,
//! and sends back one answer: the choice pressed. Closing the window, or
//! Escape, sends nothing, and skeletald counts that as "no".
//!
//! Focus starts on the first choice, which is always the safe one, so
//! Enter on a prompt you didn't expect does nothing harmful.

use std::sync::{Arc, Mutex};

use cosmic::app::{Core, Settings, Task};
use cosmic::iced::{Alignment, Length, Limits, Size};
use cosmic::widget::{self, button, text};
use cosmic::{ApplicationExt, Element, executor};
use skel_proto::Conn;
use skel_proto::prompt::{Kind, Show, client};

/// Window size: fixed, like the mockups (canvas row "Milestone 2").
const WIDTH: f32 = 460.;
const HEIGHT: f32 = 300.;

fn main() -> std::process::ExitCode {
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
    let height = if show.command.is_some() {
        HEIGHT + 40.
    } else {
        HEIGHT
    };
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

/// What `main` read, handed to the window once.
struct Pending {
    conn: Conn,
    show: Show,
    hash: String,
}

#[derive(Clone)]
struct Flags(Arc<Mutex<Option<Pending>>>);

#[derive(Debug, Clone)]
enum Message {
    Choose(usize),
    Close,
}

struct Prompt {
    core: Core,
    show: Show,
    hash: String,
    conn: Option<Conn>,
    first: widget::Id,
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
        };
        let title = match app.show.kind {
            Kind::Confirm => "Skeletal",
            Kind::Approve => "Skeletal: approve",
        };
        let mut tasks = vec![button::focus(first)];
        if let Some(id) = app.core.main_window_id() {
            tasks.push(app.set_window_title(title.into(), id));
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
                if let Err(e) = client::answer(&mut conn, &self.show, &self.hash, &c.id) {
                    eprintln!("skel-prompt: couldn't send the answer ({})", e.kind());
                    std::process::exit(1);
                }
                std::process::exit(0);
            }
            Message::Close => std::process::exit(0),
        }
    }

    fn on_escape(&mut self) -> Task<Message> {
        self.update(Message::Close)
    }

    fn view(&self) -> Element<'_, Message> {
        let s = &self.show;
        let mut col = widget::column::with_capacity(6)
            .spacing(12)
            .push(text::title4(s.title.as_str()));
        if let Some(d) = &s.detail {
            col = col.push(text::body(d.as_str()));
        }
        if let Some(cmd) = &s.command {
            col = col.push(
                widget::container(text::monotext(cmd.as_str()))
                    .padding(10)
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
            col = col.push(text::monotext(s.names.join("  ")));
        }
        col = col.push(text::caption(s.from.as_str()));

        let mut buttons = widget::row::with_capacity(s.choices.len()).spacing(8);
        for (i, (c, look)) in s.choices.iter().zip(looks(&s.choices)).enumerate() {
            let b = match look.style {
                Style::Destructive => button::destructive(c.label.as_str()),
                Style::Suggested => button::suggested(c.label.as_str()),
                Style::Standard => button::standard(c.label.as_str()),
            };
            let b = if look.focus {
                b.id(self.first.clone())
            } else {
                b
            };
            buttons = buttons.push(b.on_press(Message::Choose(i)));
        }
        col = col.push(
            widget::container(buttons)
                .width(Length::Fill)
                .align_x(Alignment::End),
        );
        widget::container(col).padding(20).into()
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
                    focus: true
                },
                Look {
                    style: Style::Destructive,
                    focus: false
                },
            ]
        );
        let l = looks(&[choice("deny", false, false), choice("session", true, false)]);
        assert!(l[0].focus && !l[1].focus);
        assert_eq!(l[1].style, Style::Suggested);
        // A risky first choice never gets focus, even if one slips past.
        assert!(!looks(&[choice("purge", false, true)])[0].focus);
    }
}
