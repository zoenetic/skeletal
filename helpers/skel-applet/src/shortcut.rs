//! The popup's keyboard shortcut.
//!
//! COSMIC keeps custom shortcuts in its own settings
//! (`com.system76.CosmicSettings.Shortcuts`, key `custom`), the same place
//! Settings > Keyboard > Custom shortcuts writes. The applet adds
//! Ctrl+Shift+Space for the popup there once, unless a shortcut already opens
//! the popup or already uses that key.
//!
//! The shortcut runs the popup by its full path, the one next to this applet
//! (and so next to skeletald), never a bare name looked up in `PATH`:
//! anything that can write an earlier `PATH` folder could otherwise answer
//! the keypress with its own window. An update that moves the programs (a
//! Nix profile does) moves the shortcut with it. The applet remembers what
//! it wrote, so a shortcut the person removes or changes stays that way.

use std::path::Path;

use cosmic::cosmic_config::{self, ConfigGet, ConfigSet};
use cosmic_settings_config::shortcuts::{self, Action, Binding, Shortcuts};

/// The popup's file name.
const PROGRAM: &str = "skel-popup";

/// The key, in the form COSMIC's settings parse.
const KEY: &str = "Ctrl+Shift+space";

/// The name COSMIC's settings show for it.
const NAME: &str = "Skeletal";

/// The version of COSMIC's shortcuts config (`#[version = 1]` there).
const VERSION: u64 = 1;

/// In the applet's own config: the command it last wrote, or "" once it has
/// decided to leave the shortcuts alone. Absent until it first runs.
const WRITTEN: &str = "popup_shortcut";

fn binding() -> Option<Binding> {
    let mut b: Binding = KEY.parse().ok()?;
    b.description = Some(NAME.to_owned());
    Some(b)
}

/// The popup next to this applet, as a command COSMIC runs as written: a
/// plain absolute path, nothing a shell would split or expand.
fn command(applet: &Path) -> Option<String> {
    let path = applet.parent()?.join(PROGRAM);
    let text = path.to_str()?;
    let plain = text.starts_with('/')
        && text
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "/._-+".contains(c));
    (plain && path.is_file()).then(|| text.to_owned())
}

/// Whether an action opens the popup, by whatever path it names it.
fn opens_popup(action: &Action) -> bool {
    let Action::Spawn(cmd) = action else {
        return false;
    };
    cmd.split_whitespace()
        .next()
        .and_then(|program| program.rsplit('/').next())
        .is_some_and(|name| name == PROGRAM)
}

/// Brings `custom` up to date and returns what to remember as written, or
/// None if nothing needs saving.
///
/// - First run (`written` is None): adds the shortcut unless the person
///   already has one for the popup, or the key is taken (by them, by a
///   default, or disabled on purpose).
/// - Later runs: if the popup moved, points every shortcut that still runs
///   exactly what the applet wrote at the new path. One the person changed
///   or removed is left alone, and the applet stops looking.
fn update(
    defaults: &Shortcuts,
    custom: &mut Shortcuts,
    written: Option<&str>,
    cmd: &str,
) -> Option<String> {
    match written {
        None => {
            let binding = binding()?;
            let all = || defaults.iter().chain(custom.iter());
            if all().any(|(b, a)| *b == binding || opens_popup(a)) {
                return Some(String::new());
            }
            custom.0.insert(binding, Action::Spawn(cmd.to_owned()));
            Some(cmd.to_owned())
        }
        Some("") => None,
        Some(old) if old == cmd => None,
        Some(old) => {
            let mut moved = false;
            for (_, action) in custom.iter_mut() {
                if matches!(action, Action::Spawn(c) if c == old) {
                    *action = Action::Spawn(cmd.to_owned());
                    moved = true;
                }
            }
            Some(if moved { cmd.to_owned() } else { String::new() })
        }
    }
}

/// Adds or moves the shortcut as `update` says. Quiet on failure: the popup
/// can still be bound by hand.
pub fn ensure() {
    let Some(cmd) = std::env::current_exe().ok().and_then(|exe| command(&exe)) else {
        return;
    };
    let Ok(own) = cosmic_config::Config::new(crate::ID, 1) else {
        return;
    };
    let written = match own.get::<String>(WRITTEN) {
        Ok(w) => Some(w),
        Err(cosmic_config::Error::NotFound) => None,
        Err(_) => return,
    };
    if written.as_deref().is_some_and(|w| w.is_empty() || w == cmd) {
        return;
    }
    let Ok(settings) = cosmic_config::Config::new(shortcuts::ID, VERSION) else {
        return;
    };
    let defaults = settings.get::<Shortcuts>("defaults").unwrap_or_default();
    let mut custom = match settings.get::<Shortcuts>("custom") {
        Ok(custom) => custom,
        Err(cosmic_config::Error::NotFound) => Shortcuts::default(),
        // Unreadable: leave the person's shortcuts alone and try next time.
        Err(_) => return,
    };
    let before = custom.clone();
    let Some(now) = update(&defaults, &mut custom, written.as_deref(), &cmd) else {
        return;
    };
    if custom != before && settings.set("custom", &custom).is_err() {
        return;
    }
    let _ = own.set(WRITTEN, now);
}

#[cfg(test)]
mod tests {
    use super::*;

    const AT: &str = "/nix/store/new-skeletal/bin/skel-popup";

    fn with(key: &str, action: Action) -> Shortcuts {
        let mut s = Shortcuts::default();
        s.0.insert(key.parse().expect("key"), action);
        s
    }

    fn spawn(cmd: &str) -> Action {
        Action::Spawn(cmd.into())
    }

    #[test]
    fn adds_ctrl_shift_space_when_free() {
        let defaults = with("Super+space", spawn("launcher"));
        let mut custom = with("Ctrl+Alt+t", spawn("terminal"));
        assert_eq!(
            update(&defaults, &mut custom, None, AT).as_deref(),
            Some(AT)
        );
        assert_eq!(custom.0.len(), 2);
        let (b, a) = custom.iter().find(|(_, a)| opens_popup(a)).expect("added");
        assert_eq!(*a, spawn(AT));
        assert!(b.modifiers.ctrl && b.modifiers.shift && !b.modifiers.alt && !b.modifiers.logo);
        assert_eq!(b.description.as_deref(), Some(NAME));
    }

    #[test]
    fn leaves_an_existing_popup_shortcut() {
        let mut custom = with("Super+k", spawn("/run/current-system/sw/bin/skel-popup"));
        let before = custom.clone();
        assert_eq!(
            update(&Shortcuts::default(), &mut custom, None, AT).as_deref(),
            Some("")
        );
        assert_eq!(custom, before);
    }

    #[test]
    fn leaves_a_taken_or_disabled_key() {
        let mut custom = with("Ctrl+Shift+space", Action::Disable);
        let before = custom.clone();
        assert_eq!(
            update(&Shortcuts::default(), &mut custom, None, AT).as_deref(),
            Some("")
        );
        assert_eq!(custom, before);

        let defaults = with("Ctrl+Shift+space", spawn("other"));
        let mut custom = Shortcuts::default();
        assert_eq!(
            update(&defaults, &mut custom, None, AT).as_deref(),
            Some("")
        );
        assert!(custom.0.is_empty());
    }

    #[test]
    fn follows_the_popup_when_it_moves() {
        let old = "/nix/store/old-skeletal/bin/skel-popup";
        let mut custom = with("Ctrl+Shift+space", spawn(old));
        assert_eq!(
            update(&Shortcuts::default(), &mut custom, Some(old), AT).as_deref(),
            Some(AT)
        );
        assert_eq!(custom.0.values().next(), Some(&spawn(AT)));
        // Already there: nothing to do.
        assert_eq!(
            update(&Shortcuts::default(), &mut custom, Some(AT), AT),
            None
        );
    }

    #[test]
    fn leaves_a_shortcut_the_person_changed() {
        let old = "/nix/store/old-skeletal/bin/skel-popup";
        let mut custom = with("Ctrl+Shift+space", spawn("/home/me/bin/skel-popup --x"));
        let before = custom.clone();
        assert_eq!(
            update(&Shortcuts::default(), &mut custom, Some(old), AT).as_deref(),
            Some("")
        );
        assert_eq!(custom, before);
        // And once given up, never again.
        assert_eq!(
            update(
                &Shortcuts::default(),
                &mut Shortcuts::default(),
                Some(""),
                AT
            ),
            None
        );
    }

    #[test]
    fn only_a_plain_sibling_path_is_used() {
        let dir = std::env::temp_dir().join(format!("skel-applet-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        let applet = dir.join("skel-applet");
        assert_eq!(command(&applet), None, "no popup there yet");
        std::fs::write(dir.join(PROGRAM), b"").expect("popup");
        let want = dir.join(PROGRAM);
        assert_eq!(command(&applet).as_deref(), want.to_str());
        assert_eq!(command(Path::new("skel-applet")), None, "not absolute");
        assert_eq!(command(Path::new("/a b/skel-applet")), None, "would split");
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn only_the_popup_counts_as_the_popup() {
        assert!(opens_popup(&spawn("skel-popup")));
        assert!(opens_popup(&spawn("/nix/store/x/bin/skel-popup --flag")));
        assert!(!opens_popup(&spawn("skel-popup-other")));
        assert!(!opens_popup(&spawn("not-skel-popup")));
        assert!(!opens_popup(&Action::Disable));
    }

    #[test]
    fn writes_what_cosmic_reads() {
        let mut custom = Shortcuts::default();
        assert!(update(&Shortcuts::default(), &mut custom, None, AT).is_some());
        let text = ron::to_string(&custom).expect("serialise");
        let back: Shortcuts = ron::from_str(&text).expect("parse");
        assert_eq!(back, custom);
        assert!(text.contains(&format!("Spawn(\"{AT}\")")), "{text}");
    }
}
