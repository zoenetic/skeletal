//! The popup's keyboard shortcut.
//!
//! COSMIC keeps custom shortcuts in its own settings
//! (`com.system76.CosmicSettings.Shortcuts`, key `custom`), the same place
//! Settings > Keyboard > Custom shortcuts writes. The applet adds
//! Ctrl+Shift+Space for the popup there once, unless a shortcut already opens
//! the popup or already uses that key. It notes in its own config that it
//! has done so, so a shortcut the person removes or changes stays that way.

use cosmic::cosmic_config::{self, ConfigGet, ConfigSet};
use cosmic_settings_config::shortcuts::{self, Action, Binding, Shortcuts};

/// What the shortcut runs. A bare name, so it keeps working when an update
/// moves the program (a Nix profile does).
pub const COMMAND: &str = "skel-popup";

/// The key, in the form COSMIC's settings parse.
const KEY: &str = "Ctrl+Shift+space";

/// The name COSMIC's settings show for it.
const NAME: &str = "Skeletal";

/// The version of COSMIC's shortcuts config (`#[version = 1]` there).
const VERSION: u64 = 1;

/// Set in the applet's own config once the shortcut has been dealt with.
const DONE: &str = "popup_shortcut_added";

fn binding() -> Option<Binding> {
    let mut b: Binding = KEY.parse().ok()?;
    b.description = Some(NAME.to_owned());
    Some(b)
}

/// Whether an action opens the popup, by whatever path it names it.
fn opens_popup(action: &Action) -> bool {
    let Action::Spawn(cmd) = action else {
        return false;
    };
    cmd.split_whitespace()
        .next()
        .and_then(|program| program.rsplit('/').next())
        .is_some_and(|name| name == COMMAND)
}

/// Adds the shortcut to `custom` unless the person already has one for the
/// popup, or the key is taken (by them, by a default, or disabled on
/// purpose). Returns whether it added it.
fn add(defaults: &Shortcuts, custom: &mut Shortcuts) -> bool {
    let Some(binding) = binding() else {
        return false;
    };
    let all = || defaults.iter().chain(custom.iter());
    if all().any(|(b, a)| *b == binding || opens_popup(a)) {
        return false;
    }
    custom.0.insert(binding, Action::Spawn(COMMAND.to_owned()));
    true
}

/// Adds the shortcut if it hasn't been dealt with yet. Quiet on failure: the
/// popup can still be bound by hand.
pub fn ensure() {
    let Ok(own) = cosmic_config::Config::new(crate::ID, 1) else {
        return;
    };
    if own.get::<bool>(DONE).unwrap_or(false) {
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
    if add(&defaults, &mut custom) && settings.set("custom", &custom).is_err() {
        return;
    }
    let _ = own.set(DONE, true);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn with(key: &str, action: Action) -> Shortcuts {
        let mut s = Shortcuts::default();
        s.0.insert(key.parse().expect("key"), action);
        s
    }

    #[test]
    fn adds_ctrl_shift_space_when_free() {
        let defaults = with("Super+space", Action::Spawn("launcher".into()));
        let mut custom = with("Ctrl+Alt+t", Action::Spawn("terminal".into()));
        assert!(add(&defaults, &mut custom));
        assert_eq!(custom.0.len(), 2);
        let (b, a) = custom.iter().find(|(_, a)| opens_popup(a)).expect("added");
        assert_eq!(*a, Action::Spawn(COMMAND.into()));
        assert!(b.modifiers.ctrl && b.modifiers.shift && !b.modifiers.alt && !b.modifiers.logo);
        assert_eq!(b.description.as_deref(), Some(NAME));
    }

    #[test]
    fn leaves_an_existing_popup_shortcut() {
        let mut custom = with(
            "Super+k",
            Action::Spawn("/run/current-system/sw/bin/skel-popup".into()),
        );
        let before = custom.clone();
        assert!(!add(&Shortcuts::default(), &mut custom));
        assert_eq!(custom, before);
    }

    #[test]
    fn leaves_a_taken_or_disabled_key() {
        let mut custom = with("Ctrl+Shift+space", Action::Disable);
        let before = custom.clone();
        assert!(!add(&Shortcuts::default(), &mut custom));
        assert_eq!(custom, before);

        let defaults = with("Ctrl+Shift+space", Action::Spawn("other".into()));
        let mut custom = Shortcuts::default();
        assert!(!add(&defaults, &mut custom));
        assert!(custom.0.is_empty());
    }

    #[test]
    fn only_the_popup_counts_as_the_popup() {
        assert!(opens_popup(&Action::Spawn("skel-popup".into())));
        assert!(opens_popup(&Action::Spawn(
            "/nix/store/x/bin/skel-popup --flag".into()
        )));
        assert!(!opens_popup(&Action::Spawn("skel-popup-other".into())));
        assert!(!opens_popup(&Action::Spawn("not-skel-popup".into())));
        assert!(!opens_popup(&Action::Disable));
    }

    #[test]
    fn writes_what_cosmic_reads() {
        let mut custom = Shortcuts::default();
        assert!(add(&Shortcuts::default(), &mut custom));
        let text = ron::to_string(&custom).expect("serialise");
        let back: Shortcuts = ron::from_str(&text).expect("parse");
        assert_eq!(back, custom);
        assert!(text.contains("Spawn(\"skel-popup\")"), "{text}");
    }
}
