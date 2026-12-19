//! What the preview pane shows for one item (design P2, stress-tested on
//! the canvas with every type).
//!
//! The pane is a fixed size, so each type gets at most four field rows,
//! picked in the order that type is used, plus one special slot. Today the
//! only special slot is a live 2FA code (a login's `totp`, a totp item's
//! `secret`); age, fingerprints and bundle counts need metadata
//! `item.list` doesn't carry yet. Fields left over are counted, not shown.
//!
//! Sealed fields are only ever `Masked`: the list has no values to show.

use skel_proto::methods::{FieldInfo, ItemInfo};

/// Most field rows the pane has room for.
pub const ROWS: usize = 4;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Shown {
    /// A plain field's text.
    Plain(String),
    /// A sealed value: dots until a gesture reveals it.
    Masked,
    /// The field is there with nothing in it.
    Empty,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    /// The field's name, as written in the vault file.
    pub field: String,
    pub shown: Shown,
    /// It has a `generate` recipe, so the popup can offer Generate.
    pub generate: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Special {
    /// A 2FA code worked out from this sealed field.
    Code { field: String },
}

/// What Enter does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    Copy {
        field: String,
    },
    /// Copies the current 2FA code, not the secret behind it.
    CopyCode {
        field: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Preview {
    pub name: String,
    pub vault: String,
    /// The type as shown: `login`, `api key`, `ssh key`…
    pub kind: String,
    /// The env var it fills, if any.
    pub env: Option<String>,
    pub rows: Vec<Row>,
    pub special: Option<Special>,
    /// Fields not shown.
    pub more: usize,
    /// What Enter does. None for a flagged item, or when the type's main
    /// field is missing.
    pub primary: Option<Action>,
    /// Edited outside Skeletal: shown, but not copied until confirmed (F3).
    pub flagged: bool,
}

/// Rows each type shows first, in order. Other fields fill what's left.
fn first_rows(ty: &str) -> &'static [&'static str] {
    match ty {
        "login" => &["username", "password", "url", "notes"],
        "totp" => &["issuer", "account"],
        "note" => &["text"],
        "api-key" => &["value", "url", "notes"],
        "ssh-key" => &["public", "comment", "private"],
        "env" => &["value"],
        "file" => &["filename", "mime", "content"],
        "card" => &["holder", "number", "expiry", "cvc"],
        _ => &[],
    }
}

/// The field Enter copies, per type.
fn main_field(ty: &str) -> Option<&'static str> {
    Some(match ty {
        "login" => "password",
        "note" => "text",
        "api-key" | "env" => "value",
        "ssh-key" => "public",
        "file" => "content",
        "card" => "number",
        _ => return None,
    })
}

/// Settings and flags, never rows.
fn setting(ty: &str, field: &str) -> bool {
    matches!(
        (ty, field),
        ("totp", "digits" | "period" | "algorithm") | ("ssh-key", "sensitive")
    )
}

fn row(f: &FieldInfo) -> Row {
    let shown = if f.sealed {
        Shown::Masked
    } else {
        match &f.plain {
            Some(s) if !s.is_empty() => Shown::Plain(s.clone()),
            _ => Shown::Empty,
        }
    };
    Row {
        field: f.name.clone(),
        shown,
        generate: f.generate,
    }
}

pub fn preview(it: &ItemInfo) -> Preview {
    let ty = it.item_type.as_str();
    let field = |n: &str| it.fields.iter().find(|f| f.name == n);

    let special = match ty {
        "login" => field("totp"),
        "totp" => field("secret"),
        _ => None,
    }
    .filter(|f| f.sealed)
    .map(|f| Special::Code {
        field: f.name.clone(),
    });

    let in_special =
        |f: &FieldInfo| matches!(&special, Some(Special::Code { field }) if *field == f.name);
    let hidden = |f: &FieldInfo| in_special(f) || setting(ty, &f.name);

    let mut picked: Vec<&FieldInfo> = first_rows(ty)
        .iter()
        .filter_map(|n| field(n))
        .filter(|f| !hidden(f))
        .collect();
    for f in &it.fields {
        if picked.len() >= ROWS {
            break;
        }
        if !hidden(f) && !picked.iter().any(|p| p.name == f.name) {
            picked.push(f);
        }
    }
    picked.truncate(ROWS);
    let more = it
        .fields
        .iter()
        .filter(|f| !hidden(f) && !picked.iter().any(|p| p.name == f.name))
        .count();

    let primary = match (&special, ty) {
        // Changed outside Skeletal: nothing to copy until confirmed (F3).
        _ if it.flagged => None,
        (Some(Special::Code { field }), "totp") => Some(Action::CopyCode {
            field: field.clone(),
        }),
        // A type with a main field copies that or nothing: an ssh key
        // missing `public` must not fall through to `private`.
        _ => match main_field(ty) {
            Some(name) => field(name),
            None => it.fields.iter().find(|f| !hidden(f)),
        }
        .map(|f| Action::Copy {
            field: f.name.clone(),
        }),
    };

    Preview {
        name: it.name.clone(),
        vault: it.vault.clone(),
        kind: ty.replace('-', " "),
        env: it.env.clone(),
        rows: picked.into_iter().map(row).collect(),
        special,
        more,
        primary,
        flagged: it.flagged,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sealed(n: &str) -> FieldInfo {
        FieldInfo {
            name: n.into(),
            sealed: true,
            plain: None,
            version: Some(1),
            generate: false,
        }
    }

    fn plain(n: &str, v: &str) -> FieldInfo {
        FieldInfo {
            name: n.into(),
            sealed: false,
            plain: Some(v.into()),
            version: None,
            generate: false,
        }
    }

    fn item(ty: &str, fields: Vec<FieldInfo>) -> ItemInfo {
        ItemInfo {
            vault: "personal".into(),
            name: "x".into(),
            item_type: ty.into(),
            env: None,
            tags: vec![],
            fields,
            flagged: false,
        }
    }

    fn rows(p: &Preview) -> Vec<&str> {
        p.rows.iter().map(|r| r.field.as_str()).collect()
    }

    #[test]
    fn login_with_2fa_gets_the_code_slot() {
        let p = preview(&item(
            "login",
            vec![
                sealed("password"),
                plain("username", "oz"),
                plain("url", "https://github.com"),
                sealed("totp"),
                sealed("recovery"),
                sealed("notes"),
            ],
        ));
        assert_eq!(rows(&p), ["username", "password", "url", "notes"]);
        assert_eq!(
            p.special,
            Some(Special::Code {
                field: "totp".into()
            })
        );
        assert_eq!(p.more, 1);
        assert_eq!(
            p.primary,
            Some(Action::Copy {
                field: "password".into()
            })
        );
        assert_eq!(p.rows[0].shown, Shown::Plain("oz".into()));
        assert_eq!(p.rows[1].shown, Shown::Masked);
    }

    #[test]
    fn totp_copies_the_code_and_hides_its_settings() {
        let p = preview(&item(
            "totp",
            vec![
                sealed("secret"),
                plain("issuer", "AWS"),
                plain("account", "oz"),
                plain("digits", "6"),
                plain("period", "30"),
            ],
        ));
        assert_eq!(rows(&p), ["issuer", "account"]);
        assert_eq!(p.more, 0);
        assert_eq!(
            p.primary,
            Some(Action::CopyCode {
                field: "secret".into()
            })
        );
    }

    #[test]
    fn extra_fields_fill_up_to_four_then_count() {
        let p = preview(&item(
            "api-key",
            vec![
                sealed("value"),
                plain("a", "1"),
                plain("b", "2"),
                plain("c", "3"),
                plain("d", "4"),
            ],
        ));
        assert_eq!(rows(&p), ["value", "a", "b", "c"]);
        assert_eq!(p.more, 1);
        assert_eq!(p.kind, "api key");
    }

    #[test]
    fn ssh_key_copies_public_and_skips_the_flag() {
        let p = preview(&item(
            "ssh-key",
            vec![
                sealed("private"),
                plain("public", "ssh-ed25519 AAAA"),
                plain("sensitive", "true"),
            ],
        ));
        assert_eq!(rows(&p), ["public", "private"]);
        assert_eq!(p.more, 0);
        assert_eq!(
            p.primary,
            Some(Action::Copy {
                field: "public".into()
            })
        );
    }

    #[test]
    fn an_unknown_type_copies_its_first_field() {
        let p = preview(&item("widget", vec![plain("colour", "")]));
        assert_eq!(rows(&p), ["colour"]);
        assert_eq!(p.rows[0].shown, Shown::Empty);
        assert_eq!(
            p.primary,
            Some(Action::Copy {
                field: "colour".into()
            })
        );
        let p = preview(&item("login", vec![]));
        assert!(p.rows.is_empty() && p.primary.is_none() && p.special.is_none());
    }

    #[test]
    fn a_missing_main_field_copies_nothing_else() {
        // An ssh key with only its private half, or a card with only its
        // cvc: Enter must not copy those instead.
        let p = preview(&item("ssh-key", vec![sealed("private")]));
        assert_eq!(rows(&p), ["private"]);
        assert_eq!(p.primary, None);
        let p = preview(&item("card", vec![plain("holder", "A"), sealed("cvc")]));
        assert_eq!(p.primary, None);
    }

    #[test]
    fn a_flagged_item_has_nothing_to_copy() {
        let mut it = item("login", vec![sealed("password")]);
        it.flagged = true;
        let p = preview(&it);
        assert!(p.flagged);
        assert_eq!(p.primary, None);
        assert_eq!(rows(&p), ["password"]);
    }

    #[test]
    fn a_plain_totp_is_no_code() {
        // Only a sealed secret makes a code; a plain one is just a field.
        let p = preview(&item("login", vec![sealed("password"), plain("totp", "x")]));
        assert_eq!(p.special, None);
        assert_eq!(rows(&p), ["password", "totp"]);
        assert_eq!(p.more, 0);
    }
}
