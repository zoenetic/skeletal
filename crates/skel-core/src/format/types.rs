//! Built-in item types (SPEC-001 section 4.2).

use std::fmt;

/// The fixed set of item types (ADR-002 Q5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ItemType {
    Login,
    Totp,
    Note,
    ApiKey,
    SshKey,
    Env,
    File,
    Card,
}

impl ItemType {
    pub const ALL: [ItemType; 8] = [
        ItemType::Login,
        ItemType::Totp,
        ItemType::Note,
        ItemType::ApiKey,
        ItemType::SshKey,
        ItemType::Env,
        ItemType::File,
        ItemType::Card,
    ];

    /// The node name used in files.
    pub fn as_str(self) -> &'static str {
        match self {
            ItemType::Login => "login",
            ItemType::Totp => "totp",
            ItemType::Note => "note",
            ItemType::ApiKey => "api-key",
            ItemType::SshKey => "ssh-key",
            ItemType::Env => "env",
            ItemType::File => "file",
            ItemType::Card => "card",
        }
    }

    pub fn from_name(s: &str) -> Option<ItemType> {
        ItemType::ALL.into_iter().find(|t| t.as_str() == s)
    }

    /// Known fields in canonical order. The first is the main field, used
    /// when a reference leaves out `#field`.
    pub fn fields(self) -> &'static [&'static str] {
        match self {
            ItemType::Login => &["password", "username", "url", "totp", "notes"],
            ItemType::Totp => &[
                "secret",
                "issuer",
                "account",
                "digits",
                "period",
                "algorithm",
            ],
            ItemType::Note => &["text"],
            ItemType::ApiKey => &["value", "url", "notes"],
            ItemType::SshKey => &["private", "public", "comment", "sensitive"],
            ItemType::Env => &["value"],
            ItemType::File => &["content", "filename", "mime"],
            ItemType::Card => &["number", "holder", "expiry", "cvc", "pin"],
        }
    }

    /// Fields that hold secrets unless written otherwise.
    pub fn sealed_fields(self) -> &'static [&'static str] {
        match self {
            ItemType::Login => &["password", "totp", "notes"],
            ItemType::Totp => &["secret"],
            ItemType::Note => &["text"],
            ItemType::ApiKey => &["value", "notes"],
            ItemType::SshKey => &["private"],
            ItemType::Env => &["value"],
            ItemType::File => &["content"],
            ItemType::Card => &["number", "cvc", "pin"],
        }
    }

    pub fn main_field(self) -> &'static str {
        self.fields()[0]
    }

    /// Is `field` sealed by default? Extra fields are (F7).
    pub fn is_sealed_by_default(self, field: &str) -> bool {
        self.sealed_fields().contains(&field) || !self.fields().contains(&field)
    }

    /// Canonical position of a field: known fields first in table order.
    pub(crate) fn field_rank(self, field: &str) -> usize {
        self.fields()
            .iter()
            .position(|f| *f == field)
            .unwrap_or(usize::MAX)
    }
}

impl fmt::Display for ItemType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_is_consistent() {
        for t in ItemType::ALL {
            assert_eq!(ItemType::from_name(t.as_str()), Some(t));
            for s in t.sealed_fields() {
                assert!(t.fields().contains(s), "{t}: {s}");
            }
        }
        assert!(ItemType::Login.is_sealed_by_default("password"));
        assert!(!ItemType::Login.is_sealed_by_default("url"));
        assert!(ItemType::Login.is_sealed_by_default("recovery-codes"));
        assert_eq!(ItemType::ApiKey.main_field(), "value");
    }
}
