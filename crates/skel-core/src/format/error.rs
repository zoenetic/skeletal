//! Diagnostics for Skeletal files (SPEC-001 section 9).
//!
//! Every problem has a stable code, says what is wrong, where, and how to fix
//! it. Codes never change meaning once released.

use std::fmt;

/// Stable diagnostic codes. Errors are `SKEL-E1xx`, warnings `SKEL-W1xx`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Code {
    /// Not valid KDL v2 (KDL v1 syntax is reported here too).
    Syntax,
    /// The first node is not a Skeletal root node.
    NotSkeletal,
    /// `format=N` is missing or not a positive integer.
    Format,
    /// A size or count limit was exceeded (SPEC-001 2.5).
    Limit,
    /// A node this file kind doesn't allow.
    UnknownNode,
    /// A property this node doesn't allow.
    UnknownProperty,
    /// Wrong value type, or wrong number of arguments.
    Value,
    /// A duplicate item, field, vault or rule.
    Duplicate,
    /// A vault, item, field or variable name that breaks the naming rules.
    Name,
    /// A reference that doesn't parse as `vault/item#field`.
    Reference,
    /// A `(sealed)` value that isn't `skeletal:v1:<base64url>`.
    Sealed,
    /// A vault id that isn't `vlt_` + 26 base32 characters.
    VaultId,
    /// A `store=` value outside the allowlist (SPEC-001 P2).
    Store,
    /// A comment in a place the canonical layout can't keep it.
    CommentPosition,
    /// A `generate` recipe with unknown or out-of-range settings.
    Generate,
    /// A reference to a vault this file doesn't declare (F2).
    Scope,
    /// Not UTF-8, a byte order mark, or CR line endings.
    Encoding,
    /// A file kind this build can't check yet.
    Unsupported,
    /// Warning: a plain value in a field that is sealed by default (F7).
    PlainSecret,
    /// Warning: a plain value that looks random, like a secret (F7, W8).
    HighEntropy,
    /// Warning: a URL with a username or password in it (F7).
    UrlCredentials,
}

impl Code {
    /// The stable id, e.g. `SKEL-E104`.
    pub fn id(self) -> &'static str {
        match self {
            Code::Syntax => "SKEL-E100",
            Code::NotSkeletal => "SKEL-E101",
            Code::Format => "SKEL-E102",
            Code::Limit => "SKEL-E103",
            Code::UnknownNode => "SKEL-E104",
            Code::UnknownProperty => "SKEL-E105",
            Code::Value => "SKEL-E106",
            Code::Duplicate => "SKEL-E107",
            Code::Name => "SKEL-E108",
            Code::Reference => "SKEL-E109",
            Code::Sealed => "SKEL-E110",
            Code::VaultId => "SKEL-E111",
            Code::Store => "SKEL-E112",
            Code::CommentPosition => "SKEL-E113",
            Code::Generate => "SKEL-E114",
            Code::Scope => "SKEL-E115",
            Code::Encoding => "SKEL-E116",
            Code::Unsupported => "SKEL-E199",
            Code::PlainSecret => "SKEL-W101",
            Code::HighEntropy => "SKEL-W102",
            Code::UrlCredentials => "SKEL-W103",
        }
    }

    /// Warnings never stop a file loading.
    pub fn is_warning(self) -> bool {
        matches!(
            self,
            Code::PlainSecret | Code::HighEntropy | Code::UrlCredentials
        )
    }
}

/// A 1-based line and column.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Position {
    pub line: usize,
    pub column: usize,
}

impl Position {
    /// Position of a byte offset in `text`. Columns count characters.
    pub fn of(text: &str, offset: usize) -> Position {
        let offset = offset.min(text.len());
        let before = text.get(..offset).unwrap_or(text);
        let line = before.matches('\n').count() + 1;
        let line_start = before.rfind('\n').map_or(0, |i| i + 1);
        let column = before.get(line_start..).map_or(0, |s| s.chars().count()) + 1;
        Position { line, column }
    }
}

/// One problem found in a file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Diagnostic {
    pub code: Code,
    /// Byte offset into the file.
    pub offset: usize,
    pub position: Position,
    /// What is wrong. Never contains a secret value.
    pub message: String,
    /// What to do about it.
    pub fix: String,
}

impl Diagnostic {
    pub fn is_warning(&self) -> bool {
        self.code.is_warning()
    }
}

impl fmt::Display for Diagnostic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kind = if self.is_warning() {
            "warning"
        } else {
            "error"
        };
        write!(
            f,
            "{kind}[{}] {}:{}: {}",
            self.code.id(),
            self.position.line,
            self.position.column,
            self.message
        )?;
        if !self.fix.is_empty() {
            write!(f, "\n  fix: {}", self.fix)?;
        }
        Ok(())
    }
}

/// Collects diagnostics while checking a file.
#[derive(Debug, Default)]
pub(crate) struct Sink<'a> {
    text: &'a str,
    pub(crate) items: Vec<Diagnostic>,
}

impl<'a> Sink<'a> {
    pub(crate) fn new(text: &'a str) -> Self {
        Sink {
            text,
            items: Vec::new(),
        }
    }

    pub(crate) fn push(
        &mut self,
        code: Code,
        offset: usize,
        message: impl Into<String>,
        fix: impl Into<String>,
    ) {
        self.items.push(Diagnostic {
            code,
            offset,
            position: Position::of(self.text, offset),
            message: message.into(),
            fix: fix.into(),
        });
    }

    pub(crate) fn has_errors(&self) -> bool {
        self.items.iter().any(|d| !d.is_warning())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn positions_are_one_based() {
        let t = "ab\ncdé\nx";
        assert_eq!(Position::of(t, 0), Position { line: 1, column: 1 });
        assert_eq!(Position::of(t, 3), Position { line: 2, column: 1 });
        assert_eq!(Position::of(t, 8), Position { line: 3, column: 1 });
        assert_eq!(Position::of(t, 999), Position { line: 3, column: 2 });
    }

    #[test]
    fn codes_are_unique() {
        let all = [
            Code::Syntax,
            Code::NotSkeletal,
            Code::Format,
            Code::Limit,
            Code::UnknownNode,
            Code::UnknownProperty,
            Code::Value,
            Code::Duplicate,
            Code::Name,
            Code::Reference,
            Code::Sealed,
            Code::VaultId,
            Code::Store,
            Code::CommentPosition,
            Code::Generate,
            Code::Scope,
            Code::Encoding,
            Code::Unsupported,
            Code::PlainSecret,
            Code::HighEntropy,
            Code::UrlCredentials,
        ];
        let ids: std::collections::HashSet<_> = all.iter().map(|c| c.id()).collect();
        assert_eq!(ids.len(), all.len());
    }
}
