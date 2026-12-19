//! The Skeletal file format (SPEC-001): one strict parser shared by every
//! tool (F5).
//!
//! ```
//! let text = "vault \"personal\" id=\"vlt_aaaaaaaaaaaaaaaaaaaaaaaaaa\" format=1\n\nlogin \"github\" {\n    username \"oz\"\n}\n";
//! let parsed = skel_core::format::parse(text).unwrap();
//! assert_eq!(parsed.canonical(), text);
//! ```

mod check;
mod edit;
mod emit;
mod error;
mod model;
mod names;
mod types;

pub use check::{is_sealed_text, parse_store};
pub use edit::{EditError, Editor, NewValue, agents_text, new_vault};
pub use error::{Code, Diagnostic, Position};
pub use model::*;
pub use names::{
    Pattern, RefError, RefPath, is_env_name, is_field_name, is_item_name, is_loader_env,
    is_vault_id, is_vault_name,
};
pub use types::ItemType;

use kdl::{KdlDocument, KdlNode, KdlValue};

use check::Checker;
use error::Sink;

/// Size and count limits (SPEC-001 2.5, P10). Over a limit nothing loads.
pub mod limits {
    pub const FILE_BYTES: usize = 16 * 1024 * 1024;
    pub const DEPTH: usize = 6;
    pub const NODES: usize = 100_000;
    pub const STRING_BYTES: usize = 1024 * 1024;
    pub const ARGS: usize = 64;
    pub const PROPS: usize = 32;
    pub const ITEM_NAME: usize = super::names::MAX_ITEM_NAME;
    pub const FIELD_NAME: usize = super::names::MAX_FIELD_NAME;
    pub const VAULT_NAME: usize = super::names::MAX_VAULT_NAME;
}

/// A file that passed every check.
#[derive(Debug, Clone)]
pub struct Parsed {
    pub file: SkelFile,
    pub kind: FileKind,
    /// Warnings only; errors make [`parse`] fail.
    pub warnings: Vec<Diagnostic>,
    doc: KdlDocument,
    /// A newer-format file's text, kept as read: printing the KDL tree
    /// back isn't byte-stable.
    newer: Option<String>,
}

impl Parsed {
    /// A file from a newer Skeletal: open read-only (ADR-002 Q4, F6).
    pub fn read_only(&self) -> bool {
        matches!(self.file, SkelFile::Newer { .. })
    }

    /// The file in canonical layout, comments kept. A newer-format file is
    /// returned unchanged, since this build can't know its layout.
    pub fn canonical(&self) -> String {
        match self.file {
            SkelFile::Newer { .. } => self.newer.clone().unwrap_or_default(),
            _ => emit::canonical(&self.doc, self.kind),
        }
    }
}

/// Checks raw file bytes: UTF-8, no byte order mark, LF line endings.
pub fn parse_bytes(bytes: &[u8]) -> Result<Parsed, Vec<Diagnostic>> {
    if bytes.len() > limits::FILE_BYTES {
        return Err(vec![one(
            "",
            Code::Limit,
            0,
            "the file is over 16 MiB",
            "split it into several vaults",
        )]);
    }
    match std::str::from_utf8(bytes) {
        Ok(text) => parse(text),
        Err(e) => Err(vec![one(
            "",
            Code::Encoding,
            e.valid_up_to(),
            "the file isn't UTF-8",
            "save it as UTF-8",
        )]),
    }
}

/// Parses and checks a Skeletal file.
pub fn parse(text: &str) -> Result<Parsed, Vec<Diagnostic>> {
    if text.len() > limits::FILE_BYTES {
        return Err(vec![one(
            text,
            Code::Limit,
            0,
            "the file is over 16 MiB",
            "split it into several vaults",
        )]);
    }
    if text.starts_with('\u{feff}') {
        return Err(vec![one(
            text,
            Code::Encoding,
            0,
            "the file starts with a byte order mark",
            "save it as UTF-8 without a BOM",
        )]);
    }
    if let Some(i) = text.find('\r') {
        return Err(vec![one(
            text,
            Code::Encoding,
            i,
            "the file has CR (Windows) line endings",
            "save it with LF line endings; `skel fmt` can't do this for you",
        )]);
    }
    let doc = match KdlDocument::parse_v2(text) {
        Ok(d) => d,
        Err(e) => {
            let mut sink = Sink::new(text);
            for d in e.diagnostics {
                let msg = d.message.unwrap_or_else(|| "invalid KDL".into());
                let fix = d.help.unwrap_or_else(|| {
                    "Skeletal files are strict KDL v2 (strings in quotes, #true and #false)".into()
                });
                sink.push(
                    Code::Syntax,
                    d.span.offset(),
                    format!("not valid KDL v2: {msg}"),
                    fix,
                );
            }
            if sink.items.is_empty() {
                sink.push(
                    Code::Syntax,
                    0,
                    "not valid KDL v2",
                    "check the file's syntax",
                );
            }
            return Err(sink.items);
        }
    };

    let mut sink = Sink::new(text);
    if !check_limits(&doc, &mut sink) {
        return Err(sink.items);
    }
    let Some(root) = doc.nodes().first() else {
        return Err(vec![one(
            text,
            Code::NotSkeletal,
            0,
            "the file is empty",
            "a Skeletal file starts with vault, agents, skeletal or lock",
        )]);
    };
    let Some(kind) = FileKind::from_root(root.name().value()) else {
        return Err(vec![one(
            text,
            Code::NotSkeletal,
            root.span().offset(),
            "the first node isn't a Skeletal root node".to_owned(),
            "a Skeletal file starts with vault, agents, skeletal or lock",
        )]);
    };

    let mut c = Checker::new(text);
    let Some(format) = c.root_format(root) else {
        return Err(c.sink.items);
    };
    if format > FORMAT {
        return Ok(Parsed {
            file: SkelFile::Newer { kind, format },
            kind,
            warnings: Vec::new(),
            doc,
            newer: Some(text.to_owned()),
        });
    }
    check_comments(&doc, &mut c.sink);

    let file = match kind {
        FileKind::Vault => c.vault(&doc, format).map(SkelFile::Vault),
        FileKind::Agents => c.agents(&doc, format).map(SkelFile::Agents),
        FileKind::Repo => c.repo(&doc, format).map(SkelFile::Repo),
        FileKind::Lock => {
            c.sink.push(
                Code::Unsupported,
                root.span().offset(),
                "lockfiles aren't supported by this build yet",
                "team vaults arrive in a later version",
            );
            None
        }
    };
    match file {
        Some(file) if !c.sink.has_errors() => Ok(Parsed {
            file,
            kind,
            warnings: c.sink.items,
            doc,
            newer: None,
        }),
        _ => {
            let mut items = c.sink.items;
            items.sort_by_key(|d| (d.is_warning(), d.offset));
            Err(items)
        }
    }
}

fn one(
    text: &str,
    code: Code,
    offset: usize,
    msg: impl Into<String>,
    fix: impl Into<String>,
) -> Diagnostic {
    let mut s = Sink::new(text);
    s.push(code, offset, msg, fix);
    s.items.remove(0)
}

/// Depth, node count, string size, argument and property counts.
fn check_limits(doc: &KdlDocument, sink: &mut Sink<'_>) -> bool {
    fn walk(doc: &KdlDocument, depth: usize, count: &mut usize, sink: &mut Sink<'_>) {
        for n in doc.nodes() {
            *count += 1;
            if *count == limits::NODES + 1 {
                sink.push(
                    Code::Limit,
                    n.span().offset(),
                    "the file has over 100,000 nodes",
                    "split it into several vaults",
                );
            }
            if depth > limits::DEPTH {
                sink.push(
                    Code::Limit,
                    n.span().offset(),
                    "nodes are nested more than 6 deep",
                    "flatten the structure",
                );
                return;
            }
            node_limits(n, sink);
            if let Some(c) = n.children() {
                walk(c, depth + 1, count, sink);
            }
        }
    }
    let mut count = 0;
    walk(doc, 1, &mut count, sink);
    !sink.has_errors()
}

fn node_limits(n: &KdlNode, sink: &mut Sink<'_>) {
    let at = n.span().offset();
    let name_len = n.name().value().len();
    if name_len > limits::ITEM_NAME {
        sink.push(
            Code::Limit,
            at,
            "a node name is over 128 bytes",
            "shorten it",
        );
    }
    let args = n.entries().iter().filter(|e| e.name().is_none()).count();
    let props = n.entries().len() - args;
    if args > limits::ARGS {
        sink.push(
            Code::Limit,
            at,
            "a node has over 64 arguments".to_owned(),
            "split the values up",
        );
    }
    if props > limits::PROPS {
        sink.push(
            Code::Limit,
            at,
            "a node has over 32 properties".to_owned(),
            "remove some",
        );
    }
    for e in n.entries() {
        let long_key = e
            .name()
            .is_some_and(|k| k.value().len() > limits::ITEM_NAME);
        let long_val = matches!(e.value(), KdlValue::String(s) if s.len() > limits::STRING_BYTES);
        if long_key || long_val {
            sink.push(
                Code::Limit,
                e.span().offset(),
                "a string is over 1 MiB",
                "keep large content in a `file` item",
            );
        }
    }
}

/// Comments are kept above nodes, at the end of a line, and at the end of a
/// block. Anywhere else (between arguments, say) they would be lost on save,
/// so they're an error instead.
fn check_comments(doc: &KdlDocument, sink: &mut Sink<'_>) {
    for n in doc.nodes() {
        let at = n.span().offset();
        let mut bad = false;
        if let Some(f) = n.format() {
            bad |= emit::has_comment(&f.before_ty_name)
                || emit::has_comment(&f.after_ty_name)
                || emit::has_comment(&f.after_ty)
                || emit::has_comment(&f.before_children)
                || emit::has_comment(&f.before_terminator)
                || emit::has_comment(&f.trailing)
                || (emit::has_comment(&f.terminator)
                    && emit::line_comment(&f.terminator).is_none());
        }
        for e in n.entries() {
            if let Some(f) = e.format() {
                bad |= emit::has_comment(&f.leading)
                    || emit::has_comment(&f.trailing)
                    || emit::has_comment(&f.after_ty)
                    || emit::has_comment(&f.before_ty_name)
                    || emit::has_comment(&f.after_ty_name)
                    || emit::has_comment(&f.after_key)
                    || emit::has_comment(&f.after_eq);
            }
        }
        if bad {
            sink.push(
                Code::CommentPosition,
                at,
                "a comment inside this line would be lost".to_owned(),
                "move it to its own line above, or to the end of the line with //",
            );
        }
        if let Some(c) = n.children() {
            if c.format().is_some_and(|f| emit::has_comment(&f.leading)) {
                sink.push(
                    Code::CommentPosition,
                    at,
                    "a comment right after `{` would be lost",
                    "move it to its own line",
                );
            }
            check_comments(c, sink);
        }
    }
}

#[cfg(test)]
mod tests;
