//! Canonical layout (SPEC-001 section 8): `skel fmt` and the LSP write the
//! same bytes for the same file.
//!
//! - 4-space indent, one node per line, strings always quoted.
//! - Arguments first, then properties. Root and item properties in a fixed
//!   order (`id`, `env`, `tags`, `title`, `format` last on the root); other
//!   properties as written.
//! - Item fields in the type's table order, then extra fields as written.
//! - One blank line between top-level nodes, except between runs of
//!   childless nodes with the same name (e.g. several `vault` lines).
//! - Comments stay attached to the node below them; a `//` comment at the
//!   end of a line stays there.

use std::fmt::Write as _;

use kdl::{KdlDocument, KdlEntry, KdlNode, KdlValue};

use super::model::FileKind;
use super::types::ItemType;

const INDENT: &str = "    ";

pub(crate) fn canonical(doc: &KdlDocument, kind: FileKind) -> String {
    let mut out = String::new();
    let nodes = doc.nodes();
    let mut prev: Option<&KdlNode> = None;
    for (i, node) in nodes.iter().enumerate() {
        if let Some(p) = prev {
            let run =
                !has_children(p) && !has_children(node) && p.name().value() == node.name().value();
            if !run {
                out.push('\n');
            }
        }
        let order = if i == 0 {
            PropOrder::Root
        } else if kind == FileKind::Vault && ItemType::from_name(node.name().value()).is_some() {
            PropOrder::Item
        } else {
            PropOrder::AsWritten
        };
        let field_order = if i > 0 && kind == FileKind::Vault {
            ItemType::from_name(node.name().value())
        } else {
            None
        };
        node_out(&mut out, node, 0, order, field_order);
        prev = Some(node);
    }
    let tail = comment_block(doc.format().map_or("", |f| f.trailing.as_str()), 0);
    if !tail.is_empty() {
        if !out.is_empty() {
            out.push('\n');
        }
        out.push_str(&tail);
    }
    out
}

#[derive(Clone, Copy)]
enum PropOrder {
    Root,
    Item,
    AsWritten,
}

fn has_children(n: &KdlNode) -> bool {
    n.children().is_some_and(|c| {
        !c.nodes().is_empty() || c.format().is_some_and(|f| has_comment(&f.trailing))
    })
}

pub(crate) fn has_comment(s: &str) -> bool {
    s.contains('/')
}

fn node_out(
    out: &mut String,
    node: &KdlNode,
    depth: usize,
    order: PropOrder,
    fields: Option<ItemType>,
) {
    let indent = INDENT.repeat(depth);
    let fmt = node.format();
    out.push_str(&comment_block(
        fmt.map_or("", |f| f.leading.as_str()),
        depth,
    ));
    out.push_str(&indent);
    if let Some(ty) = node.ty() {
        let _ = write!(out, "({})", ident(ty.value()));
    }
    out.push_str(&ident(node.name().value()));
    for e in node.entries().iter().filter(|e| e.name().is_none()) {
        out.push(' ');
        entry_out(out, e);
    }
    let props: Vec<&KdlEntry> = node
        .entries()
        .iter()
        .filter(|e| e.name().is_some())
        .collect();
    let rank = |e: &&KdlEntry| -> usize {
        let key = e.name().map_or("", |n| n.value());
        match order {
            PropOrder::Root if key == "format" => usize::MAX,
            PropOrder::Root => usize::from(key != "id"),
            PropOrder::Item => ["env", "tags", "title"]
                .iter()
                .position(|k| *k == key)
                .unwrap_or(9),
            PropOrder::AsWritten => 0,
        }
    };
    let mut sorted = props;
    sorted.sort_by_key(rank);
    for e in sorted {
        out.push(' ');
        entry_out(out, e);
    }
    if let Some(children) = node.children().filter(|_| has_children(node)) {
        out.push_str(" {\n");
        let mut kids: Vec<&KdlNode> = children.nodes().iter().collect();
        if let Some(t) = fields {
            kids.sort_by_key(|k| t.field_rank(k.name().value()));
        }
        for k in kids {
            node_out(out, k, depth + 1, PropOrder::AsWritten, None);
        }
        out.push_str(&comment_block(
            children.format().map_or("", |f| f.trailing.as_str()),
            depth + 1,
        ));
        out.push_str(&indent);
        out.push('}');
    }
    // An empty `//` is dropped: kdl loses it at the end of a file, so
    // keeping it would change the layout on a second pass.
    if let Some(c) = fmt
        .and_then(|f| line_comment(&f.terminator))
        .filter(|c| !c[2..].trim().is_empty())
    {
        out.push(' ');
        out.push_str(c);
    }
    out.push('\n');
}

/// The `// …` comment ending a node's line, if any.
pub(crate) fn line_comment(terminator: &str) -> Option<&str> {
    let t = terminator.trim();
    t.starts_with("//").then_some(t)
}

/// Re-indents comment text found before a node (or at the end of a block).
/// Keeps the comment's own relative indentation; drops blank lines.
fn comment_block(text: &str, depth: usize) -> String {
    if !has_comment(text) {
        return String::new();
    }
    let lines: Vec<&str> = text
        .lines()
        .map(str::trim_end)
        .filter(|l| !l.trim().is_empty())
        .collect();
    let common = lines
        .iter()
        .map(|l| l.len() - l.trim_start().len())
        .min()
        .unwrap_or(0);
    let indent = INDENT.repeat(depth);
    let mut out = String::new();
    for l in lines {
        out.push_str(&indent);
        out.push_str(l.get(common..).unwrap_or(l.trim_start()));
        out.push('\n');
    }
    out
}

fn entry_out(out: &mut String, e: &KdlEntry) {
    if let Some(key) = e.name() {
        out.push_str(&ident(key.value()));
        out.push('=');
    }
    if let Some(ty) = e.ty() {
        let _ = write!(out, "({})", ident(ty.value()));
    }
    value_out(out, e.value());
}

fn value_out(out: &mut String, v: &KdlValue) {
    match v {
        KdlValue::String(s) => quoted(out, s),
        KdlValue::Integer(n) => {
            let _ = write!(out, "{n}");
        }
        KdlValue::Float(f) if f.is_nan() => out.push_str("#nan"),
        KdlValue::Float(f) if f.is_infinite() => {
            out.push_str(if *f > 0.0 { "#inf" } else { "#-inf" });
        }
        KdlValue::Float(f) => {
            let s = format!("{f:?}");
            out.push_str(&s);
        }
        KdlValue::Bool(b) => out.push_str(if *b { "#true" } else { "#false" }),
        KdlValue::Null => out.push_str("#null"),
    }
}

fn quoted(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            c if needs_escape(c) => {
                let _ = write!(out, "\\u{{{:x}}}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Characters KDL v2 forbids in documents, plus anything invisible or
/// direction-changing, so the file shows what it holds.
fn needs_escape(c: char) -> bool {
    c.is_control()
        || matches!(c,
            '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{2069}'
            | '\u{feff}')
}

/// Bare identifier if KDL v2 allows it unambiguously, else a quoted string.
fn ident(s: &str) -> String {
    let digit_after = |p: &str| {
        s.strip_prefix(p)
            .is_some_and(|r| r.starts_with(|c: char| c.is_ascii_digit()))
    };
    let bare_ok = !s.is_empty()
        && !matches!(s, "true" | "false" | "null" | "inf" | "-inf" | "nan")
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c))
        && !s.starts_with(|c: char| c.is_ascii_digit())
        && !digit_after("-")
        && !digit_after(".")
        && !digit_after("-.");
    if bare_ok {
        s.to_owned()
    } else {
        let mut out = String::new();
        quoted(&mut out, s);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn idents() {
        assert_eq!(ident("api-key"), "api-key");
        assert_eq!(ident("DATABASE_URL"), "DATABASE_URL");
        assert_eq!(ident("true"), "\"true\"");
        assert_eq!(ident("2fa"), "\"2fa\"");
        assert_eq!(ident("-1x"), "\"-1x\"");
        assert_eq!(ident("a b"), "\"a b\"");
        assert_eq!(ident(""), "\"\"");
    }

    #[test]
    fn quoting() {
        let mut s = String::new();
        quoted(&mut s, "a\"b\\c\nd\u{202e}");
        assert_eq!(s, r#""a\"b\\c\nd\u{202e}""#);
    }
}
