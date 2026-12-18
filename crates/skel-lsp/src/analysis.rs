//! What the server knows about one open file: which kind it is, the checked
//! model from the shared parser, and a KDL tree with source spans for
//! outline, pills and folding.
//!
//! Nothing here keeps or returns document text beyond the editor's own
//! buffer; diagnostics come from `skel_core::format`, whose messages never
//! hold a value.

use kdl::{KdlDocument, KdlEntry, KdlNode, KdlValue};
use skel_core::format::{self, Code, FileKind, Parsed, SkelFile};
use skel_core::generate::entropy_bits;

/// Files over this size get parse-only handling (SPEC-005 section 7).
pub const BIG_FILE: usize = 5 * 1024 * 1024;

/// Recipes under this many bits get a warning (P7: warn, never refuse).
pub const WEAK_BITS: f64 = 80.0;

/// Which Skeletal file the name says this is (SPEC-005 section 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Claim {
    /// `*.skel.kdl`: a vault or agents file.
    SkelKdl,
    /// `skeletal.kdl`: a repo's config.
    Repo,
    /// `skeletal.lock.kdl`: written by Skeletal only.
    Lock,
}

impl Claim {
    pub fn of_path(path: &str) -> Option<Claim> {
        let name = path.rsplit('/').next().unwrap_or(path);
        if name == "skeletal.lock.kdl" {
            Some(Claim::Lock)
        } else if name == "skeletal.kdl" {
            Some(Claim::Repo)
        } else if name.ends_with(".skel.kdl") {
            Some(Claim::SkelKdl)
        } else {
            None
        }
    }
}

/// How much the server does with a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Every feature.
    Full,
    /// A `*.skel.kdl` file without a Skeletal root: plain KDL.
    PlainKdl,
    /// The lockfile, or a file from a newer Skeletal: look, don't touch.
    ReadOnly,
    /// Over [`BIG_FILE`]: diagnostics only.
    TooBig,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    Error,
    Warning,
    Info,
}

/// A problem, by byte range. Messages never hold a value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Problem {
    pub start: usize,
    pub end: usize,
    pub severity: Severity,
    pub code: &'static str,
    pub message: String,
}

/// A `(sealed)"…"` value in the file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedSpan {
    /// From `(sealed)` to the closing quote.
    pub start: usize,
    pub end: usize,
    /// Where the string itself starts (after `(sealed)`).
    pub text_start: usize,
    /// The item and field it belongs to, when it sits in one.
    pub item: Option<String>,
    pub field: Option<String>,
}

/// A `(ref)"vault/item#field"` value in the file, for navigation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefSpan {
    /// The string, quotes included (after `(ref)`).
    pub start: usize,
    pub end: usize,
    /// What it says, unparsed.
    pub path: String,
}

/// A field of an item, for code actions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldSpan {
    pub item: String,
    /// The item's type: its node name.
    pub kind: String,
    pub field: String,
    /// The field node, from its name to its end.
    pub start: usize,
    pub end: usize,
    pub name_end: usize,
    /// Where its arguments end; `name_end` when it has none. Replacing
    /// `name_end..values_end` replaces its values and keeps its recipe.
    pub values_end: usize,
}

/// One node for the outline and folding.
#[derive(Debug, Clone, PartialEq)]
pub struct Outline {
    pub name: String,
    pub detail: Option<String>,
    pub start: usize,
    pub end: usize,
    /// The node name's range.
    pub name_start: usize,
    pub name_end: usize,
    pub children: Vec<Outline>,
}

#[derive(Debug)]
pub struct Analysis {
    pub mode: Mode,
    pub kind: Option<FileKind>,
    pub problems: Vec<Problem>,
    pub parsed: Option<Parsed>,
    pub outline: Vec<Outline>,
    pub sealed: Vec<SealedSpan>,
    /// Item fields (vault files only).
    pub fields: Vec<FieldSpan>,
    /// The `vault` node's `id`, read even when the rest doesn't check out.
    pub vault_id: Option<String>,
    /// The vault's name, from the file's `vault` node.
    pub vault_name: Option<String>,
    pub refs: Vec<RefSpan>,
}

impl Analysis {
    pub fn new(claim: Claim, text: &str, edited: bool) -> Analysis {
        let mut a = Analysis {
            mode: Mode::Full,
            kind: None,
            problems: Vec::new(),
            parsed: None,
            outline: Vec::new(),
            sealed: Vec::new(),
            fields: Vec::new(),
            vault_id: None,
            vault_name: None,
            refs: Vec::new(),
        };
        if text.len() > BIG_FILE {
            a.mode = Mode::TooBig;
            a.problems.push(Problem {
                start: 0,
                end: 0,
                severity: Severity::Warning,
                code: "SKEL-L102",
                message: "This file is over 5 MiB, so only its syntax is checked.".into(),
            });
        }
        let tree = KdlDocument::parse_v2(text).ok();
        let root = tree
            .as_ref()
            .and_then(|t| t.nodes().first())
            .map(|n| n.name().value().to_owned());
        // Half-typed text often isn't valid KDL yet; the first word still
        // says what kind of file it is, which completion needs.
        a.kind = root
            .as_deref()
            .or_else(|| root_word(text))
            .and_then(FileKind::from_root);
        if a.kind == Some(FileKind::Vault) {
            a.vault_id = tree
                .as_ref()
                .and_then(|t| t.nodes().first())
                .and_then(|n| n.get("id"))
                .and_then(|v| v.as_string())
                .filter(|id| format::is_vault_id(id))
                .map(str::to_owned);
            a.vault_name = tree
                .as_ref()
                .and_then(|t| t.nodes().first())
                .and_then(first_string);
        }

        if claim == Claim::SkelKdl
            && tree.is_some()
            && !matches!(a.kind, Some(FileKind::Vault | FileKind::Agents))
        {
            a.mode = Mode::PlainKdl;
            a.problems.push(Problem {
                start: 0,
                end: 0,
                severity: Severity::Info,
                code: "SKEL-L101",
                message: "Not a Skeletal file: it doesn't start with a vault or agents node, \
                          so it's checked as plain KDL."
                    .into(),
            });
            return a;
        }

        if claim == Claim::Lock {
            a.mode = Mode::ReadOnly;
            if edited {
                a.problems.push(Problem {
                    start: 0,
                    end: 0,
                    severity: Severity::Error,
                    code: "SKEL-L103",
                    message: "This file is written by Skeletal only. Undo your changes.".into(),
                });
            }
        }

        match format::parse(text) {
            Ok(p) => {
                for d in &p.warnings {
                    a.push_core(text, d);
                }
                if p.read_only() {
                    a.mode = Mode::ReadOnly;
                    a.problems.push(Problem {
                        start: 0,
                        end: 0,
                        severity: Severity::Info,
                        code: "SKEL-L104",
                        message: "Written by a newer Skeletal, so it's read-only here.".into(),
                    });
                }
                a.parsed = Some(p);
            }
            Err(diags) => {
                for d in &diags {
                    // Lockfiles aren't checked by this build yet; the
                    // read-only mode already says so.
                    if claim == Claim::Lock && d.code == Code::Unsupported {
                        continue;
                    }
                    a.push_core(text, d);
                }
            }
        }

        if let Some(tree) = &tree {
            if a.mode != Mode::TooBig {
                a.outline = tree
                    .nodes()
                    .iter()
                    .map(|n| outline(text, n, true))
                    .collect();
                collect_sealed(text, tree, &mut a.sealed);
                collect_refs(text, tree, &mut a.refs);
                if a.kind == Some(FileKind::Vault) {
                    collect_fields(text, tree, &mut a.fields);
                }
            }
            if let Some(p) = &a.parsed {
                weak_recipes(text, tree, p, &mut a.problems);
            }
        }
        a
    }

    fn push_core(&mut self, text: &str, d: &format::Diagnostic) {
        let severity = match d.code {
            // L-Q1: plaintext where a sealed value belongs is an error in
            // the editor, even though `skel check` only warns.
            Code::PlainSecret => Severity::Error,
            c if c.is_warning() => Severity::Warning,
            _ => Severity::Error,
        };
        let mut message = d.message.clone();
        if !d.fix.is_empty() {
            message.push_str(". ");
            message.push_str(&capitalise(&d.fix));
        }
        self.problems.push(Problem {
            start: d.offset,
            end: token_end(text, d.offset),
            severity,
            code: d.code.id(),
            message,
        });
    }

    /// Can the editor format or change this file through the server?
    pub fn writable(&self) -> bool {
        self.mode == Mode::Full && self.parsed.as_ref().is_some_and(|p| !p.read_only())
    }
}

/// The first word of the text, past blank lines and comments.
fn root_word(text: &str) -> Option<&str> {
    let mut rest = text;
    loop {
        rest = rest.trim_start();
        if let Some(r) = rest.strip_prefix("//") {
            rest = r.split_once('\n').map_or("", |(_, r)| r);
        } else if let Some(r) = rest.strip_prefix("/*") {
            rest = r.split_once("*/").map_or("", |(_, r)| r);
        } else {
            break;
        }
    }
    let end = rest
        .find(|c: char| c.is_whitespace() || "{}();=\"".contains(c))
        .unwrap_or(rest.len());
    (end > 0).then(|| &rest[..end])
}

fn capitalise(s: &str) -> String {
    let mut c = s.chars();
    match c.next() {
        Some(f) => f.to_uppercase().chain(c).collect(),
        None => String::new(),
    }
}

/// The end of the token at `offset`: a `(type)` annotation, then a quoted
/// string, or a bare word; a `key=value` property is taken whole.
pub fn token_end(text: &str, offset: usize) -> usize {
    let Some(rest) = text.get(offset..) else {
        return offset;
    };
    let b = rest.as_bytes();
    let mut i = 0;
    if b.first() == Some(&b'(') {
        i = rest.find(')').map_or(rest.len(), |j| j + 1);
    }
    i = word_or_string(rest, i);
    if b.get(i) == Some(&b'=') {
        i += 1;
        if b.get(i) == Some(&b'(') {
            i = rest[i..].find(')').map_or(rest.len(), |j| i + j + 1);
        }
        i = word_or_string(rest, i);
    }
    offset + i.min(rest.len())
}

pub(crate) fn word_or_string(rest: &str, mut i: usize) -> usize {
    let b = rest.as_bytes();
    if b.get(i) == Some(&b'"') {
        i += 1;
        while let Some(&c) = b.get(i) {
            match c {
                b'\\' => i += 2,
                b'"' => return i + 1,
                b'\n' => return i,
                _ => i += 1,
            }
        }
        return rest.len();
    }
    while let Some(&c) = b.get(i) {
        if c.is_ascii_whitespace() || b"{}();=\"".contains(&c) {
            break;
        }
        i += 1;
    }
    i
}

/// Offset of the first non-blank byte at or after `at`.
pub(crate) fn skip_blank(text: &str, mut at: usize) -> usize {
    let b = text.as_bytes();
    while b.get(at).is_some_and(|c| *c == b' ' || *c == b'\t') {
        at += 1;
    }
    at
}

/// `top`: an item (or root) node, named by its first argument. Deeper
/// nodes are fields and show only their name: a field's first argument
/// may be a value someone typed in plain text.
fn outline(text: &str, n: &KdlNode, top: bool) -> Outline {
    let span = n.span();
    let start = skip_blank(text, span.offset());
    let end = (span.offset() + span.len()).min(text.len());
    let name_start = if n.ty().is_some() {
        text.get(start..)
            .and_then(|s| s.find(')'))
            .map_or(start, |j| start + j + 1)
    } else {
        start
    };
    let name_end = word_or_string(text.get(..end).unwrap_or(text), name_start).max(name_start);
    let first_arg = n
        .entries()
        .iter()
        .find(|e| e.name().is_none())
        .and_then(|e| match e.value() {
            // Never show a value: only names and plain words.
            KdlValue::String(s) if top && e.ty().is_none() && n.children().is_some() => {
                Some(s.clone())
            }
            _ => None,
        });
    let (name, detail) = match first_arg {
        Some(arg) => (arg, Some(n.name().value().to_owned())),
        None => (n.name().value().to_owned(), None),
    };
    Outline {
        name,
        detail,
        start,
        end,
        name_start,
        name_end,
        children: n
            .children()
            .map(|c| c.nodes().iter().map(|n| outline(text, n, false)).collect())
            .unwrap_or_default(),
    }
}

fn collect_sealed(text: &str, doc: &KdlDocument, out: &mut Vec<SealedSpan>) {
    // Items are top-level nodes named by their first argument; fields are
    // their children.
    for n in doc.nodes() {
        let item = first_string(n);
        for f in n.children().map(|c| c.nodes()).unwrap_or_default() {
            for e in f.entries() {
                if let Some(mut s) = sealed_span(text, e) {
                    s.item = item.clone();
                    s.field = Some(f.name().value().to_owned());
                    out.push(s);
                }
            }
            // Deeper nodes (a recipe) hold no sealed values in a valid
            // file, but a broken one might: still pill them.
            if let Some(c) = f.children() {
                collect_any(text, c, out);
            }
        }
        for e in n.entries() {
            if let Some(s) = sealed_span(text, e) {
                out.push(s);
            }
        }
    }
}

fn collect_fields(text: &str, doc: &KdlDocument, out: &mut Vec<FieldSpan>) {
    // The first node is the vault itself; items follow.
    for n in doc.nodes().iter().skip(1) {
        let Some(item) = first_string(n) else {
            continue;
        };
        for f in n.children().map(|c| c.nodes()).unwrap_or_default() {
            let span = f.span();
            let start = skip_blank(text, span.offset());
            let end = (span.offset() + span.len()).min(text.len());
            let name_end = word_or_string(text.get(..end).unwrap_or(text), start).max(start);
            let values_end = f
                .entries()
                .iter()
                .map(|e| {
                    let e_end = (e.span().offset() + e.span().len()).min(end);
                    let trimmed = text.get(..e_end).map_or(e_end, |t| t.trim_end().len());
                    trimmed.max(name_end)
                })
                .max()
                .unwrap_or(name_end);
            out.push(FieldSpan {
                item: item.clone(),
                kind: n.name().value().to_owned(),
                field: f.name().value().to_owned(),
                start,
                end,
                name_end,
                values_end,
            });
        }
    }
}

fn collect_any(text: &str, doc: &KdlDocument, out: &mut Vec<SealedSpan>) {
    for n in doc.nodes() {
        out.extend(n.entries().iter().filter_map(|e| sealed_span(text, e)));
        if let Some(c) = n.children() {
            collect_any(text, c, out);
        }
    }
}

fn collect_refs(text: &str, doc: &KdlDocument, out: &mut Vec<RefSpan>) {
    for n in doc.nodes() {
        for e in n.entries() {
            if e.ty().map(|t| t.value()) != Some("ref") {
                continue;
            }
            let KdlValue::String(path) = e.value() else {
                continue;
            };
            let at = skip_blank(text, e.span().offset());
            let Some(close) = text.get(at..).and_then(|r| r.find(')')) else {
                continue;
            };
            let start = skip_blank(text, at + close + 1);
            let end = word_or_string(text, start).max(start);
            out.push(RefSpan {
                start,
                end,
                path: path.clone(),
            });
        }
        if let Some(c) = n.children() {
            collect_refs(text, c, out);
        }
    }
}

fn first_string(n: &KdlNode) -> Option<String> {
    match n.entries().first().map(|e| (e.name(), e.value())) {
        Some((None, KdlValue::String(s))) => Some(s.clone()),
        _ => None,
    }
}

fn sealed_span(text: &str, e: &KdlEntry) -> Option<SealedSpan> {
    if e.name().is_some() || e.ty().map(|t| t.value()) != Some("sealed") {
        return None;
    }
    if !matches!(e.value(), KdlValue::String(_)) {
        return None;
    }
    let start = skip_blank(text, e.span().offset());
    if !text.get(start..)?.starts_with('(') {
        return None;
    }
    let text_start = start + text.get(start..)?.find(')')? + 1;
    let end = word_or_string(text, text_start).max(text_start);
    Some(SealedSpan {
        start,
        end,
        text_start,
        item: None,
        field: None,
    })
}

/// `generate` recipes under 80 bits: a warning (P7, never refused).
fn weak_recipes(text: &str, tree: &KdlDocument, p: &Parsed, out: &mut Vec<Problem>) {
    let SkelFile::Vault(v) = &p.file else {
        return;
    };
    for node in tree.nodes().iter().skip(1) {
        let Some(KdlValue::String(name)) = node.entries().first().map(|e| e.value()) else {
            continue;
        };
        let (Some(item), Some(children)) = (v.item(name), node.children()) else {
            continue;
        };
        for fnode in children.nodes() {
            let Some(field) = item.field(fnode.name().value()) else {
                continue;
            };
            let Some(r) = &field.generate else { continue };
            let bits = entropy_bits(r);
            if bits >= WEAK_BITS {
                continue;
            }
            let Some(g) = fnode
                .children()
                .and_then(|c| c.nodes().iter().find(|g| g.name().value() == "generate"))
            else {
                continue;
            };
            let at = skip_blank(text, g.span().offset());
            out.push(Problem {
                start: at,
                end: at + "generate".len(),
                severity: Severity::Warning,
                code: "SKEL-L105",
                message: format!(
                    "This recipe makes about {bits:.0} bits, under the 80 bits we suggest. \
                     Make it longer, or add character sets."
                ),
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const VAULT: &str = "vault \"personal\" id=\"vlt_4q7k2m3x3w6r5t7v6y2z2a4b6c\" format=1\n\n\
        login \"github\" {\n    password (sealed)\"skeletal:v1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"\n    username \"oz\"\n}\n\n\
        login \"bank\" {\n    password {\n        generate length=8 sets=\"digits\"\n    }\n}\n";

    #[test]
    fn fields_know_where_their_values_are() {
        let a = Analysis::new(Claim::SkelKdl, VAULT, false);
        let f: Vec<_> = a
            .fields
            .iter()
            .map(|f| {
                (
                    f.item.as_str(),
                    f.kind.as_str(),
                    f.field.as_str(),
                    &VAULT[f.name_end..f.values_end],
                )
            })
            .collect();
        let sealed = &VAULT[VAULT.find(" (sealed)").expect("sealed")
            ..VAULT.find("\n    username").expect("username")];
        assert_eq!(
            f,
            vec![
                ("github", "login", "password", sealed),
                ("github", "login", "username", " \"oz\""),
                ("bank", "login", "password", ""),
            ]
        );
        // The recipe sits after the values, so replacing them keeps it.
        let bank = &a.fields[2];
        assert!(VAULT[bank.values_end..bank.end].contains("generate"));
    }

    #[test]
    fn claims_by_name() {
        assert_eq!(
            Claim::of_path("/a/b/personal.skel.kdl"),
            Some(Claim::SkelKdl)
        );
        assert_eq!(Claim::of_path("/a/skeletal.kdl"), Some(Claim::Repo));
        assert_eq!(Claim::of_path("/a/skeletal.lock.kdl"), Some(Claim::Lock));
        assert_eq!(Claim::of_path("/a/other.kdl"), None);
    }

    #[test]
    fn finds_sealed_values_and_outline() {
        let a = Analysis::new(Claim::SkelKdl, VAULT, false);
        assert_eq!(a.mode, Mode::Full);
        assert_eq!(a.kind, Some(FileKind::Vault));
        assert_eq!(a.sealed.len(), 1);
        let s = &a.sealed[0];
        assert!(VAULT[s.start..].starts_with("(sealed)\"skeletal:v1:"));
        assert!(VAULT[..s.end].ends_with("AA\""));
        assert_eq!(&VAULT[s.text_start..s.text_start + 1], "\"");
        assert_eq!(s.item.as_deref(), Some("github"));
        assert_eq!(s.field.as_deref(), Some("password"));
        let names: Vec<_> = a.outline.iter().map(|o| o.name.as_str()).collect();
        assert_eq!(names, ["vault", "github", "bank"]);
        assert_eq!(a.outline[1].detail.as_deref(), Some("login"));
        assert_eq!(
            &VAULT[a.outline[1].name_start..a.outline[1].name_end],
            "login"
        );
        assert_eq!(a.outline[1].children[0].name, "password");
    }

    #[test]
    fn warns_on_weak_recipes() {
        let a = Analysis::new(Claim::SkelKdl, VAULT, false);
        let weak: Vec<_> = a
            .problems
            .iter()
            .filter(|p| p.code == "SKEL-L105")
            .collect();
        assert_eq!(weak.len(), 1, "{:?}", a.problems);
        assert_eq!(&VAULT[weak[0].start..weak[0].end], "generate");
        assert_eq!(weak[0].severity, Severity::Warning);
    }

    #[test]
    fn plaintext_secret_is_an_error() {
        let t = VAULT.replace("username \"oz\"", "pin \"4321\"");
        let a = Analysis::new(Claim::SkelKdl, &t, false);
        let p = a
            .problems
            .iter()
            .find(|p| p.code == Code::PlainSecret.id())
            .expect("plain secret flagged");
        assert_eq!(p.severity, Severity::Error);
        assert_eq!(&t[p.start..p.end], "\"4321\"");
        assert!(!p.message.contains("4321"));
    }

    #[test]
    fn other_roots_are_plain_kdl() {
        let a = Analysis::new(Claim::SkelKdl, "thing 1\n", false);
        assert_eq!(a.mode, Mode::PlainKdl);
        assert_eq!(a.problems.len(), 1);
        assert_eq!(a.problems[0].severity, Severity::Info);
        assert!(a.outline.is_empty());
    }

    #[test]
    fn lockfile_is_read_only() {
        let t = "lock format=1\n";
        let a = Analysis::new(Claim::Lock, t, false);
        assert_eq!(a.mode, Mode::ReadOnly);
        assert!(a.problems.is_empty(), "{:?}", a.problems);
        let a = Analysis::new(Claim::Lock, t, true);
        assert_eq!(a.problems[0].code, "SKEL-L103");
        assert!(!a.writable());
    }

    #[test]
    fn kind_from_half_typed_text() {
        let a = Analysis::new(Claim::SkelKdl, "// mine\nvault \"v\" {\n  login \"x", false);
        assert_eq!(a.kind, Some(FileKind::Vault));
        assert_eq!(root_word("/* a */ agents format=1"), Some("agents"));
        assert_eq!(root_word("  "), None);
    }

    #[test]
    fn fields_are_named_by_node_only() {
        let t = VAULT.replace("username \"oz\"", "pin \"1234\" {\n    }");
        let a = Analysis::new(Claim::SkelKdl, &t, false);
        let names: Vec<_> = a.outline[1]
            .children
            .iter()
            .map(|o| o.name.as_str())
            .collect();
        assert_eq!(names, ["password", "pin"]);
    }

    #[test]
    fn token_ends() {
        let t = "a (sealed)\"x y\" k=\"v w\" bare{";
        assert_eq!(&t[2..token_end(t, 2)], "(sealed)\"x y\"");
        assert_eq!(&t[16..token_end(t, 16)], "k=\"v w\"");
        assert_eq!(&t[24..token_end(t, 24)], "bare");
        assert_eq!(token_end(t, 999), 999);
    }
}
