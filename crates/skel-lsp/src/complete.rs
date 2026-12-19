//! Completion from the file itself: item types, fields per type, and
//! `generate` settings. Works on half-typed text, so it scans the text up
//! to the cursor instead of using the parser.

use lsp_types::{CompletionItem, CompletionItemKind, InsertTextFormat};
use skel_core::format::{CharSet, FileKind, ItemType};

/// Where the cursor is, as far as completion cares.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Context {
    /// At the start of a top-level line in a vault file.
    TopLevel,
    /// At the start of a line inside an item; `present` are fields already
    /// written in it (before the cursor).
    InItem {
        kind: String,
        present: Vec<String>,
    },
    /// At the start of a line inside a field's block.
    InField,
    /// After `generate` on its line, outside any string.
    GenerateProps {
        present: Vec<String>,
    },
    /// Inside `sets="…"` of a `generate` line.
    CharSets,
    /// Inside a `(ref)"…"` string that starts at this byte offset (just
    /// after the opening quote).
    Ref {
        start: usize,
    },
    Nothing,
}

/// One open `{` block: its node name and the fields written in it.
#[derive(Debug, Clone)]
struct Frame {
    name: String,
    fields: Vec<String>,
}

pub fn context(text: &str, offset: usize) -> Context {
    let mut offset = offset.min(text.len());
    while !text.is_char_boundary(offset) {
        offset -= 1;
    }
    let before = &text[..offset];
    let b = before.as_bytes();

    let mut stack: Vec<Frame> = Vec::new();
    // Words of the current statement: node name, then arguments.
    let mut words: Vec<String> = Vec::new();
    let mut word = String::new();
    let mut i = 0;
    // Inside a string at the cursor: the property key it belongs to.
    let mut open_string: Option<Option<String>> = None;
    // Offset just after a `(type)` annotation, and the type.
    let mut typed: Option<(usize, String)> = None;
    let mut ref_start = None;

    let end_word = |word: &mut String, words: &mut Vec<String>| {
        if !word.is_empty() {
            words.push(std::mem::take(word));
        }
    };

    while i < b.len() {
        let c = b[i];
        match c {
            b'/' if b.get(i + 1) == Some(&b'/') => {
                while i < b.len() && b[i] != b'\n' {
                    i += 1;
                }
                continue;
            }
            b'/' if b.get(i + 1) == Some(&b'*') => {
                i += 2;
                while i < b.len() && !(b[i] == b'*' && b.get(i + 1) == Some(&b'/')) {
                    i += 1;
                }
                i += 2;
                continue;
            }
            b'"' => {
                let key = if word.ends_with('=') {
                    let k = word.trim_end_matches('=').to_owned();
                    word.clear();
                    Some(k)
                } else {
                    end_word(&mut word, &mut words);
                    None
                };
                let is_ref = typed.as_ref().is_some_and(|(at, t)| *at == i && t == "ref");
                i += 1;
                let start = i;
                let mut closed = false;
                while i < b.len() {
                    match b[i] {
                        b'\\' => i += 2,
                        b'"' => {
                            closed = true;
                            break;
                        }
                        _ => i += 1,
                    }
                }
                if !closed {
                    if is_ref {
                        ref_start = Some(start);
                    }
                    open_string = Some(key);
                    break;
                }
                match key {
                    Some(k) => words.push(format!("{k}=")),
                    None => words.push(before.get(start..i).unwrap_or("").to_owned()),
                }
                i += 1;
                continue;
            }
            b'{' => {
                end_word(&mut word, &mut words);
                let name = words.first().cloned().unwrap_or_default();
                if let Some(parent) = stack.last_mut() {
                    parent.fields.push(name.clone());
                }
                stack.push(Frame {
                    name,
                    fields: Vec::new(),
                });
                words.clear();
            }
            b'}' => {
                end_word(&mut word, &mut words);
                words.clear();
                stack.pop();
            }
            b'\n' | b';' => {
                end_word(&mut word, &mut words);
                if let (Some(name), Some(parent)) = (words.first(), stack.last_mut()) {
                    parent.fields.push(name.clone());
                }
                words.clear();
            }
            b' ' | b'\t' => end_word(&mut word, &mut words),
            b'=' => word.push('='),
            _ => {
                // Type annotations like (sealed) are skipped.
                if c == b'(' {
                    let from = i + 1;
                    while i < b.len() && b[i] != b')' {
                        i += 1;
                    }
                    let ty = before.get(from..i).unwrap_or("").to_owned();
                    typed = Some((i + 1, ty));
                } else if let Some(ch) = before[i..].chars().next() {
                    word.push(ch);
                    i += ch.len_utf8();
                    continue;
                }
            }
        }
        i += 1;
    }

    // A half-typed first word counts as the line's start: the editor
    // filters the list by it.
    let line_start = words.is_empty();
    if let Some(start) = ref_start {
        return Context::Ref { start };
    }
    if let Some(key) = open_string {
        let on_generate = words.first().is_some_and(|w| w == "generate");
        return if on_generate && key.as_deref() == Some("sets") {
            Context::CharSets
        } else {
            Context::Nothing
        };
    }
    if words.first().is_some_and(|w| w == "generate") && !word.contains('=') && !line_start {
        let present = words
            .iter()
            .skip(1)
            .filter_map(|w| w.split('=').next())
            .map(str::to_owned)
            .collect();
        return Context::GenerateProps { present };
    }
    if !line_start {
        return Context::Nothing;
    }
    match stack.len() {
        0 => Context::TopLevel,
        1 => {
            let f = &stack[0];
            Context::InItem {
                kind: f.name.clone(),
                present: f.fields.clone(),
            }
        }
        2 => Context::InField,
        _ => Context::Nothing,
    }
}

pub fn items(kind: Option<FileKind>, cx: &Context) -> Vec<CompletionItem> {
    if kind != Some(FileKind::Vault) {
        return Vec::new();
    }
    match cx {
        Context::TopLevel => ItemType::ALL
            .iter()
            .map(|t| CompletionItem {
                label: t.as_str().to_owned(),
                kind: Some(CompletionItemKind::CLASS),
                detail: Some("item".into()),
                insert_text: Some(format!("{} \"$1\" {{\n\t$0\n}}", t.as_str())),
                insert_text_format: Some(InsertTextFormat::SNIPPET),
                ..Default::default()
            })
            .collect(),
        Context::InItem { kind, present } => {
            let Some(t) = ItemType::from_name(kind) else {
                return Vec::new();
            };
            t.fields()
                .iter()
                .filter(|f| !present.iter().any(|p| p == *f))
                .map(|f| {
                    let sealed = t.is_sealed_by_default(f);
                    CompletionItem {
                        label: (*f).to_owned(),
                        kind: Some(CompletionItemKind::FIELD),
                        detail: Some(if sealed { "sealed" } else { "plain" }.into()),
                        // A sealed field gets no value here: it's set
                        // through Skeletal, never typed (L-Q1).
                        insert_text: Some(if sealed {
                            (*f).to_owned()
                        } else {
                            format!("{f} \"$1\"")
                        }),
                        insert_text_format: Some(InsertTextFormat::SNIPPET),
                        ..Default::default()
                    }
                })
                .collect()
        }
        Context::InField => vec![CompletionItem {
            label: "generate".into(),
            kind: Some(CompletionItemKind::KEYWORD),
            detail: Some("recipe".into()),
            insert_text: Some(
                "generate length=${1:32} sets=\"${2:letters digits symbols}\"".into(),
            ),
            insert_text_format: Some(InsertTextFormat::SNIPPET),
            ..Default::default()
        }],
        Context::GenerateProps { present } => {
            let words = present.iter().any(|p| p == "words");
            let chars = present.iter().any(|p| p == "length" || p == "sets");
            [
                ("length", "length=${1:32}", !words),
                ("sets", "sets=\"${1:letters digits symbols}\"", !words),
                ("words", "words=${1:6}", !chars),
                ("separator", "separator=\"${1:-}\"", true),
                ("exclude", "exclude=\"$1\"", true),
            ]
            .into_iter()
            .filter(|(k, _, ok)| *ok && !present.iter().any(|p| p == k))
            .map(|(k, snip, _)| CompletionItem {
                label: k.to_owned(),
                kind: Some(CompletionItemKind::PROPERTY),
                insert_text: Some(snip.to_owned()),
                insert_text_format: Some(InsertTextFormat::SNIPPET),
                ..Default::default()
            })
            .collect()
        }
        Context::CharSets => [
            CharSet::Letters,
            CharSet::Lower,
            CharSet::Upper,
            CharSet::Digits,
            CharSet::Symbols,
        ]
        .iter()
        .map(|c| CompletionItem {
            label: c.as_str().to_owned(),
            kind: Some(CompletionItemKind::ENUM_MEMBER),
            ..Default::default()
        })
        .collect(),
        Context::Ref { .. } | Context::Nothing => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(t: &str) -> Context {
        let i = t.find('|').unwrap_or(t.len());
        let text = t.replacen('|', "", 1);
        context(&text, i)
    }

    #[test]
    fn contexts() {
        assert_eq!(at("vault \"v\" format=1\n|"), Context::TopLevel);
        assert_eq!(
            at("vault \"v\"\nlogin \"x\" {\n    username \"u\"\n    |\n}"),
            Context::InItem {
                kind: "login".into(),
                present: vec!["username".into()],
            }
        );
        assert_eq!(
            at("login \"x\" {\n    password (sealed)\"a{b\" // }\n    |"),
            Context::InItem {
                kind: "login".into(),
                present: vec!["password".into()],
            }
        );
        assert_eq!(
            at("login \"x\" {\n    password {\n        |"),
            Context::InField
        );
        assert_eq!(
            at("login \"x\" {\n password {\n  generate length=8 |"),
            Context::GenerateProps {
                present: vec!["length".into()]
            }
        );
        assert_eq!(
            at("login \"x\" {\n password {\n  generate sets=\"letters |"),
            Context::CharSets
        );
        assert_eq!(
            at("login \"x\" {\n password {\n  generate len|"),
            Context::GenerateProps { present: vec![] }
        );
        assert_eq!(
            at("login \"x\" {\n password {\n  generate length=3|"),
            Context::Nothing
        );
        // A half-typed word still completes; the editor filters by it.
        assert_eq!(
            at("login \"x\" {\n    user|"),
            Context::InItem {
                kind: "login".into(),
                present: vec![],
            }
        );
        assert_eq!(at("login \"x\" {\n    username |"), Context::Nothing);
        assert_eq!(at("login \"x|"), Context::Nothing);
        assert_eq!(
            at("env \"x\" {\n    value (ref)\"personal/gi|"),
            Context::Ref { start: 26 }
        );
        assert_eq!(at("env \"x\" {\n    value (sealed)\"ab|"), Context::Nothing);
    }

    #[test]
    fn sealed_fields_get_no_value_snippet() {
        let cx = Context::InItem {
            kind: "login".into(),
            present: vec!["username".into()],
        };
        let items = items(Some(FileKind::Vault), &cx);
        let labels: Vec<_> = items.iter().map(|i| i.label.as_str()).collect();
        assert_eq!(labels, ["password", "url", "totp", "notes"]);
        assert_eq!(items[0].insert_text.as_deref(), Some("password"));
        assert_eq!(items[1].insert_text.as_deref(), Some("url \"$1\""));
    }

    #[test]
    fn words_and_length_exclude_each_other() {
        let cx = Context::GenerateProps {
            present: vec!["words".into()],
        };
        let labels: Vec<_> = items(Some(FileKind::Vault), &cx)
            .into_iter()
            .map(|i| i.label)
            .collect();
        assert_eq!(labels, ["separator", "exclude"]);
    }
}
