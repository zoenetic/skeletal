//! Turns a parsed KDL document into a checked [`SkelFile`], reporting every
//! problem with a stable code (SPEC-001 sections 2 to 7).

use std::collections::HashSet;

use kdl::{KdlDocument, KdlEntry, KdlNode, KdlValue};

use super::error::{Code, Sink};
use super::model::*;
use super::names::*;
use super::types::ItemType;

/// Smallest decoded sealed body: header (33) + 32 padded bytes + tag (16).
const MIN_SEALED_BODY: usize = 33 + 32 + 16;
pub(crate) const SEALED_PREFIX: &str = "skeletal:v1:";

fn off(node: &KdlNode) -> usize {
    node.span().offset()
}

fn eoff(entry: &KdlEntry) -> usize {
    entry.span().offset()
}

fn args(node: &KdlNode) -> impl Iterator<Item = &KdlEntry> {
    node.entries().iter().filter(|e| e.name().is_none())
}

fn type_name(v: &KdlValue) -> &'static str {
    match v {
        KdlValue::String(_) => "a string",
        KdlValue::Integer(_) => "a number",
        KdlValue::Float(_) => "a number",
        KdlValue::Bool(_) => "true or false",
        KdlValue::Null => "#null",
    }
}

pub(crate) struct Checker<'a> {
    pub(crate) sink: Sink<'a>,
}

impl<'a> Checker<'a> {
    pub(crate) fn new(text: &'a str) -> Self {
        Checker {
            sink: Sink::new(text),
        }
    }

    fn err(&mut self, code: Code, offset: usize, msg: impl Into<String>, fix: impl Into<String>) {
        self.sink.push(code, offset, msg, fix);
    }

    // ----- generic node helpers -----

    fn no_type(&mut self, node: &KdlNode) {
        if node.ty().is_some() {
            self.err(
                Code::Value,
                off(node),
                format!("`{}` can't have a type annotation", node.name().value()),
                "remove the annotation",
            );
        }
    }

    fn no_children(&mut self, node: &KdlNode) {
        if node.children().is_some_and(|c| !c.nodes().is_empty()) {
            self.err(
                Code::UnknownNode,
                off(node),
                format!("`{}` can't have child nodes", node.name().value()),
                "remove the `{ … }` block",
            );
        }
    }

    /// Checks properties against `allowed` and returns them in order found.
    fn props<'n>(&mut self, node: &'n KdlNode, allowed: &[&str]) -> Vec<(&'n str, &'n KdlEntry)> {
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for e in node.entries() {
            let Some(key) = e.name() else { continue };
            let key = key.value();
            if !allowed.contains(&key) {
                let fix = if allowed.is_empty() {
                    format!("`{}` takes no properties", node.name().value())
                } else {
                    format!("allowed here: {}", allowed.join(", "))
                };
                self.err(
                    Code::UnknownProperty,
                    eoff(e),
                    format!("unknown property on `{}`", node.name().value()),
                    fix,
                );
                continue;
            }
            if !seen.insert(key) {
                self.err(
                    Code::Duplicate,
                    eoff(e),
                    format!("property `{key}` is set twice"),
                    "keep one",
                );
                continue;
            }
            if e.ty().is_some() {
                self.err(
                    Code::Value,
                    eoff(e),
                    format!("property `{key}` can't have a type annotation"),
                    "remove the annotation",
                );
            }
            out.push((key, e));
        }
        out
    }

    fn prop_str(&mut self, e: &KdlEntry, key: &str) -> Option<String> {
        match e.value() {
            KdlValue::String(s) => Some(s.clone()),
            v => {
                self.err(
                    Code::Value,
                    eoff(e),
                    format!("`{key}` must be a string, not {}", type_name(v)),
                    format!("write {key}=\"…\""),
                );
                None
            }
        }
    }

    fn prop_int(&mut self, e: &KdlEntry, key: &str, min: i128, max: i128) -> Option<i128> {
        match e.value() {
            KdlValue::Integer(n) if (min..=max).contains(n) => Some(*n),
            KdlValue::Integer(n) => {
                self.err(
                    Code::Value,
                    eoff(e),
                    format!("`{key}` is {n}; it must be {min} to {max}"),
                    format!("use a value from {min} to {max}"),
                );
                None
            }
            v => {
                self.err(
                    Code::Value,
                    eoff(e),
                    format!("`{key}` must be a whole number, not {}", type_name(v)),
                    format!("write {key}=N"),
                );
                None
            }
        }
    }

    /// Exactly one string argument, untyped.
    fn one_string_arg(&mut self, node: &KdlNode, what: &str) -> Option<String> {
        let a: Vec<_> = args(node).collect();
        let name = node.name().value();
        match a.as_slice() {
            [e] => {
                if e.ty().is_some() {
                    self.err(
                        Code::Value,
                        eoff(e),
                        format!("the {what} can't have a type annotation"),
                        "remove the annotation",
                    );
                }
                match e.value() {
                    KdlValue::String(s) => Some(s.clone()),
                    v => {
                        self.err(
                            Code::Value,
                            eoff(e),
                            format!("the {what} must be a string, not {}", type_name(v)),
                            format!("write {name} \"…\""),
                        );
                        None
                    }
                }
            }
            [] => {
                self.err(
                    Code::Value,
                    off(node),
                    format!("`{name}` needs a {what}"),
                    format!("write {name} \"…\""),
                );
                None
            }
            [_, extra, ..] => {
                self.err(
                    Code::Value,
                    eoff(extra),
                    format!("`{name}` takes one {what}, found {}", a.len()),
                    "remove the extra arguments",
                );
                None
            }
        }
    }

    fn string_args(&mut self, node: &KdlNode, what: &str) -> Vec<(String, usize)> {
        let mut out = Vec::new();
        let before = self.sink.items.len();
        for e in args(node) {
            if e.ty().is_some() {
                self.err(
                    Code::Value,
                    eoff(e),
                    format!("a {what} can't have a type annotation"),
                    "remove the annotation",
                );
            }
            match e.value() {
                KdlValue::String(s) => out.push((s.clone(), eoff(e))),
                v => self.err(
                    Code::Value,
                    eoff(e),
                    format!("a {what} must be a string, not {}", type_name(v)),
                    "put it in quotes",
                ),
            }
        }
        if out.is_empty() && self.sink.items.len() == before {
            self.err(
                Code::Value,
                off(node),
                format!("`{}` needs at least one {what}", node.name().value()),
                format!("write {} \"…\"", node.name().value()),
            );
        }
        out
    }

    fn children<'n>(&mut self, node: &'n KdlNode) -> &'n [KdlNode] {
        node.children().map(|c| c.nodes()).unwrap_or(&[])
    }

    // ----- root -----

    /// Checks the root node's `format` and returns it.
    pub(crate) fn root_format(&mut self, root: &KdlNode) -> Option<u32> {
        let found = root
            .entries()
            .iter()
            .find(|e| e.name().is_some_and(|n| n.value() == "format"));
        match found.map(|e| (e, e.value())) {
            Some((e, KdlValue::Integer(n))) if *n >= 1 && *n <= i128::from(u32::MAX) => {
                if e.ty().is_some() {
                    self.err(
                        Code::Format,
                        eoff(e),
                        "`format` can't have a type annotation",
                        "write format=1",
                    );
                }
                Some(*n as u32)
            }
            Some((e, _)) => {
                self.err(
                    Code::Format,
                    eoff(e),
                    "`format` must be a positive whole number",
                    "write format=1",
                );
                None
            }
            None => {
                self.err(
                    Code::Format,
                    off(root),
                    format!("`{}` needs `format=N`", root.name().value()),
                    format!("add format={FORMAT}"),
                );
                None
            }
        }
    }

    fn check_root_once(&mut self, doc: &KdlDocument, kind: FileKind) {
        for n in doc.nodes().iter().skip(1) {
            if n.name().value() == kind.root() {
                self.err(
                    Code::Duplicate,
                    off(n),
                    format!("a second `{}` node", kind.root()),
                    "a file has exactly one root node, at the top",
                );
            }
        }
    }

    // ----- values -----

    fn value(&mut self, e: &KdlEntry, field: &str) -> Option<Value> {
        let v = e.value();
        match e.ty().map(|t| t.value()) {
            None => match v {
                KdlValue::String(s) => Some(Value::String(s.clone())),
                KdlValue::Integer(n) => Some(Value::Integer(*n)),
                KdlValue::Float(f) => Some(Value::Float(*f)),
                KdlValue::Bool(b) => Some(Value::Bool(*b)),
                KdlValue::Null => {
                    self.err(
                        Code::Value,
                        eoff(e),
                        format!("`{field}` can't be #null"),
                        "remove the field instead",
                    );
                    None
                }
            },
            Some("sealed") => match v {
                KdlValue::String(s) if is_sealed_text(s) => Some(Value::Sealed(s.clone())),
                _ => {
                    self.err(
                        Code::Sealed,
                        eoff(e),
                        format!("`{field}` has a damaged sealed value"),
                        "sealed values look like (sealed)\"skeletal:v1:…\"; restore the field from history with `skel restore`",
                    );
                    None
                }
            },
            Some("ref") => match v {
                KdlValue::String(s) => match RefPath::parse(s) {
                    Ok(r) => Some(Value::Ref(r)),
                    Err(why) => {
                        self.err(
                            Code::Reference,
                            eoff(e),
                            format!("bad reference in `{field}`: {why}"),
                            "write (ref)\"vault/item#field\"",
                        );
                        None
                    }
                },
                _ => {
                    self.err(
                        Code::Reference,
                        eoff(e),
                        format!("a (ref) in `{field}` must be a string"),
                        "write (ref)\"vault/item#field\"",
                    );
                    None
                }
            },
            Some(_) => {
                self.err(
                    Code::Value,
                    eoff(e),
                    "unknown type annotation".to_owned(),
                    "only (sealed) and (ref) are allowed",
                );
                None
            }
        }
    }

    // ----- vault files -----

    pub(crate) fn vault(&mut self, doc: &KdlDocument, format: u32) -> Option<VaultFile> {
        let root = &doc.nodes()[0];
        self.no_type(root);
        self.no_children(root);
        let name = self.one_string_arg(root, "vault name");
        if let Some(n) = &name
            && !is_vault_name(n)
        {
            self.err(
                Code::Name,
                off(root),
                "this vault name isn't allowed".to_owned(),
                "use a-z, 0-9, `_` and `-`, up to 64 characters",
            );
        }
        let mut id = None;
        for (key, e) in self.props(root, &["id", "format"]) {
            if key == "id"
                && let Some(s) = self.prop_str(e, "id")
            {
                if is_vault_id(&s) {
                    id = Some(s);
                } else {
                    self.err(
                        Code::VaultId,
                        eoff(e),
                        "the vault id is damaged",
                        "vault ids are `vlt_` plus 26 characters; restore the file from a backup",
                    );
                }
            }
        }
        if id.is_none()
            && !root
                .entries()
                .iter()
                .any(|e| e.name().is_some_and(|n| n.value() == "id"))
        {
            self.err(
                Code::VaultId,
                off(root),
                "the vault has no `id`",
                "restore the file from a backup, or create the vault with `skel vaults new`",
            );
        }
        self.check_root_once(doc, FileKind::Vault);

        let mut items = Vec::new();
        let mut names = HashSet::new();
        for node in doc.nodes().iter().skip(1) {
            let tname = node.name().value();
            if tname == "vault" {
                continue;
            }
            let Some(kind) = ItemType::from_name(tname) else {
                self.err(
                    Code::UnknownNode,
                    off(node),
                    "unknown item type".to_owned(),
                    "types are login, totp, note, api-key, ssh-key, env, file and card",
                );
                continue;
            };
            if let Some(item) = self.item(node, kind) {
                if !names.insert(item.name.clone()) {
                    self.err(
                        Code::Duplicate,
                        off(node),
                        format!("two items are called `{}`", item.name),
                        "rename or merge one of them",
                    );
                    continue;
                }
                items.push(item);
            }
        }
        Some(VaultFile {
            name: name?,
            id: id?,
            format,
            items,
        })
    }

    fn item(&mut self, node: &KdlNode, kind: ItemType) -> Option<Item> {
        self.no_type(node);
        let name = self.one_string_arg(node, "item name")?;
        if !is_item_name(&name) {
            self.err(
                Code::Name,
                off(node),
                "this item name isn't allowed".to_owned(),
                "use printable ASCII without spaces, `/` or `#`, up to 128 characters",
            );
            return None;
        }
        let mut item = Item {
            kind,
            name,
            env: None,
            tags: Vec::new(),
            title: None,
            fields: Vec::new(),
        };
        for (key, e) in self.props(node, &["env", "tags", "title"]) {
            let Some(s) = self.prop_str(e, key) else {
                continue;
            };
            match key {
                "env" if is_env_name(&s) => item.env = Some(s),
                "env" => self.err(
                    Code::Name,
                    eoff(e),
                    "this isn't a valid variable name".to_owned(),
                    "use letters, digits and `_`, not starting with a digit",
                ),
                "tags" => item.tags = s.split_whitespace().map(str::to_owned).collect(),
                _ => item.title = Some(s),
            }
        }
        let mut seen = HashSet::new();
        for f in self.children(node) {
            if let Some(field) = self.field(f, kind) {
                if !seen.insert(field.name.clone()) {
                    self.err(
                        Code::Duplicate,
                        off(f),
                        format!("field `{}` appears twice in `{}`", field.name, item.name),
                        "put several values on one line instead: url \"a\" \"b\"",
                    );
                    continue;
                }
                self.lint_field(f, kind, &field);
                item.fields.push(field);
            }
        }
        Some(item)
    }

    fn field(&mut self, node: &KdlNode, kind: ItemType) -> Option<Field> {
        let name = node.name().value().to_owned();
        self.no_type(node);
        if !is_field_name(&name) {
            self.err(
                Code::Name,
                off(node),
                "this field name isn't allowed".to_owned(),
                "start with a-z and use only a-z, 0-9 and `-`",
            );
            return None;
        }
        self.props(node, &[]);
        let mut values = Vec::new();
        for e in args(node) {
            if let Some(v) = self.value(e, &name) {
                values.push(v);
            }
        }
        let mut generate = None;
        for c in self.children(node) {
            if c.name().value() == "generate" && generate.is_none() {
                generate = self.recipe(c);
            } else if c.name().value() == "generate" {
                self.err(
                    Code::Duplicate,
                    off(c),
                    "two `generate` recipes",
                    "keep one",
                );
            } else {
                self.err(
                    Code::UnknownNode,
                    off(c),
                    format!("unknown node inside field `{name}`"),
                    "a field can only hold a `generate` recipe",
                );
            }
        }
        let has_recipe = self
            .children(node)
            .iter()
            .any(|c| c.name().value() == "generate");
        if values.is_empty() && !has_recipe && args(node).next().is_none() {
            self.err(
                Code::Value,
                off(node),
                format!("field `{name}` has no value"),
                format!("give it a value, or remove it from this {kind}"),
            );
        }
        Some(Field {
            name,
            values,
            generate,
        })
    }

    fn recipe(&mut self, node: &KdlNode) -> Option<Recipe> {
        self.no_type(node);
        self.no_children(node);
        if let Some(e) = args(node).next() {
            self.err(
                Code::Generate,
                eoff(e),
                "`generate` takes properties only",
                "e.g. generate length=32 sets=\"letters digits\"",
            );
        }
        let mut r = Recipe::default();
        let mut ok = true;
        for (key, e) in self.props(node, &["length", "sets", "words", "separator", "exclude"]) {
            match key {
                "length" => match self.prop_int(e, key, 4, 256) {
                    Some(n) => r.length = Some(n as u16),
                    None => ok = false,
                },
                "words" => match self.prop_int(e, key, 3, 20) {
                    Some(n) => r.words = Some(n as u8),
                    None => ok = false,
                },
                "sets" => {
                    let Some(s) = self.prop_str(e, key) else {
                        ok = false;
                        continue;
                    };
                    let mut sets = Vec::new();
                    for part in s.split_whitespace() {
                        match CharSet::from_name(part) {
                            Some(c) if !sets.contains(&c) => sets.push(c),
                            Some(_) => {}
                            None => {
                                self.err(
                                    Code::Generate,
                                    eoff(e),
                                    "unknown character set".to_owned(),
                                    "sets are letters, lower, upper, digits and symbols",
                                );
                                ok = false;
                            }
                        }
                    }
                    if sets.is_empty() && ok {
                        self.err(
                            Code::Generate,
                            eoff(e),
                            "`sets` is empty",
                            "name at least one of letters, lower, upper, digits, symbols",
                        );
                        ok = false;
                    }
                    r.sets = Some(sets);
                }
                "separator" => r.separator = self.prop_str(e, key),
                _ => r.exclude = self.prop_str(e, key),
            }
        }
        if r.words.is_some() && (r.length.is_some() || r.sets.is_some()) {
            self.err(
                Code::Generate,
                off(node),
                "`words` makes a passphrase, so it can't be combined with `length` or `sets`",
                "keep either words=N or length/sets",
            );
            ok = false;
        }
        ok.then_some(r)
    }

    fn lint_field(&mut self, node: &KdlNode, kind: ItemType, field: &Field) {
        let entries: Vec<_> = args(node).collect();
        for (v, e) in field.values.iter().zip(entries) {
            let Value::String(s) = v else {
                if let Value::Integer(_) = v
                    && kind.sealed_fields().contains(&field.name.as_str())
                {
                    self.plain_secret(e, kind, &field.name);
                }
                continue;
            };
            if kind.sealed_fields().contains(&field.name.as_str()) || looks_secret_name(&field.name)
            {
                self.plain_secret(e, kind, &field.name);
            } else if url_has_password(s) {
                self.err(
                    Code::UrlCredentials,
                    eoff(e),
                    format!("the url in `{}` has a password in it", field.name),
                    "remove it from the url and keep it in a sealed field",
                );
            } else if looks_random(s) {
                self.err(
                    Code::HighEntropy,
                    eoff(e),
                    format!("`{}` looks like a secret but isn't sealed", field.name),
                    format!("seal it with `skel set <vault>/<item>#{}`", field.name),
                );
            }
        }
    }

    fn plain_secret(&mut self, e: &KdlEntry, kind: ItemType, field: &str) {
        self.err(
            Code::PlainSecret,
            eoff(e),
            format!("`{field}` in a {kind} is a secret, but this value isn't sealed"),
            format!("seal it with `skel set <vault>/<item>#{field}`, or let the editor seal it"),
        );
    }

    // ----- agents.skel.kdl -----

    pub(crate) fn agents(&mut self, doc: &KdlDocument, format: u32) -> Option<AgentsFile> {
        let root = &doc.nodes()[0];
        self.no_type(root);
        self.no_children(root);
        if let Some(e) = args(root).next() {
            self.err(
                Code::Value,
                eoff(e),
                "`agents` takes no arguments",
                "write agents format=1",
            );
        }
        self.props(root, &["format"]);
        self.check_root_once(doc, FileKind::Agents);
        let mut file = AgentsFile {
            format,
            default_mode: Mode::Ask,
            sensitive: Vec::new(),
            repos: Vec::new(),
            programs: Vec::new(),
        };
        let mut seen_default = false;
        let mut remotes = HashSet::new();
        let mut programs = HashSet::new();
        for node in doc.nodes().iter().skip(1) {
            match node.name().value() {
                "agents" => {}
                "default" => {
                    self.no_type(node);
                    self.no_children(node);
                    if seen_default {
                        self.err(Code::Duplicate, off(node), "a second `default`", "keep one");
                    }
                    seen_default = true;
                    if let Some(e) = args(node).next() {
                        self.err(
                            Code::Value,
                            eoff(e),
                            "`default` takes no arguments",
                            "write default mode=\"ask\"",
                        );
                    }
                    for (key, e) in self.props(node, &["mode"]) {
                        if let Some(m) = self.mode(e, key) {
                            file.default_mode = m;
                        }
                    }
                }
                "sensitive" => {
                    self.no_type(node);
                    self.no_children(node);
                    self.props(node, &[]);
                    for (s, o) in self.string_args(node, "vault id") {
                        if !is_vault_id(&s) {
                            self.err(
                                Code::VaultId,
                                o,
                                "the vault id is damaged",
                                "mark it again with `skel vaults sensitive <name> on`",
                            );
                        } else if file.sensitive.contains(&s) {
                            self.err(Code::Duplicate, o, "a vault named twice", "keep one");
                        } else {
                            file.sensitive.push(s);
                        }
                    }
                }
                "repo" => {
                    if let Some(rule) = self.repo_rule(node) {
                        if !remotes.insert(rule.remote.clone()) {
                            self.err(
                                Code::Duplicate,
                                off(node),
                                format!("two rules for repo `{}`", rule.remote),
                                "merge them",
                            );
                            continue;
                        }
                        file.repos.push(rule);
                    }
                }
                "program" => {
                    if let Some(rule) = self.program_rule(node) {
                        if !programs.insert((rule.path.clone(), rule.hash.clone())) {
                            self.err(
                                Code::Duplicate,
                                off(node),
                                format!("two rules for program `{}`", rule.path),
                                "merge them",
                            );
                            continue;
                        }
                        file.programs.push(rule);
                    }
                }
                _ => self.err(
                    Code::UnknownNode,
                    off(node),
                    "unknown node".to_owned(),
                    "agents.skel.kdl holds `default`, `sensitive`, `repo` and `program` nodes",
                ),
            }
        }
        Some(file)
    }

    fn mode(&mut self, e: &KdlEntry, key: &str) -> Option<Mode> {
        let s = self.prop_str(e, key)?;
        let m = Mode::from_name(&s);
        if m.is_none() {
            self.err(
                Code::Value,
                eoff(e),
                "unknown mode".to_owned(),
                "modes are ask, auto and off",
            );
        }
        m
    }

    fn repo_rule(&mut self, node: &KdlNode) -> Option<RepoRule> {
        self.no_type(node);
        let remote = self.one_string_arg(node, "repo remote")?;
        if remote.is_empty() || remote.chars().any(|c| c.is_whitespace() || c.is_control()) {
            self.err(
                Code::Name,
                off(node),
                "the repo remote is empty or has spaces",
                "write it like \"github.com/oz/skeletal\"",
            );
            return None;
        }
        let mut rule = RepoRule {
            remote,
            ..RepoRule::default()
        };
        for (key, e) in self.props(node, &["mode", "path"]) {
            if key == "path" {
                match self.prop_str(e, key) {
                    Some(p) if p.starts_with('/') && !p.chars().any(char::is_control) => {
                        rule.path = Some(p);
                    }
                    Some(_) => self.err(
                        Code::Value,
                        eoff(e),
                        "the repo path must be an absolute folder".to_owned(),
                        "write path=\"/home/you/src/repo\"",
                    ),
                    None => {}
                }
            } else {
                rule.mode = self.mode(e, key);
            }
        }
        for c in self.children(node) {
            self.no_type(c);
            self.no_children(c);
            match c.name().value() {
                "allow" => {
                    self.props(c, &[]);
                    for (s, o) in self.string_args(c, "pattern") {
                        match Pattern::parse(&s) {
                            Some(p) => rule.allow.push(p),
                            None => self.err(
                                Code::Reference,
                                o,
                                "bad pattern".to_owned(),
                                "write vault/item#field, using `*` for any part",
                            ),
                        }
                    }
                }
                "allow-home" => {
                    if let Some(g) = self.home_grant(
                        c,
                        "allow-home",
                        "approve the want again with `skel want approve`",
                    ) {
                        rule.allow_home.push(g);
                    }
                }
                "shell" => {
                    if let Some(g) = self.home_grant(c, "shell", "allow it again with `skel allow`")
                    {
                        if rule.shell.iter().any(|x| x.env == g.env) {
                            self.err(
                                Code::Duplicate,
                                off(c),
                                "a variable listed twice",
                                "keep one",
                            );
                        } else {
                            rule.shell.push(g);
                        }
                    }
                }
                "mcp" => {
                    let mut wants = Vec::new();
                    for (key, e) in self.props(c, &["wants"]) {
                        if let Some(s) = self.prop_str(e, key) {
                            for w in s.split(' ').filter(|w| !w.is_empty()) {
                                if is_env_name(w) {
                                    wants.push(w.to_owned());
                                } else {
                                    self.err(
                                        Code::Name,
                                        eoff(e),
                                        "this isn't a list of variable names".to_owned(),
                                        "write wants=\"A B\"",
                                    );
                                }
                            }
                        }
                    }
                    let argv: Vec<String> = self
                        .string_args(c, "command word")
                        .into_iter()
                        .map(|(s, _)| s)
                        .collect();
                    if argv.is_empty() {
                        continue;
                    }
                    let server = McpServer::new(&argv, &wants);
                    if rule.mcp.contains(&server) {
                        self.err(
                            Code::Duplicate,
                            off(c),
                            "a command listed twice",
                            "keep one",
                        );
                    } else {
                        rule.mcp.push(server);
                    }
                }
                _ => self.err(
                    Code::UnknownNode,
                    off(c),
                    "unknown rule".to_owned(),
                    "repo rules are `allow`, `allow-home`, `mcp` and `shell`",
                ),
            }
        }
        Some(rule)
    }

    /// `allow-home "VAR" vault="vlt_…"` and `shell "VAR" vault="vlt_…"`:
    /// a variable and the home vault it comes from.
    fn home_grant(&mut self, c: &KdlNode, what: &str, fix: &str) -> Option<HomeGrant> {
        let env = self.one_string_arg(c, "variable name")?;
        if !is_env_name(&env) {
            self.err(
                Code::Name,
                off(c),
                "this isn't a valid variable name".to_owned(),
                "use letters, digits and `_`",
            );
            return None;
        }
        let mut vault_id = None;
        let before = self.sink.items.len();
        for (key, e) in self.props(c, &["vault"]) {
            if let Some(s) = self.prop_str(e, key) {
                if is_vault_id(&s) {
                    vault_id = Some(s);
                } else {
                    self.err(Code::VaultId, eoff(e), "the vault id is damaged", fix);
                }
            }
        }
        match vault_id {
            Some(vault_id) => Some(HomeGrant { env, vault_id }),
            None => {
                if self.sink.items.len() == before {
                    self.err(
                        Code::VaultId,
                        off(c),
                        format!("`{what}` needs vault=\"vlt_…\""),
                        fix,
                    );
                }
                None
            }
        }
    }

    fn program_rule(&mut self, node: &KdlNode) -> Option<ProgramRule> {
        self.no_type(node);
        let path = self.one_string_arg(node, "program path")?;
        if !path.starts_with('/') || path.chars().any(char::is_control) {
            self.err(
                Code::Value,
                off(node),
                "the program must be an absolute path",
                "write program \"/home/you/bin/deploy.sh\" hash=\"…\"",
            );
            return None;
        }
        let mut hash = None;
        let before = self.sink.items.len();
        for (key, e) in self.props(node, &["hash"]) {
            if let Some(h) = self.prop_str(e, key) {
                if is_hash_hex(&h) {
                    hash = Some(h);
                } else {
                    self.err(
                        Code::Value,
                        eoff(e),
                        "the hash is damaged",
                        "remove this rule; the program will ask again",
                    );
                }
            }
        }
        let Some(hash) = hash else {
            if self.sink.items.len() == before {
                self.err(
                    Code::Value,
                    off(node),
                    "`program` needs hash=\"…\"",
                    "remove this rule; the program will ask again",
                );
            }
            return None;
        };
        let mut rule = ProgramRule {
            path,
            hash,
            gets: Vec::new(),
        };
        for c in self.children(node) {
            self.no_type(c);
            self.no_children(c);
            if c.name().value() != "get" {
                self.err(
                    Code::UnknownNode,
                    off(c),
                    "unknown rule".to_owned(),
                    "program rules are `get`",
                );
                continue;
            }
            let Some(item) = self.one_string_arg(c, "item name") else {
                continue;
            };
            if !is_item_name(&item) {
                self.err(
                    Code::Name,
                    off(c),
                    "this isn't a valid item name".to_owned(),
                    "write get \"item\" vault=\"vlt_…\"",
                );
                continue;
            }
            let mut vault_id = None;
            let before = self.sink.items.len();
            for (key, e) in self.props(c, &["vault"]) {
                if let Some(s) = self.prop_str(e, key) {
                    if is_vault_id(&s) {
                        vault_id = Some(s);
                    } else {
                        self.err(
                            Code::VaultId,
                            eoff(e),
                            "the vault id is damaged",
                            "remove this line; the program will ask again",
                        );
                    }
                }
            }
            match vault_id {
                Some(vault_id) => {
                    let g = ProgramGet { item, vault_id };
                    if rule.gets.contains(&g) {
                        self.err(Code::Duplicate, off(c), "an item listed twice", "keep one");
                    } else {
                        rule.gets.push(g);
                    }
                }
                None if self.sink.items.len() == before => self.err(
                    Code::VaultId,
                    off(c),
                    "`get` needs vault=\"vlt_…\"",
                    "remove this line; the program will ask again",
                ),
                None => {}
            }
        }
        Some(rule)
    }

    // ----- skeletal.kdl -----

    pub(crate) fn repo(&mut self, doc: &KdlDocument, format: u32) -> Option<RepoConfig> {
        let root = &doc.nodes()[0];
        self.no_type(root);
        self.no_children(root);
        if let Some(e) = args(root).next() {
            self.err(
                Code::Value,
                eoff(e),
                "`skeletal` takes no arguments",
                "write skeletal format=1",
            );
        }
        self.props(root, &["format"]);
        self.check_root_once(doc, FileKind::Repo);
        let mut cfg = RepoConfig {
            format,
            vaults: Vec::new(),
            envs: Vec::new(),
            wants: Vec::new(),
            deny: Vec::new(),
        };
        let mut seen_agents = false;
        // Refs are checked after all vaults are known, so order doesn't matter.
        let mut refs: Vec<(String, usize)> = Vec::new();
        for node in doc.nodes().iter().skip(1) {
            self.no_type(node);
            match node.name().value() {
                "skeletal" => {}
                "vault" => {
                    self.no_children(node);
                    let Some(name) = self.one_string_arg(node, "vault name") else {
                        continue;
                    };
                    if !is_vault_name(&name) {
                        self.err(
                            Code::Name,
                            off(node),
                            "this vault name isn't allowed".to_owned(),
                            "use a-z, 0-9, `_` and `-`, up to 64 characters",
                        );
                        continue;
                    }
                    let mut store = None;
                    for (key, e) in self.props(node, &["store"]) {
                        if let Some(s) = self.prop_str(e, key) {
                            match parse_store(&s) {
                                Ok(st) => store = Some(st),
                                Err(why) => self.err(Code::Store, eoff(e), format!("this store isn't allowed: {why}"), "use ref:, git: (ssh or https), s3:, webdav: (https), folder: or server: (https)"),
                            }
                        }
                    }
                    if cfg.vaults.iter().any(|v| v.name == name) {
                        self.err(
                            Code::Duplicate,
                            off(node),
                            format!("vault `{name}` is declared twice"),
                            "keep one",
                        );
                        continue;
                    }
                    match store {
                        Some(store) => cfg.vaults.push(VaultDecl { name, store }),
                        None if !node.entries().iter().any(|e| e.name().is_some()) => self.err(
                            Code::Store,
                            off(node),
                            format!("vault `{name}` needs store=\"…\""),
                            "e.g. store=\"ref:refs/skeletal/vault\"",
                        ),
                        None => {}
                    }
                }
                "env" => {
                    self.props(node, &[]);
                    let name = match args(node).count() {
                        0 => None,
                        _ => {
                            let n = self.one_string_arg(node, "environment name");
                            match n {
                                Some(n) if is_vault_name(&n) => Some(n),
                                Some(_) => {
                                    self.err(
                                        Code::Name,
                                        off(node),
                                        "this environment name isn't allowed".to_owned(),
                                        "use a-z, 0-9, `_` and `-`",
                                    );
                                    continue;
                                }
                                None => continue,
                            }
                        }
                    };
                    if cfg.envs.iter().any(|e| e.name == name) {
                        let label = name
                            .as_deref()
                            .map_or("the default `env` block".to_owned(), |n| {
                                format!("env `{n}`")
                            });
                        self.err(
                            Code::Duplicate,
                            off(node),
                            format!("{label} appears twice"),
                            "merge them",
                        );
                        continue;
                    }
                    let mut block = EnvBlock {
                        name,
                        vars: Vec::new(),
                    };
                    for v in self.children(node) {
                        self.no_type(v);
                        self.no_children(v);
                        self.props(v, &[]);
                        let var = v.name().value().to_owned();
                        if !is_env_name(&var) {
                            self.err(
                                Code::Name,
                                off(v),
                                "this isn't a valid variable name".to_owned(),
                                "use letters, digits and `_`, not starting with a digit",
                            );
                            continue;
                        }
                        if is_loader_env(&var) {
                            self.err(
                                Code::Name,
                                off(v),
                                "skel run never sets this variable".to_owned(),
                                "it changes how programs start, so it can't come from a vault",
                            );
                            continue;
                        }
                        let a: Vec<_> = args(v).collect();
                        let [e] = a.as_slice() else {
                            self.err(
                                Code::Value,
                                off(v),
                                format!("`{var}` needs one (ref)\"vault/item#field\""),
                                "write NAME (ref)\"vault/item#field\"",
                            );
                            continue;
                        };
                        if e.ty().map(|t| t.value()) != Some("ref") {
                            self.err(Code::Reference, eoff(e), format!("`{var}` must be a (ref), never a plain value"), "write NAME (ref)\"vault/item#field\" and keep the value in the vault");
                            continue;
                        }
                        let Some(Value::Ref(r)) = self.value(e, &var) else {
                            continue;
                        };
                        if block.vars.iter().any(|(n, _)| *n == var) {
                            self.err(
                                Code::Duplicate,
                                off(v),
                                format!("`{var}` is set twice"),
                                "keep one",
                            );
                            continue;
                        }
                        refs.push((r.vault.clone(), eoff(e)));
                        block.vars.push((var, r));
                    }
                    cfg.envs.push(block);
                }
                "want" => {
                    self.no_children(node);
                    self.props(node, &[]);
                    for (w, o) in self.string_args(node, "variable name") {
                        if !is_env_name(&w) {
                            self.err(
                                Code::Name,
                                o,
                                "this isn't a valid variable name".to_owned(),
                                "use letters, digits and `_`",
                            );
                        } else if is_loader_env(&w) {
                            self.err(
                                Code::Name,
                                o,
                                "skel run never sets this variable".to_owned(),
                                "it changes how programs start, so it can't come from a vault",
                            );
                        } else if cfg.wants.contains(&w) {
                            self.err(
                                Code::Duplicate,
                                o,
                                "this variable is wanted twice".to_owned(),
                                "keep one",
                            );
                        } else {
                            cfg.wants.push(w);
                        }
                    }
                }
                "agents" => {
                    self.props(node, &[]);
                    if seen_agents {
                        self.err(
                            Code::Duplicate,
                            off(node),
                            "a second `agents` block",
                            "merge them",
                        );
                    }
                    seen_agents = true;
                    for c in self.children(node) {
                        self.no_type(c);
                        self.no_children(c);
                        self.props(c, &[]);
                        if c.name().value() != "deny" {
                            self.err(
                                Code::UnknownNode,
                                off(c),
                                "this node isn't allowed here".to_owned(),
                                "a repo's rules can only deny: deny \"vault/*\"",
                            );
                            continue;
                        }
                        for (s, o) in self.string_args(c, "pattern") {
                            match Pattern::parse(&s) {
                                Some(p) => cfg.deny.push(p),
                                None => self.err(
                                    Code::Reference,
                                    o,
                                    "bad pattern".to_owned(),
                                    "write vault/item#field, using `*` for any part",
                                ),
                            }
                        }
                    }
                }
                _ => self.err(
                    Code::UnknownNode,
                    off(node),
                    "unknown node".to_owned(),
                    "skeletal.kdl holds vault, env, want and agents nodes",
                ),
            }
        }
        for (vault, o) in refs {
            if !cfg.vaults.iter().any(|v| v.name == vault) {
                self.err(
                    Code::Scope,
                    o,
                    format!("vault `{vault}` isn't declared in this file"),
                    format!(
                        "add vault \"{vault}\" store=\"…\", or ask for a home value with `want`"
                    ),
                );
            }
        }
        cfg.envs.sort_by_key(|a| a.name.is_some());
        Some(cfg)
    }
}

/// `skeletal:v1:` followed by unpadded base64url long enough for a body.
pub fn is_sealed_text(s: &str) -> bool {
    let Some(body) = s.strip_prefix(SEALED_PREFIX) else {
        return false;
    };
    let ok_chars = body
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    ok_chars && body.len() % 4 != 1 && body.len() * 3 / 4 >= MIN_SEALED_BODY
}

/// Parses a `store=` value against the allowlist (SPEC-001 P2).
pub fn parse_store(s: &str) -> Result<Store, &'static str> {
    if s.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("it contains spaces or control characters");
    }
    let (scheme, rest) = s.split_once(':').ok_or("it needs a kind, like `git:`")?;
    if rest.is_empty() {
        return Err("nothing follows the kind");
    }
    match scheme {
        "ref" => {
            let name = rest
                .strip_prefix("refs/skeletal/")
                .ok_or("hidden refs live under refs/skeletal/")?;
            let ok = !name.is_empty()
                && name.split('/').all(|p| {
                    !p.is_empty()
                        && !p.starts_with('.')
                        && !p.ends_with(".lock")
                        && p.bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
                })
                && !name.contains("..");
            ok.then(|| Store::Ref(rest.to_owned()))
                .ok_or("that isn't a valid ref name")
        }
        "git" => {
            if rest.starts_with("https://") && url_host_ok(&rest[8..]) {
                Ok(Store::Git(rest.to_owned()))
            } else if let Some(after) = rest.strip_prefix("ssh://") {
                // ssh may name a user, never a password.
                let after = match after.split('/').next().unwrap_or("").split_once('@') {
                    Some((user, _)) if !user.is_empty() && !user.contains(':') => {
                        &after[user.len() + 1..]
                    }
                    _ => after,
                };
                if url_host_ok(after) && !after.starts_with('-') {
                    Ok(Store::Git(rest.to_owned()))
                } else {
                    Err("git stores must use ssh or https")
                }
            } else if is_scp_like(rest) {
                Ok(Store::Git(rest.to_owned()))
            } else {
                Err("git stores must use ssh or https")
            }
        }
        "webdav" | "server" => {
            let ok = rest.strip_prefix("https://").is_some_and(url_host_ok);
            let st = if scheme == "webdav" {
                Store::Webdav(rest.to_owned())
            } else {
                Store::Server(rest.to_owned())
            };
            ok.then_some(st).ok_or("this store must use https")
        }
        "s3" => {
            let (bucket, _prefix) = rest.split_once('/').unwrap_or((rest, ""));
            let ok = (3..=63).contains(&bucket.len())
                && bucket.bytes().all(|b| {
                    b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-'
                });
            ok.then(|| Store::S3(rest.to_owned()))
                .ok_or("write s3:bucket/prefix")
        }
        "folder" => {
            let outside_repo = rest.starts_with('/')
                || rest.starts_with('~')
                || rest.split('/').any(|p| p == "..");
            Ok(Store::Folder {
                path: rest.to_owned(),
                outside_repo,
            })
        }
        _ => Err("unknown store kind"),
    }
}

/// Host part of a URL after the scheme: no credentials, sane characters.
fn url_host_ok(after_scheme: &str) -> bool {
    let authority = after_scheme.split('/').next().unwrap_or("");
    !authority.is_empty()
        && !authority.contains('@')
        && authority
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-.:[]".contains(&b))
}

/// `user@host:path`, the scp-like ssh form git accepts.
fn is_scp_like(s: &str) -> bool {
    let Some((userhost, path)) = s.split_once(':') else {
        return false;
    };
    let host = userhost.rsplit_once('@').map_or(userhost, |(_, h)| h);
    !path.is_empty()
        && !path.starts_with('/')
        && !host.is_empty()
        && !path.starts_with(':')
        && userhost
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._@".contains(&b))
        && !host.starts_with('-')
}

fn looks_secret_name(field: &str) -> bool {
    [
        "password", "passwd", "secret", "token", "private", "pin", "cvc", "api-key", "apikey",
    ]
    .iter()
    .any(|w| field.contains(w))
}

fn url_has_password(s: &str) -> bool {
    let Some((_, rest)) = s.split_once("://") else {
        return false;
    };
    let authority = rest.split('/').next().unwrap_or("");
    authority
        .rsplit_once('@')
        .is_some_and(|(userinfo, _)| userinfo.contains(':'))
}

/// A long token with no spaces and high character entropy (F7, W8).
pub(crate) fn looks_random(s: &str) -> bool {
    if s.len() < 20 || s.len() > 4096 || s.contains(char::is_whitespace) || s.contains("://") {
        return false;
    }
    let mut counts = [0u32; 256];
    for b in s.bytes() {
        counts[b as usize] += 1;
    }
    let n = s.len() as f64;
    let entropy: f64 = counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = f64::from(c) / n;
            -p * p.log2()
        })
        .sum();
    let classes = [
        s.bytes().any(|b| b.is_ascii_lowercase()),
        s.bytes().any(|b| b.is_ascii_uppercase()),
        s.bytes().any(|b| b.is_ascii_digit()),
    ]
    .iter()
    .filter(|x| **x)
    .count();
    entropy > 4.0 && classes >= 2
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stores() {
        assert!(matches!(
            parse_store("ref:refs/skeletal/vault"),
            Ok(Store::Ref(_))
        ));
        assert!(parse_store("ref:refs/heads/main").is_err());
        assert!(parse_store("ref:refs/skeletal/../x").is_err());
        assert!(matches!(
            parse_store("git:git@github.com:acme/secrets.git"),
            Ok(Store::Git(_))
        ));
        assert!(matches!(
            parse_store("git:https://github.com/acme/s.git"),
            Ok(Store::Git(_))
        ));
        assert!(matches!(
            parse_store("git:ssh://git@github.com/acme/s.git"),
            Ok(Store::Git(_))
        ));
        assert!(parse_store("git:https://user:pw@github.com/a").is_err());
        assert!(parse_store("git:ext::sh -c touch% /tmp/pwned").is_err());
        assert!(parse_store("git:ext::sh").is_err());
        assert!(parse_store("git:file:///etc").is_err());
        assert!(parse_store("git:http://example.com/x").is_err());
        assert!(parse_store("git:-oProxyCommand=x:y").is_err());
        assert!(parse_store("webdav:http://x").is_err());
        assert!(matches!(
            parse_store("server:https://skel.example.com"),
            Ok(Store::Server(_))
        ));
        assert!(matches!(parse_store("s3:my-bucket/team"), Ok(Store::S3(_))));
        assert!(parse_store("s3:BAD").is_err());
        assert_eq!(
            parse_store("folder:secrets"),
            Ok(Store::Folder {
                path: "secrets".into(),
                outside_repo: false
            })
        );
        assert!(matches!(
            parse_store("folder:../x"),
            Ok(Store::Folder {
                outside_repo: true,
                ..
            })
        ));
        assert!(matches!(
            parse_store("folder:/mnt/nas"),
            Ok(Store::Folder {
                outside_repo: true,
                ..
            })
        ));
        assert!(parse_store("nope:x").is_err());
    }

    #[test]
    fn diagnostics_never_echo_values() {
        let pw = "hunter2-Sup3rSecret";
        let files = [
            format!(
                "skeletal format=1\n\nvault \"x\" store=\"git:https://oz:{pw}@github.com/a\"\n"
            ),
            format!("skeletal format=1\n\nenv {{\n    {pw} (ref)\"v/i#f\"\n}}\n"),
            format!("vault format=1 id=\"v_aaaaaaaaaaaaaaaaaaaaaaaaaa\"\n\nitem \"{pw}\" {{\n}}\n"),
            format!("skeletal format=1\n\nwant \"{pw}\"\n"),
            format!("skeletal format=1\n\n{pw} \"x\"\n"),
            format!("skeletal format=1 {pw}=\"x\"\n"),
            format!("agents format=1\n\n{pw} \"x\"\n"),
            format!("vault format=1 id=\"v_aaaaaaaaaaaaaaaaaaaaaaaaaa\"\n\n{pw} \"x\"\n"),
            format!("skeletal format=1 \"{pw}\n"),
            format!("{pw}\n"),
            format!("skeletal format=1 x={pw}\n"),
            format!("skeletal format=1\nwant {pw} {{\n"),
            format!("skeletal format=1\nwant \"a\" ({pw})\"b\"\n"),
            format!(
                "vault format=1 id=\"v_aaaaaaaaaaaaaaaaaaaaaaaaaa\"\n\nitem ({pw})\"x\" {{\n}}\n"
            ),
            format!("skeletal format=1\n\n({pw})want \"A\"\n"),
            format!("skeletal format=1\n\n{pw}{}\n", " 1".repeat(65)),
            format!(
                "skeletal format=1\n\n{pw}{}\n",
                (0..33).map(|i| format!(" p{i}=1")).collect::<String>()
            ),
            format!("skeletal format=1\n\n{pw} /* note */ \"x\"\n"),
        ];
        for text in files {
            let diags = match crate::format::parse(&text) {
                Ok(p) => p.warnings,
                Err(d) => d,
            };
            assert!(
                !diags.is_empty(),
                "expected a diagnostic for {} bytes",
                text.len()
            );
            for d in &diags {
                let all = format!("{} {}", d.message, d.fix);
                assert!(
                    !all.contains(pw),
                    "diagnostic echoed the value: {}",
                    d.message
                );
            }
        }
    }

    #[test]
    fn debug_hides_plain_values() {
        let v = Value::String("hunter2".into());
        assert_eq!(format!("{v:?}"), "String(<7 bytes>)");
    }

    #[test]
    fn heuristics() {
        assert!(looks_random("sk-proj-9fJ2kLm8Qx7Zp3Rt6Vw1Yb4N"));
        assert!(!looks_random("hello-world-this-is-text"));
        assert!(!looks_random("https://example.com/aB3dE5fG7hJ9kL1mN"));
        assert!(url_has_password("https://oz:hunter2@example.com/"));
        assert!(!url_has_password("https://oz@example.com/"));
        assert!(looks_secret_name("db-password"));
        assert!(!looks_secret_name("username"));
    }
}
