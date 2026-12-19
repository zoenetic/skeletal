//! Editing a vault file in place (for skeletald): set a field, add or
//! remove an item. Works on the parsed KDL tree, so comments and other
//! items stay as they were. Every edit ends with a full re-check, so an
//! edit can never produce a file the parser would refuse.

use kdl::{KdlDocument, KdlEntry, KdlNode, KdlValue};

use super::error::Diagnostic;
use super::model::{FileKind, Recipe};
use super::{Parsed, RefPath, parse};

/// A value to write into a field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NewValue {
    Plain(String),
    /// Full `skeletal:v1:…` text.
    Sealed(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EditError {
    NotVault,
    ReadOnly,
    NoItem,
    /// An item of that name is already there.
    Exists,
    /// The edit made a file the parser refuses (bad name, type, …).
    Invalid(Vec<Diagnostic>),
}

impl std::fmt::Display for EditError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            EditError::NotVault => f.write_str("not a vault file"),
            EditError::ReadOnly => {
                f.write_str("this vault was written by a newer Skeletal; update to edit it")
            }
            EditError::NoItem => f.write_str("no such item"),
            EditError::Exists => f.write_str("an item of that name is already there"),
            EditError::Invalid(d) => match d.first() {
                Some(d) => write!(f, "{}", d.message),
                None => f.write_str("the edit isn't valid"),
            },
        }
    }
}

impl std::error::Error for EditError {}

#[derive(Debug, Clone)]
pub struct Editor {
    doc: KdlDocument,
}

fn arg0(n: &KdlNode) -> Option<&str> {
    n.entries()
        .iter()
        .find(|e| e.name().is_none())
        .and_then(|e| e.value().as_string())
}

fn value_entry(v: &NewValue) -> KdlEntry {
    match v {
        NewValue::Plain(s) => KdlEntry::new(KdlValue::String(s.clone())),
        NewValue::Sealed(s) => {
            let mut e = KdlEntry::new(KdlValue::String(s.clone()));
            e.set_ty("sealed");
            e
        }
    }
}

impl Parsed {
    pub fn edit(&self) -> Result<Editor, EditError> {
        if self.read_only() {
            return Err(EditError::ReadOnly);
        }
        if self.kind != FileKind::Vault {
            return Err(EditError::NotVault);
        }
        Ok(Editor {
            doc: self.doc.clone(),
        })
    }
}

impl Editor {
    fn item_mut(&mut self, name: &str) -> Option<&mut KdlNode> {
        self.doc
            .nodes_mut()
            .iter_mut()
            .skip(1)
            .find(|n| arg0(n) == Some(name))
    }

    pub fn has_item(&self, name: &str) -> bool {
        self.doc
            .nodes()
            .iter()
            .skip(1)
            .any(|n| arg0(n) == Some(name))
    }

    /// Adds an empty item at the end. Returns false if it already exists.
    pub fn add_item(&mut self, kind: &str, name: &str, env: Option<&str>) -> bool {
        if self.has_item(name) {
            return false;
        }
        let mut n = KdlNode::new(kind);
        n.push(KdlEntry::new(KdlValue::String(name.to_owned())));
        if let Some(env) = env {
            n.push(KdlEntry::new_prop("env", KdlValue::String(env.to_owned())));
        }
        self.doc.nodes_mut().push(n);
        true
    }

    pub fn set_env(&mut self, item: &str, env: Option<&str>) -> Result<(), EditError> {
        let n = self.item_mut(item).ok_or(EditError::NoItem)?;
        n.entries_mut()
            .retain(|e| e.name().is_none_or(|k| k.value() != "env"));
        if let Some(env) = env {
            n.push(KdlEntry::new_prop("env", KdlValue::String(env.to_owned())));
        }
        Ok(())
    }

    /// Sets a field's values, keeping its `generate` recipe and comments.
    pub fn set_field(
        &mut self,
        item: &str,
        field: &str,
        values: &[NewValue],
    ) -> Result<(), EditError> {
        let n = self.item_mut(item).ok_or(EditError::NoItem)?;
        let children = n.ensure_children();
        let idx = match children
            .nodes()
            .iter()
            .position(|c| c.name().value() == field)
        {
            Some(i) => i,
            None => {
                children.nodes_mut().push(KdlNode::new(field));
                children.nodes().len() - 1
            }
        };
        let f = &mut children.nodes_mut()[idx];
        f.entries_mut().clear();
        for v in values {
            f.push(value_entry(v));
        }
        Ok(())
    }

    pub fn remove_field(&mut self, item: &str, field: &str) -> Result<bool, EditError> {
        let n = self.item_mut(item).ok_or(EditError::NoItem)?;
        let Some(children) = n.children_mut() else {
            return Ok(false);
        };
        let before = children.nodes().len();
        children.nodes_mut().retain(|c| c.name().value() != field);
        Ok(children.nodes().len() != before)
    }

    /// Stores a `generate` recipe under the field (for `skel rotate`).
    pub fn set_recipe(&mut self, item: &str, field: &str, r: &Recipe) -> Result<(), EditError> {
        let n = self.item_mut(item).ok_or(EditError::NoItem)?;
        let children = n.ensure_children();
        let f = children
            .nodes_mut()
            .iter_mut()
            .find(|c| c.name().value() == field)
            .ok_or(EditError::NoItem)?;
        let mut g = KdlNode::new("generate");
        if let Some(l) = r.length {
            g.push(KdlEntry::new_prop(
                "length",
                KdlValue::Integer(i128::from(l)),
            ));
        }
        if let Some(w) = r.words {
            g.push(KdlEntry::new_prop(
                "words",
                KdlValue::Integer(i128::from(w)),
            ));
        }
        if let Some(sets) = &r.sets {
            let s: Vec<&str> = sets.iter().map(|c| c.as_str()).collect();
            g.push(KdlEntry::new_prop("sets", KdlValue::String(s.join(" "))));
        }
        if let Some(s) = &r.separator {
            g.push(KdlEntry::new_prop("separator", KdlValue::String(s.clone())));
        }
        if let Some(s) = &r.exclude {
            g.push(KdlEntry::new_prop("exclude", KdlValue::String(s.clone())));
        }
        let fc = f.ensure_children();
        fc.nodes_mut().retain(|c| c.name().value() != "generate");
        fc.nodes_mut().push(g);
        Ok(())
    }

    /// Puts `item` exactly as it is in `src` (tags, title, typed values,
    /// refs, recipes, comments), replacing any item of that name here.
    /// Returns false if `src` has no such item.
    pub fn put_item_from(&mut self, src: &Parsed, item: &str) -> bool {
        let Some(node) = src
            .doc
            .nodes()
            .iter()
            .skip(1)
            .find(|n| arg0(n) == Some(item))
            .cloned()
        else {
            return false;
        };
        let at = self
            .doc
            .nodes()
            .iter()
            .skip(1)
            .position(|n| arg0(n) == Some(item));
        match at {
            Some(i) => self.doc.nodes_mut()[i + 1] = node,
            None => self.doc.nodes_mut().push(node),
        }
        true
    }

    /// Renames an item, keeping its type, fields, recipes and comments.
    /// Its sealed values stay as they are: they're bound to the old name,
    /// so the caller seals them again under the new one.
    pub fn rename_item(&mut self, from: &str, to: &str) -> Result<(), EditError> {
        if from == to || self.has_item(to) {
            return Err(EditError::Exists);
        }
        let n = self.item_mut(from).ok_or(EditError::NoItem)?;
        let e = n
            .entries_mut()
            .iter_mut()
            .find(|e| e.name().is_none())
            .ok_or(EditError::NoItem)?;
        e.set_value(KdlValue::String(to.to_owned()));
        e.clear_format();
        Ok(())
    }

    /// Points every `(ref)"vault/from…"` at `vault/to…`, field kept.
    /// Returns the items whose refs changed.
    pub fn retarget_refs(&mut self, vault: &str, from: &str, to: &str) -> Vec<String> {
        let mut changed = Vec::new();
        for n in self.doc.nodes_mut().iter_mut().skip(1) {
            let Some(item) = arg0(n).map(str::to_owned) else {
                continue;
            };
            let Some(children) = n.children_mut() else {
                continue;
            };
            let mut hit = false;
            for f in children.nodes_mut() {
                for e in f.entries_mut() {
                    if e.ty().map(|t| t.value()) != Some("ref") {
                        continue;
                    }
                    let Some(r) = e.value().as_string().and_then(|s| RefPath::parse(s).ok()) else {
                        continue;
                    };
                    if r.vault != vault || r.item != from {
                        continue;
                    }
                    let new = match &r.field {
                        Some(f) => format!("{vault}/{to}#{f}"),
                        None => format!("{vault}/{to}"),
                    };
                    e.set_value(KdlValue::String(new));
                    e.clear_format();
                    hit = true;
                }
            }
            if hit {
                changed.push(item);
            }
        }
        changed
    }

    pub fn remove_item(&mut self, item: &str) -> bool {
        let before = self.doc.nodes().len();
        let mut first = true;
        self.doc
            .nodes_mut()
            .retain(|n| std::mem::take(&mut first) || arg0(n) != Some(item));
        self.doc.nodes().len() != before
    }

    /// Re-checks the edited file and returns it in canonical layout.
    pub fn finish(mut self) -> Result<Parsed, EditError> {
        // Drop layout on nodes we built so the canonical writer lays them out.
        for n in self.doc.nodes_mut().iter_mut() {
            if n.format().is_none() {
                n.autoformat();
            }
        }
        let text = super::emit::canonical(&self.doc, FileKind::Vault);
        parse(&text).map_err(EditError::Invalid)
    }
}

/// Always a quoted KDL string (the canonical layout quotes strings).
fn quote(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Writes home rules (`agents.skel.kdl`) in canonical layout. The file is
/// managed by Skeletal: skeletald keeps its MAC and ignores it if edited
/// by hand until you confirm it.
pub fn agents_text(a: &super::AgentsFile) -> String {
    let mut out = format!(
        "agents format={}\n\ndefault mode=\"{}\"\n",
        super::FORMAT,
        a.default_mode.as_str()
    );
    if !a.sensitive.is_empty() {
        let ids: Vec<String> = a.sensitive.iter().map(|s| quote(s)).collect();
        out.push_str(&format!("\nsensitive {}\n", ids.join(" ")));
    }
    for r in &a.repos {
        out.push_str(&format!("\nrepo {}", quote(&r.remote)));
        if let Some(p) = &r.path {
            out.push_str(&format!(" path={}", quote(p)));
        }
        if let Some(m) = r.mode {
            out.push_str(&format!(" mode=\"{}\"", m.as_str()));
        }
        if r.allow.is_empty() && r.allow_home.is_empty() && r.mcp.is_empty() && r.shell.is_empty() {
            out.push('\n');
            continue;
        }
        out.push_str(" {\n");
        for p in &r.allow {
            out.push_str(&format!("    allow {}\n", quote(p.as_str())));
        }
        for g in &r.allow_home {
            out.push_str(&format!(
                "    allow-home {} vault={}\n",
                quote(&g.env),
                quote(&g.vault_id)
            ));
        }
        for m in &r.mcp {
            let words: Vec<String> = m.argv.iter().map(|w| quote(w)).collect();
            out.push_str(&format!("    mcp {}", words.join(" ")));
            if !m.wants.is_empty() {
                out.push_str(&format!(" wants={}", quote(&m.wants.join(" "))));
            }
            out.push('\n');
        }
        for g in &r.shell {
            out.push_str(&format!(
                "    shell {} vault={}\n",
                quote(&g.env),
                quote(&g.vault_id)
            ));
        }
        out.push_str("}\n");
    }
    for p in &a.programs {
        out.push_str(&format!(
            "\nprogram {} hash={}",
            quote(&p.path),
            quote(&p.hash)
        ));
        if p.gets.is_empty() {
            out.push('\n');
            continue;
        }
        out.push_str(" {\n");
        for g in &p.gets {
            out.push_str(&format!(
                "    get {} vault={}\n",
                quote(&g.item),
                quote(&g.vault_id)
            ));
        }
        out.push_str("}\n");
    }
    out
}

/// A new, empty home vault file.
pub fn new_vault(name: &str, id: &str) -> Result<Parsed, EditError> {
    let text = format!("vault \"{name}\" id=\"{id}\" format={}\n", super::FORMAT);
    parse(&text).map_err(EditError::Invalid)
}

#[cfg(test)]
mod tests {
    use super::super::{AgentsFile, HomeGrant, Mode, RepoRule, SkelFile};

    #[test]
    fn agents_round_trip() {
        let a = AgentsFile {
            format: 1,
            default_mode: Mode::Ask,
            sensitive: vec![ID.into()],
            repos: vec![RepoRule {
                path: Some("/home/oz/src/skeletal".into()),
                remote: "github.com/oz/skeletal".into(),
                mode: Some(Mode::Auto),
                allow: vec![],
                allow_home: vec![HomeGrant {
                    env: "OPENAI_API_KEY".into(),
                    vault_id: ID.into(),
                }],
                mcp: vec![super::super::McpServer::new(
                    &[
                        "npx".into(),
                        "-y".into(),
                        "@modelcontextprotocol/server-github".into(),
                        "say \"hi\"".into(),
                    ],
                    &["GITHUB_TOKEN".into(), "A".into()],
                )],
                shell: vec![HomeGrant {
                    env: "OPENAI_API_KEY".into(),
                    vault_id: ID.into(),
                }],
            }],
            programs: vec![super::super::ProgramRule {
                path: "/home/oz/bin/deploy \"prod\".sh".into(),
                hash: "ab".repeat(32),
                gets: vec![super::super::ProgramGet {
                    item: "openai".into(),
                    vault_id: ID.into(),
                }],
            }],
        };
        let text = agents_text(&a);
        let p = parse(&text).unwrap();
        assert_eq!(p.file, SkelFile::Agents(a));
        assert_eq!(p.canonical(), text);
    }

    use super::*;

    const ID: &str = "vlt_4q7k2m3x3w6r5t7v6y2z2a4b6c";

    fn sealed(field: &str) -> String {
        let key = crate::crypto::Key::from_bytes([7; 32]);
        let path = crate::crypto::seal::ValuePath {
            vault_id: ID,
            item_type: "env",
            item_name: "x",
            field,
        };
        crate::crypto::seal::seal(&key, 1, path, 1, b"", b"v").unwrap()
    }

    fn vault(p: &Parsed) -> &super::super::VaultFile {
        match &p.file {
            SkelFile::Vault(v) => v,
            _ => panic!("not a vault"),
        }
    }

    #[test]
    fn edits_keep_comments() {
        let s = sealed("password");
        let text = format!(
            "vault \"personal\" id=\"{ID}\" format=1\n\n// my bank\nlogin \"bank\" {{\n    username \"oz\"\n    password (sealed)\"{s}\" {{\n        generate length=32\n    }}\n}}\n"
        );
        let p = parse(&text).unwrap();
        let mut e = p.edit().unwrap();
        assert!(e.add_item("api-key", "openai", Some("OPENAI_API_KEY")));
        assert!(!e.add_item("api-key", "openai", None));
        e.set_field("openai", "value", &[NewValue::Sealed(sealed("value"))])
            .unwrap();
        e.set_field("bank", "password", &[NewValue::Sealed(sealed("password"))])
            .unwrap();
        e.set_field(
            "bank",
            "url",
            &[NewValue::Plain("https://bank.example".into())],
        )
        .unwrap();
        let out = e.finish().unwrap();
        let s = out.canonical();
        assert!(s.contains("// my bank"), "{s}");
        assert!(s.contains("generate length=32"), "{s}");
        let v = vault(&out);
        assert_eq!(
            v.item("openai").unwrap().env.as_deref(),
            Some("OPENAI_API_KEY")
        );
        assert_eq!(v.items.len(), 2);

        let mut e = out.edit().unwrap();
        assert!(e.remove_item("bank"));
        assert!(!e.remove_item("bank"));
        let out = e.finish().unwrap();
        assert_eq!(vault(&out).items.len(), 1);
        assert!(!out.canonical().contains("my bank"));
    }

    #[test]
    fn renames_keep_the_item_and_move_refs() {
        let s = sealed("password");
        let text = format!(
            "vault \"personal\" id=\"{ID}\" format=1\n\n// my bank\nlogin \"bank\" {{\n    password (sealed)\"{s}\" {{\n        generate length=32\n    }}\n}}\n\nnote \"n\" {{\n    a (ref)\"personal/bank#password\"\n    b (ref)\"personal/bank\"\n    c (ref)\"work/bank\"\n}}\n"
        );
        let p = parse(&text).unwrap();
        let mut e = p.edit().unwrap();
        assert!(matches!(e.rename_item("bank", "n"), Err(EditError::Exists)));
        assert!(matches!(e.rename_item("nope", "x"), Err(EditError::NoItem)));
        e.rename_item("bank", "my-bank").unwrap();
        assert_eq!(e.retarget_refs("personal", "bank", "my-bank"), ["n"]);
        assert!(e.retarget_refs("personal", "bank", "x").is_empty());
        let out = e.finish().unwrap();
        let t = out.canonical();
        assert!(t.contains("// my bank\nlogin \"my-bank\" {"), "{t}");
        assert!(t.contains("generate length=32"), "{t}");
        assert!(t.contains(&s), "sealed text kept for the caller to replace");
        assert!(t.contains("a (ref)\"personal/my-bank#password\""), "{t}");
        assert!(t.contains("b (ref)\"personal/my-bank\""), "{t}");
        assert!(t.contains("c (ref)\"work/bank\""), "{t}");
        assert!(vault(&out).item("bank").is_none());
        // A name the format refuses.
        let mut e = out.edit().unwrap();
        e.rename_item("my-bank", "a/b").unwrap();
        assert!(matches!(e.finish(), Err(EditError::Invalid(_))));
    }

    #[test]
    fn invalid_edits_are_refused() {
        let p = new_vault("personal", ID).unwrap();
        let mut e = p.edit().unwrap();
        e.add_item("api-key", "has space", None);
        assert!(matches!(e.finish(), Err(EditError::Invalid(_))));
        let mut e = p.edit().unwrap();
        e.add_item("nonsense-type", "x", None);
        assert!(matches!(e.finish(), Err(EditError::Invalid(_))));
        let mut e = p.edit().unwrap();
        assert_eq!(e.set_field("missing", "value", &[]), Err(EditError::NoItem));
        let mut e = p.edit().unwrap();
        e.add_item("env", "db", Some("DB_URL"));
        e.set_field("db", "value", &[NewValue::Sealed(sealed("value"))])
            .unwrap();
        e.set_recipe(
            "db",
            "value",
            &Recipe {
                length: Some(40),
                sets: Some(vec![super::super::CharSet::Letters]),
                ..Recipe::default()
            },
        )
        .unwrap();
        let out = e.finish().unwrap();
        let f = vault(&out)
            .item("db")
            .unwrap()
            .field("value")
            .unwrap()
            .generate
            .clone()
            .unwrap();
        assert_eq!(f.length, Some(40));
    }
}
