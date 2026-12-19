//! The checked contents of Skeletal files.

use super::names::{Pattern, RefPath};
use super::types::ItemType;

/// The newest format this build reads and writes.
pub const FORMAT: u32 = 1;

/// Which kind of Skeletal file, from its root node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileKind {
    /// `vault` root: a home vault (`<name>.skel.kdl`).
    Vault,
    /// `agents` root: home rules for agents (`agents.skel.kdl`).
    Agents,
    /// `skeletal` root: a repo's `skeletal.kdl`.
    Repo,
    /// `lock` root: a repo's `skeletal.lock.kdl`.
    Lock,
}

impl FileKind {
    pub fn root(self) -> &'static str {
        match self {
            FileKind::Vault => "vault",
            FileKind::Agents => "agents",
            FileKind::Repo => "skeletal",
            FileKind::Lock => "lock",
        }
    }

    pub fn from_root(s: &str) -> Option<FileKind> {
        [
            FileKind::Vault,
            FileKind::Agents,
            FileKind::Repo,
            FileKind::Lock,
        ]
        .into_iter()
        .find(|k| k.root() == s)
    }
}

/// A checked file.
#[derive(Debug, Clone, PartialEq)]
pub enum SkelFile {
    Vault(VaultFile),
    Agents(AgentsFile),
    Repo(RepoConfig),
    /// Written by a newer Skeletal: open read-only, sync untouched (F6).
    Newer {
        kind: FileKind,
        format: u32,
    },
}

/// One value in a field. `Debug` hides plain strings, because a plain
/// value in a secret field is accepted (with a warning) and must never end
/// up in a log through `{:?}`, `unwrap` or `assert_eq!`.
#[derive(Clone, PartialEq)]
pub enum Value {
    String(String),
    Integer(i128),
    Float(f64),
    Bool(bool),
    /// `(sealed)"skeletal:v1:…"`. Holds the whole text, prefix included.
    Sealed(String),
    /// `(ref)"vault/item#field"`.
    Ref(RefPath),
}

impl std::fmt::Debug for Value {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Value::String(t) => write!(f, "String(<{} bytes>)", t.len()),
            Value::Integer(n) => f.debug_tuple("Integer").field(n).finish(),
            Value::Float(n) => f.debug_tuple("Float").field(n).finish(),
            Value::Bool(b) => f.debug_tuple("Bool").field(b).finish(),
            Value::Sealed(t) => write!(f, "Sealed(<{} bytes>)", t.len()),
            Value::Ref(r) => f.debug_tuple("Ref").field(r).finish(),
        }
    }
}

impl Value {
    pub fn is_plain(&self) -> bool {
        !matches!(self, Value::Sealed(_) | Value::Ref(_))
    }
}

/// A home vault file.
#[derive(Debug, Clone, PartialEq)]
pub struct VaultFile {
    pub name: String,
    pub id: String,
    pub format: u32,
    pub items: Vec<Item>,
}

impl VaultFile {
    pub fn item(&self, name: &str) -> Option<&Item> {
        self.items.iter().find(|i| i.name == name)
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Item {
    pub kind: ItemType,
    pub name: String,
    /// `env="VAR"`: the variable it's exported as, where rules allow.
    pub env: Option<String>,
    pub tags: Vec<String>,
    pub title: Option<String>,
    pub fields: Vec<Field>,
}

impl Item {
    pub fn field(&self, name: &str) -> Option<&Field> {
        self.fields.iter().find(|f| f.name == name)
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Field {
    pub name: String,
    /// Usually one value; several for e.g. more than one url.
    pub values: Vec<Value>,
    /// The `generate` recipe kept for `skel rotate`.
    pub generate: Option<Recipe>,
}

/// Character sets for generated passwords.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CharSet {
    Letters,
    Lower,
    Upper,
    Digits,
    Symbols,
}

impl CharSet {
    pub fn as_str(self) -> &'static str {
        match self {
            CharSet::Letters => "letters",
            CharSet::Lower => "lower",
            CharSet::Upper => "upper",
            CharSet::Digits => "digits",
            CharSet::Symbols => "symbols",
        }
    }

    pub fn from_name(s: &str) -> Option<CharSet> {
        Some(match s {
            "letters" => CharSet::Letters,
            "lower" => CharSet::Lower,
            "upper" => CharSet::Upper,
            "digits" => CharSet::Digits,
            "symbols" => CharSet::Symbols,
            _ => return None,
        })
    }
}

/// A `generate` node (SPEC-001 4.3). Unset properties use the defaults.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Recipe {
    pub length: Option<u16>,
    pub sets: Option<Vec<CharSet>>,
    pub words: Option<u8>,
    pub separator: Option<String>,
    pub exclude: Option<String>,
}

/// Agent modes (D44).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Ask,
    Auto,
    Off,
}

impl Mode {
    pub fn as_str(self) -> &'static str {
        match self {
            Mode::Ask => "ask",
            Mode::Auto => "auto",
            Mode::Off => "off",
        }
    }

    pub fn from_name(s: &str) -> Option<Mode> {
        Some(match s {
            "ask" => Mode::Ask,
            "auto" => Mode::Auto,
            "off" => Mode::Off,
            _ => return None,
        })
    }
}

/// `agents.skel.kdl`: home rules for agents (SPEC-001 section 7).
#[derive(Debug, Clone, PartialEq)]
pub struct AgentsFile {
    pub format: u32,
    pub default_mode: Mode,
    /// Vault ids you marked sensitive (D18): agents get their values only
    /// after an OK once per agent session, and a piped `skel get` always
    /// asks. Kept here, not in a repo file, so a commit can't lower it (P8).
    pub sensitive: Vec<String>,
    pub repos: Vec<RepoRule>,
    /// Programs you let read home items through a piped `skel get` without
    /// asking (A-Q1, V8).
    pub programs: Vec<ProgramRule>,
}

/// A program allowed to read some home items through a piped `skel get`.
/// It is named by the file that was run: for a script, the script
/// (`deploy.sh`), not the interpreter running it, so OK'ing one Python
/// script doesn't OK them all. A changed file is a new program and asks
/// again.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ProgramRule {
    /// Absolute path of the script or executable.
    pub path: String,
    /// BLAKE3 of the file's bytes, as 64 lowercase hex digits.
    pub hash: String,
    pub gets: Vec<ProgramGet>,
}

/// One home item a program may read: item `item` of the vault with
/// `vault_id`, any of its fields.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ProgramGet {
    pub item: String,
    pub vault_id: String,
}

/// 64 lowercase hex digits.
pub fn is_hash_hex(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct RepoRule {
    /// The repo's remote, e.g. `github.com/oz/skeletal`.
    pub remote: String,
    /// The clone's folder this rule was approved for. A rule only applies
    /// when both the remote and the folder match, so an agent can't borrow
    /// another repo's approvals by rewriting `.git/config`.
    pub path: Option<String>,
    pub mode: Option<Mode>,
    pub allow: Vec<Pattern>,
    pub allow_home: Vec<HomeGrant>,
    /// MCP server commands you OK'd here (R2: a new or changed one asks
    /// once).
    pub mcp: Vec<McpServer>,
    /// Values the shell hook may load here, each from the vault it came
    /// from when you allowed it (C1, N4). Anything else asks again.
    pub shell: Vec<HomeGrant>,
}

/// An MCP server command you OK'd: its exact argv, and the `want`s the
/// repo had then. More wants, or other ones, ask again.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct McpServer {
    pub argv: Vec<String>,
    /// Sorted.
    pub wants: Vec<String>,
}

impl McpServer {
    pub fn new(argv: &[String], wants: &[String]) -> McpServer {
        let mut wants = wants.to_vec();
        wants.sort();
        wants.dedup();
        McpServer {
            argv: argv.to_vec(),
            wants,
        }
    }

    /// The same command, getting the same names.
    pub fn covers(&self, argv: &[String], wants: &[String]) -> bool {
        *self == McpServer::new(argv, wants)
    }
}

/// An approved `want`: this repo may receive `env` from the vault with `vault_id`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HomeGrant {
    pub env: String,
    pub vault_id: String,
}

/// A repo's `skeletal.kdl` (SPEC-001 6.1).
#[derive(Debug, Clone, PartialEq)]
pub struct RepoConfig {
    pub format: u32,
    pub vaults: Vec<VaultDecl>,
    /// The unnamed `env` block first, if any, then named ones.
    pub envs: Vec<EnvBlock>,
    /// Variables this repo asks for from home (ADR-002 Q6d).
    pub wants: Vec<String>,
    /// Repo rules can only deny.
    pub deny: Vec<Pattern>,
}

impl RepoConfig {
    /// The first declared vault is the default for bare item names.
    pub fn default_vault(&self) -> Option<&VaultDecl> {
        self.vaults.first()
    }

    pub fn env(&self, name: Option<&str>) -> Option<&EnvBlock> {
        self.envs.iter().find(|e| e.name.as_deref() == name)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultDecl {
    pub name: String,
    pub store: Store,
}

/// Where a repo vault's store lives (SPEC-001 6.1, P2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Store {
    /// A hidden ref in this repo, e.g. `refs/skeletal/vault`.
    Ref(String),
    /// A git remote (ssh or https only).
    Git(String),
    /// `bucket/prefix`.
    S3(String),
    /// An https WebDAV url.
    Webdav(String),
    /// A folder. `outside_repo` folders need approval in home rules.
    Folder { path: String, outside_repo: bool },
    /// An https Skeletal server.
    Server(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvBlock {
    /// `None` for the plain `env { }` block; `Some("prod")` for `env "prod" { }`.
    pub name: Option<String>,
    pub vars: Vec<(String, RefPath)>,
}
