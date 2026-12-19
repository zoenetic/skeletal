//! Every method's name, parameters and result (SPEC-003 section 4).
//!
//! All parameter structs refuse unknown fields. Fields named `…_fd` or
//! holding a secret are indexes into the fds the message carries; the
//! value itself never appears in JSON.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize, de::DeserializeOwned};

/// A method: its wire name and its typed params and result.
pub trait Method {
    const NAME: &'static str;
    type Params: Serialize + DeserializeOwned;
    type Result: Serialize + DeserializeOwned;
}

/// Index into the fds a message carries.
pub type Fd = u8;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Empty {}

macro_rules! method {
    ($ty:ident, $name:literal, $params:ty, $result:ty) => {
        #[derive(Debug)]
        pub enum $ty {}
        impl Method for $ty {
            const NAME: &'static str = $name;
            type Params = $params;
            type Result = $result;
        }
    };
}

/// Who is calling, decided by skeletald (ADR-003 Q6), never by the client.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CallerClass {
    Terminal,
    Hook,
    Lsp,
    Helper,
    /// The search popup (M3).
    Popup,
    Agent,
    Pam,
    Sync,
    Other,
}

impl CallerClass {
    pub fn as_str(self) -> &'static str {
        match self {
            CallerClass::Terminal => "terminal",
            CallerClass::Hook => "hook",
            CallerClass::Lsp => "lsp",
            CallerClass::Helper => "helper",
            CallerClass::Popup => "popup",
            CallerClass::Agent => "agent",
            CallerClass::Pam => "pam",
            CallerClass::Sync => "sync",
            CallerClass::Other => "other",
        }
    }
}

// Session

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HelloParams {
    pub client: String,
    pub version: String,
    pub api: u32,
    #[serde(default)]
    pub features: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HelloResult {
    pub service_version: String,
    pub api: u32,
    pub caller_class: CallerClass,
    pub session_id: String,
    #[serde(default)]
    pub features: Vec<String>,
}

method!(Hello, "hello", HelloParams, HelloResult);

/// In [`HelloResult::features`]: every value this caller gets asks with
/// Skeletal's prompt first (the popup, when another program started it).
pub const EVERY_VALUE_ASKS: &str = "every-value-asks";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StatusResult {
    pub initialised: bool,
    pub locked: bool,
    pub device: Option<String>,
    /// "software" in M1 (shown as a warning, D33).
    pub chip: Option<String>,
    pub vaults: Vec<VaultInfo>,
    pub caller_class: CallerClass,
}

method!(Status, "status", Empty, StatusResult);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InitParams {
    /// Name of the first home vault, e.g. "personal".
    pub vault: String,
    /// The new unlock password.
    pub password: Fd,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InitResult {
    pub vault_id: String,
    pub device_id: String,
    /// The 12 recovery words, to show once.
    pub recovery: Fd,
}

method!(Init, "init", InitParams, InitResult);
method!(Lock, "lock", Empty, Empty);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnlockPasswordParams {
    pub password: Fd,
}

method!(
    UnlockPassword,
    "unlock.password",
    UnlockPasswordParams,
    Empty
);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnlockRecoveryParams {
    pub words: Fd,
    /// New unlock password: recovery re-wraps the device key.
    pub password: Fd,
}

method!(
    UnlockRecovery,
    "unlock.recovery",
    UnlockRecoveryParams,
    Empty
);

// Vaults and items

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultInfo {
    pub id: String,
    pub name: String,
    /// "home" in M1; "repo" later.
    pub kind: String,
    pub format: u32,
    pub read_only: bool,
    pub items: u32,
    /// Marked sensitive (D18).
    #[serde(default)]
    pub sensitive: bool,
}

method!(VaultList, "vault.list", Empty, Vec<VaultInfo>);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultSensitiveParams {
    pub vault: String,
    pub on: bool,
}

// Marks a home vault sensitive or not, after an OK in Skeletal's window.
method!(
    VaultSensitive,
    "vault.sensitive",
    VaultSensitiveParams,
    Empty
);

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ItemListParams {
    #[serde(default)]
    pub vault: Option<String>,
    #[serde(default)]
    pub query: Option<String>,
    #[serde(default, rename = "type")]
    pub item_type: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FieldInfo {
    pub name: String,
    pub sealed: bool,
    /// Plain fields only; sealed values are never listed.
    pub plain: Option<String>,
    pub version: Option<u32>,
    pub generate: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ItemInfo {
    pub vault: String,
    pub name: String,
    #[serde(rename = "type")]
    pub item_type: String,
    pub env: Option<String>,
    pub tags: Vec<String>,
    pub fields: Vec<FieldInfo>,
    /// Its MAC doesn't match: edited outside Skeletal (F3).
    pub flagged: bool,
}

method!(ItemList, "item.list", ItemListParams, Vec<ItemInfo>);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PathParams {
    /// `vault/item` or `vault/item#field`.
    pub path: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ValueResult {
    pub value: Fd,
}

/// Where `item.get`'s value is going, as `skel` says. Screen and clipboard
/// always take a gesture in skeletald's own prompt. A pipe takes none for
/// what `skel run` could give in the caller's folder; anything else asks
/// once per calling program (SPEC-004 C-Q1, W1). Saying "pipe" to dodge
/// the prompt only gets the pipe rule.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GetTo {
    #[default]
    Pipe,
    Screen,
    Clipboard,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ItemGetParams {
    /// `vault/item` or `vault/item#field`.
    pub path: String,
    #[serde(default)]
    pub to: GetTo,
    /// Ask with Skeletal's prompt even where it wouldn't. The popup sets
    /// it when it was opened on an item by another program, not by its
    /// shortcut.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ask: bool,
}

method!(ItemGet, "item.get", ItemGetParams, ValueResult);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CodeResult {
    /// The current 2FA code, as text.
    pub value: Fd,
    /// Seconds before it changes.
    pub expires_in: u64,
}

// The current 2FA code from a sealed TOTP secret (`vault/item#field`).
// Asks as `item.get` does for the same `to`: the code is a value too.
method!(ItemCode, "item.code", ItemGetParams, CodeResult);

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ItemPutParams {
    /// `vault/item`.
    pub path: String,
    /// Item type when creating; defaults to `env`.
    #[serde(default, rename = "type")]
    pub item_type: Option<String>,
    #[serde(default)]
    pub env: Option<String>,
    /// Plain fields to set.
    #[serde(default)]
    pub plain: BTreeMap<String, String>,
    /// `field=value\0…` for fields to seal.
    #[serde(default)]
    pub values: Option<Fd>,
    /// Refuse if the item already exists.
    #[serde(default)]
    pub create: bool,
    /// Refuse with `Conflict` unless each named field still holds what
    /// the caller last saw, so an edit made elsewhere meanwhile isn't
    /// saved over.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub base: BTreeMap<String, Base>,
}

/// What a field held when the caller listed it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Base {
    /// A plain field's text.
    Plain(String),
    /// A sealed field's version.
    Sealed(Option<u32>),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WriteResult {
    /// Newest version written to any field.
    pub version: u32,
}

method!(ItemPut, "item.put", ItemPutParams, WriteResult);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecipeParams {
    #[serde(default)]
    pub length: Option<u32>,
    /// e.g. "letters digits symbols".
    #[serde(default)]
    pub sets: Option<String>,
    /// Passphrase of this many words instead of characters.
    #[serde(default)]
    pub words: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ItemGenerateParams {
    /// `vault/item` (main field) or `vault/item#field`.
    pub path: String,
    #[serde(default, rename = "type")]
    pub item_type: Option<String>,
    /// Overrides the field's `generate` recipe; stored with it.
    #[serde(default)]
    pub recipe: Option<RecipeParams>,
}

method!(
    ItemGenerate,
    "item.generate",
    ItemGenerateParams,
    WriteResult
);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HistoryEntry {
    pub field: String,
    pub version: u32,
    pub time: i64,
    pub device: String,
    pub current: bool,
}

method!(ItemHistory, "item.history", PathParams, Vec<HistoryEntry>);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ItemRestoreParams {
    /// `vault/item#field`.
    pub path: String,
    pub version: u32,
}

method!(ItemRestore, "item.restore", ItemRestoreParams, WriteResult);
method!(ItemDelete, "item.delete", PathParams, Empty);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PurgeResult {
    pub versions: u32,
    pub backups: u32,
    /// Old store objects that couldn't go yet: another device's unmerged
    /// state still names them, or the clean-up failed. Purging again later
    /// finishes the job.
    #[serde(default)]
    pub store_left: u32,
    #[serde(default)]
    pub store_error: Option<String>,
}

method!(ItemPurge, "item.purge", PathParams, PurgeResult);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackupRestoreParams {
    pub vault: String,
    /// `YYYY-MM-DD`.
    pub day: String,
}

method!(
    BackupRestore,
    "backup.restore",
    BackupRestoreParams,
    WriteResult
);
method!(BackupList, "backup.list", PathParams, Vec<String>);

// Running things

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunRef {
    /// Environment variable name.
    pub name: String,
    /// `vault/item#field`.
    pub path: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunPrepareParams {
    /// What will run (for the audit line and, later, approvals).
    pub argv: Vec<String>,
    /// `-e NAME=vault/item#field` extras (terminal callers only).
    #[serde(default)]
    pub refs: Vec<RunRef>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunPrepareResult {
    /// `NAME=value\0…`, unless something still needs approving.
    pub values: Option<Fd>,
    /// Output must be scrubbed of these values (agent callers).
    pub scrub: bool,
    /// `want`s this repo asks for that you haven't approved yet.
    pub needs: Vec<String>,
    /// The repo skeletald found from the caller's folder, if any.
    pub repo: Option<String>,
    /// Variables of the chosen `env` block it can't fill yet (repo vaults
    /// arrive in M3).
    pub unserved: Vec<String>,
}

method!(
    RunPrepare,
    "run.prepare",
    RunPrepareParams,
    RunPrepareResult
);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RulesAllowParams {
    /// Variable names from the repo's `want`s.
    pub names: Vec<String>,
    /// Which home vault to take them from, if more than one has them.
    #[serde(default)]
    pub vault: Option<String>,
    /// The repo's folder (absolute), for `skel want approve` from
    /// elsewhere. Without it, the folder you're in.
    #[serde(default)]
    pub folder: Option<String>,
}

method!(RulesAllow, "rules.allow", RulesAllowParams, Empty);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RulesModeParams {
    /// `ask`, `auto` or `off`, for the repo you're in.
    pub mode: String,
    /// Set the default for repos with no mode of their own instead.
    #[serde(default)]
    pub default: bool,
}

method!(RulesMode, "rules.mode", RulesModeParams, Empty);

// Puts `agents.skel.kdl`, as edited outside Skeletal, in force, after
// showing the changes in Skeletal's own window (E2).
method!(RulesAccept, "rules.accept", Empty, Empty);

// Puts `agents.skel.kdl` back to the rules in force.
method!(RulesDiscard, "rules.discard", Empty, Empty);

/// A home value a repo asks for (`want`), approved or not. Names only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WantInfo {
    /// The repo's remote, e.g. `github.com/oz/x`.
    pub repo: String,
    /// The clone's folder the approval is tied to.
    #[serde(default)]
    pub folder: Option<String>,
    pub name: String,
    /// The vault it's approved from; `None` while it waits for you.
    #[serde(default)]
    pub vault: Option<String>,
    /// Whether the repo's `skeletal.kdl` still asks for it; `None` when
    /// it can't be read (moved or deleted).
    #[serde(default)]
    pub wanted: Option<bool>,
}

// Every repo in your home rules, and the one you're in.
method!(WantList, "want.list", Empty, Vec<WantInfo>);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WantRevokeParams {
    /// As `want.list` gives it.
    pub repo: String,
    #[serde(default)]
    pub folder: Option<String>,
    pub names: Vec<String>,
}

method!(WantRevoke, "want.revoke", WantRevokeParams, Empty);

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentsListParams {
    /// Unix seconds; without it, the last 24 hours.
    #[serde(default)]
    pub since: Option<i64>,
}

/// One agent program in one folder: what it ran and which values it got.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentRow {
    /// The agent's program name, e.g. `claude`.
    pub agent: String,
    pub folder: String,
    /// The repo there, if skeletald can still find it.
    #[serde(default)]
    pub repo: Option<String>,
    /// `ask`, `auto` or `off`; `None` when locked or not in a repo.
    #[serde(default)]
    pub mode: Option<String>,
    /// Runs handed values.
    pub runs: u32,
    /// Runs refused.
    pub refused: u32,
    /// Variable names it was given, sorted. Never values.
    pub values: Vec<String>,
    /// Unix seconds of the latest run.
    pub last: i64,
}

method!(AgentsList, "agents.list", AgentsListParams, Vec<AgentRow>);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvUseParams {
    /// `None` shows the current choice; `Some("")` goes back to the
    /// plain `env` block.
    #[serde(default)]
    pub env: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvUseResult {
    pub repo: String,
    pub env: Option<String>,
    /// Named `env` blocks the repo has.
    pub available: Vec<String>,
}

method!(EnvUse, "env.use", EnvUseParams, EnvUseResult);

// The shell hook (SPEC-004 CLI-4, C1, N4, V4, M9)

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvResolveParams {
    /// The `digest` of the answer the shell last acted on, "" for none.
    #[serde(default)]
    pub have: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvResolveResult {
    /// The repo skeletald found from the caller's folder, if any.
    pub repo: Option<String>,
    /// Stands for this answer without giving anything in it away. "" when
    /// there's nothing to load. When it equals `have`, nothing changed and
    /// no values are sent.
    pub digest: String,
    /// `NAME=value\0…` to load in place of what's loaded now.
    pub values: Option<Fd>,
    /// Values the repo has that aren't allowed for the shell yet (new, or
    /// from another vault than you allowed): `skel allow`.
    pub waiting: Vec<String>,
    /// Left out: from a sensitive vault, which never loads on cd.
    pub sensitive: Vec<String>,
    /// Allowed, but couldn't be read: the item or vault is gone, it's no
    /// longer exported under this name, or it isn't usable as a variable.
    #[serde(default)]
    pub unreadable: Vec<String>,
    /// Skeletal is locked, so nothing loads.
    pub locked: bool,
}

method!(
    EnvResolve,
    "env.resolve",
    EnvResolveParams,
    EnvResolveResult
);

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HookAllowResult {
    /// What the shell hook now loads in this repo.
    pub names: Vec<String>,
}

// Lets the shell hook load this repo's values (asks in Skeletal's window).
method!(HookAllow, "hook.allow", Empty, HookAllowResult);

// Stops the shell hook loading this repo's values.
method!(HookDeny, "hook.deny", Empty, Empty);

// Audit

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditListParams {
    /// Unix seconds: only entries at or after this time.
    #[serde(default)]
    pub since: Option<i64>,
    /// Only entries about this item path, vault or folder (prefix match).
    #[serde(default)]
    pub target: Option<String>,
    /// At most this many of the newest matching entries.
    #[serde(default)]
    pub limit: Option<u32>,
}

/// One audit entry (KH-8). Names and callers only, never values.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditEntry {
    pub seq: u64,
    pub time: i64,
    pub class: String,
    pub pid: i32,
    pub exe: String,
    pub method: String,
    #[serde(default)]
    pub target: Option<String>,
    #[serde(default)]
    pub names: Vec<String>,
    #[serde(default)]
    pub command: Option<String>,
    /// `ok`, or the refusal's `SKEL-E…` code.
    pub outcome: String,
    /// For an agent's call, the agent it ran under.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditListResult {
    /// Oldest first.
    pub entries: Vec<AuditEntry>,
    /// Where the hash chain stops holding together, if it does.
    pub broken_at: Option<u64>,
}

method!(AuditList, "audit.list", AuditListParams, AuditListResult);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_params() {
        let ok: ItemPutParams =
            serde_json::from_str(r#"{"path":"personal/x","values":0}"#).unwrap();
        assert_eq!(ok.values, Some(0));
        assert!(
            serde_json::from_str::<ItemPutParams>(r#"{"path":"p/x","value":"hunter2"}"#).is_err()
        );
        assert!(serde_json::from_str::<Empty>(r#"{"a":1}"#).is_err());
        assert_eq!(
            serde_json::to_string(&CallerClass::Agent).unwrap(),
            "\"agent\""
        );
        assert_eq!(Hello::NAME, "hello");
    }
}

/// What the panel applet shows: lock state and what agents did today.
/// Helpers (the applet) and terminals may ask; never values.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppletState {
    pub initialised: bool,
    pub locked: bool,
    /// One row per agent program and folder that ran with values in the
    /// last 24 hours, most recent first.
    pub agents: Vec<AgentActivity>,
    /// Runs handed values in the last 24 hours, all agents.
    pub runs_today: u32,
    /// The audit log's chain is broken (`skel log` says where).
    pub log_broken: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentActivity {
    /// The agent's program name, e.g. `claude`.
    pub agent: String,
    /// The folder it ran in.
    pub folder: String,
    pub runs: u32,
    /// Unix seconds of the latest run.
    pub last: i64,
}

method!(AppletStateGet, "applet.state", Empty, AppletState);
