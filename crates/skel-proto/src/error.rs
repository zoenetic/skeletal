//! Errors (SPEC-003 section 5): a JSON-RPC code plus a stable `SKEL-E3xx`
//! id, what happened and what to do.

use serde::{Deserialize, Serialize};

/// Stable error ids. The number is the JSON-RPC `code`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Code {
    /// Malformed JSON or framing.
    Parse,
    /// Unknown method, unknown field, wrong type.
    Invalid,
    /// API major version mismatch (E301).
    Version,
    /// Call before `hello` (E302).
    NoHello,
    /// Keys are locked (E310).
    Locked,
    /// Wrong password or recovery words (E311).
    BadSecret,
    /// Not set up yet: run `skel init` (E312).
    NotInitialised,
    /// Already set up (E313).
    AlreadyInitialised,
    /// Refused by policy, e.g. an agent asking for `get` (E320).
    Refused,
    /// Needs approval (E321).
    NeedsApproval,
    /// No such vault, item or field (E330).
    NotFound,
    /// Item already exists (E331).
    Exists,
    /// Someone else changed it first (E340).
    Conflict,
    /// The vault file is a newer format: read-only (E350).
    ReadOnly,
    /// A tamper check failed: MAC, log, pointer (E360).
    Tampered,
    /// Anything else on the service's side (E390).
    Internal,
}

impl Code {
    pub fn number(self) -> i64 {
        match self {
            Code::Parse => -32700,
            Code::Invalid => -32602,
            Code::Version => 301,
            Code::NoHello => 302,
            Code::Locked => 310,
            Code::BadSecret => 311,
            Code::NotInitialised => 312,
            Code::AlreadyInitialised => 313,
            Code::Refused => 320,
            Code::NeedsApproval => 321,
            Code::NotFound => 330,
            Code::Exists => 331,
            Code::Conflict => 340,
            Code::ReadOnly => 350,
            Code::Tampered => 360,
            Code::Internal => 390,
        }
    }

    pub fn id(self) -> &'static str {
        match self {
            Code::Parse => "SKEL-E300",
            Code::Invalid => "SKEL-E303",
            Code::Version => "SKEL-E301",
            Code::NoHello => "SKEL-E302",
            Code::Locked => "SKEL-E310",
            Code::BadSecret => "SKEL-E311",
            Code::NotInitialised => "SKEL-E312",
            Code::AlreadyInitialised => "SKEL-E313",
            Code::Refused => "SKEL-E320",
            Code::NeedsApproval => "SKEL-E321",
            Code::NotFound => "SKEL-E330",
            Code::Exists => "SKEL-E331",
            Code::Conflict => "SKEL-E340",
            Code::ReadOnly => "SKEL-E350",
            Code::Tampered => "SKEL-E360",
            Code::Internal => "SKEL-E390",
        }
    }

    pub fn from_id(id: &str) -> Option<Code> {
        ALL.iter().copied().find(|c| c.id() == id)
    }
}

const ALL: [Code; 16] = [
    Code::Parse,
    Code::Invalid,
    Code::Version,
    Code::NoHello,
    Code::Locked,
    Code::BadSecret,
    Code::NotInitialised,
    Code::AlreadyInitialised,
    Code::Refused,
    Code::NeedsApproval,
    Code::NotFound,
    Code::Exists,
    Code::Conflict,
    Code::ReadOnly,
    Code::Tampered,
    Code::Internal,
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ErrorData {
    pub skel: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fix: Option<String>,
}

/// The JSON-RPC error object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RpcError {
    pub code: i64,
    pub message: String,
    pub data: ErrorData,
}

impl RpcError {
    pub fn new(code: Code, message: impl Into<String>) -> RpcError {
        let message = message.into();
        RpcError {
            code: code.number(),
            message: message.clone(),
            data: ErrorData {
                skel: code.id().to_owned(),
                message,
                fix: None,
            },
        }
    }

    pub fn fix(mut self, fix: impl Into<String>) -> RpcError {
        self.data.fix = Some(fix.into());
        self
    }

    pub fn kind(&self) -> Option<Code> {
        Code::from_id(&self.data.skel)
    }
}

impl std::fmt::Display for RpcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.data.message)?;
        if let Some(fix) = &self.data.fix {
            write!(f, "\n  {fix}")?;
        }
        Ok(())
    }
}

impl std::error::Error for RpcError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_are_unique_and_round_trip() {
        let mut ids: Vec<_> = ALL.iter().map(|c| c.id()).collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), ALL.len());
        for c in ALL {
            assert_eq!(Code::from_id(c.id()), Some(c));
        }
        let e = RpcError::new(Code::Locked, "Skeletal is locked").fix("run skel unlock");
        assert_eq!(e.kind(), Some(Code::Locked));
        assert_eq!(e.to_string(), "Skeletal is locked\n  run skel unlock");
    }
}
