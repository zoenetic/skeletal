//! The service API shared by skeletald and its clients (SPEC-003): framing,
//! JSON-RPC envelopes, every method's typed parameters and results, and
//! passing secrets as sealed memfds instead of JSON.
//!
//! Strict on purpose (T6): unknown fields are errors, messages over 1 MiB are
//! refused, and only one header is allowed.
#![forbid(unsafe_code)]
#![cfg_attr(test, allow(clippy::unwrap_used))]

pub mod client;
pub mod error;
pub mod frame;
pub mod methods;
pub mod prompt;
pub mod rpc;
pub mod secret;

pub use client::Client;
pub use error::{Code, RpcError};
pub use frame::Conn;
pub use rpc::{Request, Response};
/// For programs that hold a value briefly (the entry prompt), without a
/// dependency of their own.
pub use zeroize;

/// API major version (SPEC-003 section 7).
pub const API: u32 = 1;

/// Largest JSON message (SPEC-003 section 1).
pub const MAX_MESSAGE: usize = 1024 * 1024;

/// skeletald's exit status when it won't start because it was started
/// from an agent's session, so `skel` can say so rather than guess.
pub const EXIT_UNDER_AGENT: i32 = 77;

/// Most fds one message may carry.
pub const MAX_FDS: usize = 4;

/// Socket paths under `$XDG_RUNTIME_DIR` (SPEC-003 section 1).
pub mod paths {
    use std::path::PathBuf;

    pub fn runtime_dir() -> Option<PathBuf> {
        std::env::var_os("XDG_RUNTIME_DIR")
            .filter(|v| !v.is_empty())
            .map(|v| PathBuf::from(v).join("skeletal"))
    }

    pub fn socket() -> Option<PathBuf> {
        runtime_dir().map(|d| d.join("skeletald.sock"))
    }

    /// Skeletal's home folder: `$SKELETAL_HOME`, else `~/.skeletal`. Home
    /// vault files are `<name>.skel.kdl` in it.
    pub fn home() -> Option<PathBuf> {
        if let Some(h) = std::env::var_os("SKELETAL_HOME").filter(|v| !v.is_empty()) {
            return Some(PathBuf::from(h));
        }
        std::env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .map(|h| PathBuf::from(h).join(".skeletal"))
    }
}
