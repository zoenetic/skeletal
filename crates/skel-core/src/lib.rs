//! Skeletal's core: the `.skel.kdl` file format, the data model, sealing and
//! policy. This crate does no I/O, so every tool shares the same checks.
#![cfg_attr(test, allow(clippy::unwrap_used))]
#![forbid(unsafe_code)]
pub mod audit;
pub mod crypto;
pub mod dotenv;
pub mod format;
pub mod generate;
pub mod ids;
pub mod policy;
pub mod recovery;
pub mod scrub;
pub mod totp;
pub mod vault;
pub mod wire;
