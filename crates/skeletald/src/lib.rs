//! skeletald, the Skeletal key holder (ADR-003). It holds unlocked keys,
//! applies policy by caller class, and is the only process that ever
//! decrypts. Clients talk to it over a Unix socket (SPEC-003).
#![forbid(unsafe_code)]
#![cfg_attr(test, allow(clippy::unwrap_used))]

pub mod activation;
pub mod audit;
pub mod gesture;
pub mod home;
pub mod keyholder;
pub mod peer;
pub mod prompt;
pub mod rules;
pub mod server;
pub mod session;
pub mod vault;

#[cfg(test)]
mod tests;
