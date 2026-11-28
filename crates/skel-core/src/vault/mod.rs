//! The vault model: keys and epochs, item MACs, the signed log, the pointer
//! and its high-water mark, and sealed objects. No I/O: the key holder
//! reads and writes the bytes these types produce.

pub mod history;
pub mod keys;
pub mod log;
pub mod mac;
pub mod manifest;
pub mod object;
pub mod pointer;

pub use history::History;
pub use keys::{RECOVERY, SealedKeys, VaultKeys};
pub use log::{Body, Log, LogError, LogState, Signer};
pub use manifest::{Backup, Manifest};
pub use pointer::{HighWater, Pointer, PointerError, SignedPointer};
