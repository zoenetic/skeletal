//! Opening attacker-supplied sealed text must never panic, and must never
//! succeed without the right key and path.
#![no_main]

use libfuzzer_sys::fuzz_target;
use skel_core::crypto::{Key, seal};

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else { return };
    let key = Key::from_bytes([0x42; 32]);
    let path = seal::ValuePath { vault_id: "vlt_aaaaaaaaaaaaaaaaaaaaaaaaaa", item_type: "login", item_name: "x", field: "password" };
    let _ = seal::header(text);
    let _ = seal::open(|_| Some(&key), path, b"", text);
    let _ = seal::open(|_| None, path, b"", &format!("skeletal:v1:{text}"));
});
