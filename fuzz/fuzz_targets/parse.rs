//! The parser must never panic, and every file it accepts must survive the
//! canonical layout unchanged in meaning (SPEC-001 section 10, F5).
//!
//! The canonical layout puts fields in the type's table order, so field
//! order isn't part of the meaning; it's compared sorted.
#![no_main]

use libfuzzer_sys::fuzz_target;
use skel_core::format::{SkelFile, parse_bytes};

fn meaning(f: &SkelFile) -> SkelFile {
    let mut f = f.clone();
    if let SkelFile::Vault(v) = &mut f {
        for item in &mut v.items {
            item.fields.sort_by(|a, b| a.name.cmp(&b.name));
        }
    }
    f
}

fuzz_target!(|data: &[u8]| {
    let Ok(first) = parse_bytes(data) else { return };
    let canon = first.canonical();
    let second = match parse_bytes(canon.as_bytes()) {
        Ok(p) => p,
        Err(e) => panic!("canonical output failed to parse: {e:?}\n{canon}"),
    };
    assert_eq!(meaning(&first.file), meaning(&second.file), "model changed:\n{canon}");
    assert_eq!(second.canonical(), canon, "canonical not stable");
});
