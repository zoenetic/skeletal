//! The parser must never panic, and every file it accepts must survive the
//! canonical layout unchanged in meaning (SPEC-001 section 10, F5).
#![no_main]

use libfuzzer_sys::fuzz_target;
use skel_core::format::parse_bytes;

fuzz_target!(|data: &[u8]| {
    let Ok(first) = parse_bytes(data) else { return };
    let canon = first.canonical();
    let second = match parse_bytes(canon.as_bytes()) {
        Ok(p) => p,
        Err(e) => panic!("canonical output failed to parse: {e:?}\n{canon}"),
    };
    assert_eq!(first.file, second.file, "model changed:\n{canon}");
    assert_eq!(second.canonical(), canon, "canonical not stable");
});
