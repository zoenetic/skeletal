//! Every binary record a store or backup can hand back: parsing must never
//! panic, and anything that parses must re-encode to the same bytes.
#![no_main]

use libfuzzer_sys::fuzz_target;
use skel_core::vault::{Backup, History, Log, Manifest, SealedKeys, SignedPointer};

fuzz_target!(|data: &[u8]| {
    if let Ok(p) = SignedPointer::parse(data) {
        assert_eq!(p.to_bytes(), data);
    }
    if let Ok(m) = Manifest::parse(data) {
        assert_eq!(m.to_bytes(), data);
    }
    if let Ok(h) = History::parse(data) {
        assert_eq!(h.to_bytes(), data);
    }
    if let Ok(b) = Backup::parse(data) {
        assert_eq!(b.to_bytes(), data);
    }
    if let Ok(l) = Log::parse(data) {
        let _ = l.verify();
    }
    let _ = SealedKeys::parse(data);
});
