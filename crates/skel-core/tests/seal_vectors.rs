//! Known-answer vectors for sealed values (SPEC-001 5.2). Regenerate only
//! when the format version changes: these bytes are on users' disks.
#![allow(clippy::unwrap_used)]

use skel_core::crypto::{Key, seal};

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn seal_v1_vectors() {
    let text = include_str!("vectors/seal-v1.txt");
    let mut n = 0;
    for block in text
        .split("\n\n")
        .filter(|b| b.lines().any(|l| l.starts_with("sealed = ")))
    {
        let get = |k: &str| {
            let prefix = format!("{k} = ");
            block
                .lines()
                .find_map(|l| l.strip_prefix(&prefix))
                .unwrap_or("")
                .to_owned()
        };
        let key = Key::from_bytes(hex(&get("key")).try_into().unwrap());
        let epoch: u32 = get("epoch").parse().unwrap();
        let version: u32 = get("version").parse().unwrap();
        let (vid, ty, item, field) = (
            get("vault_id"),
            get("item_type"),
            get("item_name"),
            get("field"),
        );
        let path = seal::ValuePath {
            vault_id: &vid,
            item_type: &ty,
            item_name: &item,
            field: &field,
        };
        let commitment = hex(&get("commitment"));
        let plaintext = hex(&get("plaintext"));
        let nonce: [u8; 24] = hex(&get("nonce")).try_into().unwrap();
        let want = get("sealed");

        let got =
            seal::seal_with_nonce(&key, epoch, path, version, &commitment, &plaintext, &nonce)
                .unwrap();
        assert_eq!(got, want, "vector {n}");
        let opened =
            seal::open(|e| (e == epoch).then_some(&key), path, &commitment, &want).unwrap();
        assert_eq!(&opened.plaintext[..], plaintext.as_slice());
        n += 1;
    }
    assert_eq!(n, 4);
}
