//! Item MACs (F3, SPEC-001 S-Q2): a keyed BLAKE3 over every part of an item,
//! plain fields too, so an item edited outside Skeletal (say, a look-alike
//! url) is noticed and not autofilled until confirmed.
//!
//! MACs live in `~/.skeletal/state`, never in the vault file.

use subtle::ConstantTimeEq;

use crate::crypto::Key;
use crate::format::{Item, Value};
use crate::wire::Writer;

const CTX: &str = "skeletal/item-mac/v1";

/// The canonical bytes an item's MAC covers. Field order doesn't matter;
/// value order does.
pub fn item_bytes(item: &Item) -> Vec<u8> {
    let mut w = Writer::new();
    w.str(item.kind.as_str())
        .str(&item.name)
        .opt_str(item.env.as_deref());
    w.u32(item.tags.len() as u32);
    for t in &item.tags {
        w.str(t);
    }
    w.opt_str(item.title.as_deref());
    let mut fields: Vec<_> = item.fields.iter().collect();
    fields.sort_by(|a, b| a.name.cmp(&b.name));
    w.u32(fields.len() as u32);
    for f in fields {
        w.str(&f.name).u32(f.values.len() as u32);
        for v in &f.values {
            match v {
                Value::String(s) => w.u8(1).str(s),
                Value::Integer(n) => w.u8(2).str(&n.to_string()),
                Value::Float(x) => w.u8(3).u64(x.to_bits()),
                Value::Bool(b) => w.u8(4).u8(u8::from(*b)),
                Value::Sealed(s) => w.u8(5).str(s),
                Value::Ref(r) => w.u8(6).str(&r.to_string()),
            };
        }
        match &f.generate {
            None => w.u8(0),
            Some(r) => {
                w.u8(1);
                w.u32(r.length.map_or(0, u32::from))
                    .u32(r.words.map_or(0, u32::from));
                w.opt_str(r.separator.as_deref())
                    .opt_str(r.exclude.as_deref());
                match &r.sets {
                    None => w.u8(0),
                    Some(sets) => {
                        w.u8(1).u32(sets.len() as u32);
                        for s in sets {
                            w.u8(*s as u8);
                        }
                        &mut w
                    }
                }
            }
        };
    }
    w.finish()
}

/// The MAC of `item` in the vault `vault_id`, under that vault's key.
///
/// Always the current epoch's key: `Body::Meta` records no epoch, so a
/// key rotation must re-MAC every item (a `Meta` entry each) in the same
/// step. Nothing in M1 rotates the vault key; multi-device work that adds
/// rotation must keep this rule, or bind the epoch here and in `Meta`.
pub fn item_mac(vault_key: &Key, vault_id: &str, item: &Item) -> [u8; 32] {
    let k = vault_key.derive(CTX, vault_id.as_bytes());
    *blake3::keyed_hash(k.as_bytes(), &item_bytes(item)).as_bytes()
}

pub fn verify(vault_key: &Key, vault_id: &str, item: &Item, mac: &[u8; 32]) -> bool {
    item_mac(vault_key, vault_id, item).ct_eq(mac).into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::format::{SkelFile, parse};

    fn items(body: &str) -> Vec<Item> {
        let t = format!("vault \"v\" id=\"vlt_aaaaaaaaaaaaaaaaaaaaaaaaaa\" format=1\n\n{body}");
        match parse(&t).unwrap().file {
            SkelFile::Vault(v) => v.items,
            _ => panic!(),
        }
    }

    #[test]
    fn any_change_changes_the_mac() {
        let k = Key::from_bytes([5; 32]);
        let vid = "vlt_aaaaaaaaaaaaaaaaaaaaaaaaaa";
        let base =
            &items("login \"github\" {\n    username \"oz\"\n    url \"https://github.com\"\n}\n")
                [0];
        let m = item_mac(&k, vid, base);
        assert!(verify(&k, vid, base, &m));
        let reordered =
            &items("login \"github\" {\n    url \"https://github.com\"\n    username \"oz\"\n}\n")
                [0];
        assert_eq!(
            item_mac(&k, vid, reordered),
            m,
            "field order is layout, not content"
        );
        for changed in [
            "login \"github\" {\n    username \"oz\"\n    url \"https://githab.com\"\n}\n",
            "login \"github\" {\n    username \"oz\"\n}\n",
            "login \"github\" title=\"x\" {\n    username \"oz\"\n    url \"https://github.com\"\n}\n",
            "login \"github2\" {\n    username \"oz\"\n    url \"https://github.com\"\n}\n",
            "note \"github\" {\n    username \"oz\"\n    url \"https://github.com\"\n}\n",
            "login \"github\" {\n    username \"oz\"\n    url \"https://github.com\" \"https://evil.example\"\n}\n",
        ] {
            assert_ne!(item_mac(&k, vid, &items(changed)[0]), m, "{changed}");
        }
        assert_ne!(item_mac(&Key::from_bytes([6; 32]), vid, base), m);
        assert_ne!(item_mac(&k, "vlt_bbbbbbbbbbbbbbbbbbbbbbbbbb", base), m);
    }
}
