//! CLI-6 / R-Q5: popup search under 50 ms with 10k items in a vault.
//!
//! Runs in the normal (unoptimised) test build, so the real popup, built
//! with optimisations, has a wide margin. Each query is timed on its own,
//! best of three, so one scheduler hiccup on a busy CI runner doesn't fail
//! the build.
#![allow(clippy::unwrap_used)]

use std::time::{Duration, Instant};

use skel_pick::{Index, preview};
use skel_proto::methods::{FieldInfo, ItemInfo};

const ITEMS: usize = 10_000;
const LIMIT: Duration = Duration::from_millis(50);

/// Repeatable names that look like a real vault: words, hosts, ids.
fn items() -> Vec<ItemInfo> {
    const A: &[&str] = &[
        "github",
        "gitlab",
        "stripe",
        "aws",
        "openai",
        "anthropic",
        "postgres",
        "redis",
        "bank",
        "mail",
        "home",
        "router",
        "nas",
        "vpn",
        "slack",
        "linear",
        "fly",
        "hetzner",
    ];
    const B: &[&str] = &[
        "prod", "dev", "staging", "ci", "deploy", "admin", "backup", "old", "test", "personal",
    ];
    const T: &[&str] = &["login", "api-key", "env", "ssh-key", "note", "totp", "card"];
    let mut seed: u64 = 0x5eed;
    let mut next = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed as usize
    };
    (0..ITEMS)
        .map(|i| {
            let (a, b, t) = (
                A[next() % A.len()],
                B[next() % B.len()],
                T[next() % T.len()],
            );
            ItemInfo {
                vault: format!("vault-{}", i % 3),
                name: format!("{a}-{b}-{i}"),
                item_type: t.into(),
                env: (t == "env").then(|| format!("{}_{}_{i}", a.to_uppercase(), b.to_uppercase())),
                tags: vec![b.into()],
                fields: vec![
                    FieldInfo {
                        name: "url".into(),
                        sealed: false,
                        plain: Some(format!("https://{a}.example.com/{b}")),
                        version: None,
                        generate: false,
                    },
                    FieldInfo {
                        name: "username".into(),
                        sealed: false,
                        plain: Some(format!("oz+{b}@{a}.example.com")),
                        version: None,
                        generate: false,
                    },
                    FieldInfo {
                        name: "password".into(),
                        sealed: true,
                        plain: None,
                        version: Some(1),
                        generate: true,
                    },
                ],
                flagged: false,
            }
        })
        .collect()
}

fn best_of_three(f: impl Fn()) -> Duration {
    (0..3)
        .map(|_| {
            let t = Instant::now();
            f();
            t.elapsed()
        })
        .min()
        .unwrap()
}

#[test]
fn search_10k_items_under_50ms() {
    let ix = Index::new(items());
    assert_eq!(ix.len(), ITEMS);
    // One char, typical words, scattered letters, several terms, a path,
    // and no match at all (which has to look at everything).
    let queries = [
        "",
        "s",
        "gh",
        "git",
        "stripe",
        "strp",
        "aws prod",
        "vault-1/github",
        "example.com",
        "oz+ci",
        "zzzzqqq",
        "github prod 99",
    ];
    for q in queries {
        let took = best_of_three(|| {
            let hits = ix.search(q);
            // The popup previews the top hit on every keystroke.
            if let Some(h) = hits.first() {
                let _ = preview(&ix.items()[h.item]);
            }
        });
        eprintln!("{q:?}: {took:?}");
        assert!(took < LIMIT, "query {q:?} took {took:?} over 10k items");
    }
    assert!(ix.search("zzzzqqq").is_empty());
    assert!(!ix.search("stripe").is_empty());
}
