//! Round-trip property test (SPEC-001 section 10): any valid file, written in
//! any layout, parses to the same model after `canonical()`, and
//! `canonical()` is stable.
#![allow(clippy::unwrap_used)]

use proptest::prelude::*;
use skel_core::format::{ItemType, parse};

const ID: &str = "vlt_aaaaaaaaaaaaaaaaaaaaaaaaaa";

fn sealed() -> impl Strategy<Value = String> {
    "[A-Za-z0-9_-]{110,140}"
        .prop_filter("valid base64 length", |b| b.len() % 4 != 1)
        .prop_map(|b| format!("(sealed)\"skeletal:v1:{b}\""))
}

fn plain() -> impl Strategy<Value = String> {
    prop_oneof![
        "[a-z ]{0,12}".prop_map(|s| format!("\"{s}\"")),
        any::<i32>().prop_map(|n| n.to_string()),
        any::<bool>().prop_map(|b| if b { "#true".into() } else { "#false".into() }),
        "[a-z]{1,8}".prop_map(|s| format!("#\"{s}\\n\"#")),
        Just("\"tab\\there \\\"quoted\\\" \\u{202e}\"".to_string()),
    ]
}

fn ws() -> impl Strategy<Value = &'static str> {
    prop_oneof![Just(" "), Just("  "), Just("\t")]
}

fn comment() -> impl Strategy<Value = String> {
    prop_oneof![
        Just(String::new()),
        "[a-z ]{0,10}".prop_map(|c| format!("// {c}\n")),
        "[a-z ]{0,10}".prop_map(|c| format!("/* {c} */\n")),
    ]
}

fn field(sealed_value: bool) -> impl Strategy<Value = (String, String)> {
    let value = if sealed_value {
        sealed().boxed()
    } else {
        plain().boxed()
    };
    (
        "[a-z][a-z0-9-]{0,10}".prop_filter("a field name", |n| skel_core::format::is_field_name(n)),
        prop::collection::vec(value, 1..3),
        ws(),
        comment(),
    )
        .prop_map(|(name, vals, w, c)| {
            let line = format!("{c}{name}{w}{}\n", vals.join(w));
            (name, line)
        })
}

fn item() -> impl Strategy<Value = (String, String)> {
    (
        prop::sample::select(ItemType::ALL.to_vec()),
        "[a-zA-Z0-9._@-]{1,20}",
        prop::collection::vec((any::<bool>(), any::<bool>()), 0..5),
        any::<bool>(),
        comment(),
    )
        .prop_flat_map(|(kind, name, shapes, env, c)| {
            let fields: Vec<_> = shapes.iter().map(|(s, _)| field(*s)).collect();
            (Just(kind), Just(name), fields, Just(env), Just(c))
        })
        .prop_map(|(kind, name, fields, env, c)| {
            let mut seen = std::collections::HashSet::new();
            let body: String = fields
                .into_iter()
                .filter(|(n, _)| seen.insert(n.clone()))
                .map(|(_, l)| l)
                .collect();
            let props = if env {
                " env=\"MY_VAR\" title=\"T\""
            } else {
                ""
            };
            let text = format!("{c}{kind} \"{name}\"{props} {{\n{body}}}\n");
            (name, text)
        })
}

fn vault() -> impl Strategy<Value = String> {
    (prop::collection::vec(item(), 0..6), comment()).prop_map(|(items, c)| {
        let mut seen = std::collections::HashSet::new();
        let body: String = items
            .into_iter()
            .filter(|(n, _)| seen.insert(n.clone()))
            .map(|(_, t)| t)
            .collect();
        format!("{c}vault format=1 \"v\" id=\"{ID}\"\n{body}")
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(400))]

    #[test]
    fn canonical_round_trips(text in vault()) {
        let first = parse(&text).unwrap_or_else(|e| panic!("{text}\n{e:?}"));
        let canon = first.canonical();
        let second = parse(&canon).unwrap_or_else(|e| panic!("{canon}\n{e:?}"));
        prop_assert_eq!(&first.file, &second.file);
        prop_assert_eq!(second.canonical(), canon);
    }
}
