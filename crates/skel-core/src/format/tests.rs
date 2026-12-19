use super::*;

const ID: &str = "vlt_4q7k2m3x3w6r5t7v6y2z2a4b6c";

fn sealed(c: char) -> String {
    format!("skeletal:v1:{}", c.to_string().repeat(110))
}

fn codes(text: &str) -> Vec<Code> {
    match parse(text) {
        Ok(p) => p.warnings.iter().map(|d| d.code).collect(),
        Err(d) => d.iter().map(|d| d.code).collect(),
    }
}

fn err_codes(text: &str) -> Vec<Code> {
    match parse(text) {
        Ok(_) => panic!("expected an error for:\n{text}"),
        Err(d) => d
            .iter()
            .filter(|d| !d.is_warning())
            .map(|d| d.code)
            .collect(),
    }
}

fn vault_file(body: &str) -> String {
    format!("vault \"personal\" id=\"{ID}\" format=1\n\n{body}")
}

fn spec_vault() -> String {
    vault_file(&format!(
        r#"login "github" {{
    password (sealed)"{a}"
    username "oz"
    url "https://github.com"
    totp (sealed)"{b}"
}}

api-key "openai" env="OPENAI_API_KEY" {{
    value (sealed)"{c}"
}}

login "new-bank" {{
    password (sealed)"{d}" {{
        generate length=32 sets="letters digits symbols"
    }}
}}
"#,
        a = sealed('A'),
        b = sealed('B'),
        c = sealed('C'),
        d = sealed('D'),
    ))
}

#[test]
fn spec_vault_example_is_canonical() {
    let text = spec_vault();
    let p = parse(&text).unwrap();
    assert!(p.warnings.is_empty(), "{:?}", p.warnings);
    assert_eq!(p.canonical(), text);
    let SkelFile::Vault(v) = &p.file else {
        panic!()
    };
    assert_eq!(v.name, "personal");
    assert_eq!(v.id, ID);
    assert_eq!(v.items.len(), 3);
    let gh = v.item("github").unwrap();
    assert_eq!(gh.kind, ItemType::Login);
    assert_eq!(
        gh.field("username").unwrap().values,
        vec![Value::String("oz".into())]
    );
    assert!(matches!(
        gh.field("password").unwrap().values[0],
        Value::Sealed(_)
    ));
    assert_eq!(
        v.item("openai").unwrap().env.as_deref(),
        Some("OPENAI_API_KEY")
    );
    let recipe = v
        .item("new-bank")
        .unwrap()
        .field("password")
        .unwrap()
        .generate
        .clone()
        .unwrap();
    assert_eq!(recipe.length, Some(32));
    assert_eq!(recipe.sets.unwrap().len(), 3);
}

#[test]
fn canonical_layout_rewrites_messy_files() {
    let messy = format!(
        "// my vault\nvault format=1 \"personal\" id=\"{ID}\"\nlogin \"github\"   title=\"GitHub\" env=\"GH\"{{\n  url \"https://github.com\"; username oz\n  // the important one\n  password (sealed)\"{a}\" // rotated in May\n  recovery-codes (sealed)\"{a}\"\n\n\n}}\nnote \"plain-note\" {{ text (sealed)#\"{a}\"# }}\n/-note \"old\" {{\n    text \"x\"\n}}\n",
        a = sealed('A')
    );
    let want = format!(
        "// my vault\nvault \"personal\" id=\"{ID}\" format=1\n\nlogin \"github\" env=\"GH\" title=\"GitHub\" {{\n    // the important one\n    password (sealed)\"{a}\" // rotated in May\n    username \"oz\"\n    url \"https://github.com\"\n    recovery-codes (sealed)\"{a}\"\n}}\n\nnote \"plain-note\" {{\n    text (sealed)\"{a}\"\n}}\n\n/-note \"old\" {{\n    text \"x\"\n}}\n",
        a = sealed('A')
    );
    let p = parse(&messy).unwrap();
    assert_eq!(p.canonical(), want);
    // Idempotent.
    assert_eq!(parse(&want).unwrap().canonical(), want);
}

#[test]
fn repo_example() {
    let text = r#"skeletal format=1

vault "dev" store="ref:refs/skeletal/vault"
vault "prod" store="git:git@github.com:acme/secrets.git"

env {
    DATABASE_URL (ref)"dev/postgres#url"
    STRIPE_KEY (ref)"prod/stripe#key"
}

env "staging" {
    DATABASE_URL (ref)"dev/postgres-staging#url"
}

want "OPENAI_API_KEY" // from home, approved once

agents {
    deny "prod/*"
}
"#;
    let p = parse(text).unwrap();
    assert_eq!(p.canonical(), text);
    let SkelFile::Repo(r) = &p.file else { panic!() };
    assert_eq!(r.default_vault().unwrap().name, "dev");
    assert_eq!(r.env(None).unwrap().vars.len(), 2);
    assert_eq!(r.env(Some("staging")).unwrap().vars.len(), 1);
    assert_eq!(r.wants, vec!["OPENAI_API_KEY".to_owned()]);
    assert!(r.deny[0].covers_vault("prod"));
}

#[test]
fn agents_example() {
    let text = format!(
        r#"agents format=1

default mode="ask"

repo "github.com/oz/skeletal" mode="auto" {{
    allow "dev/*"
    allow-home "OPENAI_API_KEY" vault="{ID}" // saved when you approve a want
    shell "OPENAI_API_KEY" vault="{ID}" // saved by `skel allow`
}}
"#
    );
    let p = parse(&text).unwrap();
    assert_eq!(p.canonical(), text);
    let SkelFile::Agents(a) = &p.file else {
        panic!()
    };
    assert_eq!(a.default_mode, Mode::Ask);
    assert_eq!(a.repos[0].mode, Some(Mode::Auto));
    assert_eq!(a.repos[0].allow_home[0].env, "OPENAI_API_KEY");
    assert_eq!(a.repos[0].shell[0].env, "OPENAI_API_KEY");
}

#[test]
fn agents_shell_errors() {
    let codes = |body: &str| {
        let text = format!("agents format=1\n\nrepo \"github.com/oz/x\" {{\n{body}}}\n");
        match parse(&text) {
            Ok(_) => vec![],
            Err(d) => d.into_iter().map(|d| d.code).collect::<Vec<_>>(),
        }
    };
    assert_eq!(codes(&format!("    shell \"A\" vault=\"{ID}\"\n")), vec![]);
    assert_eq!(codes("    shell \"A\"\n"), vec![Code::VaultId]);
    assert_eq!(
        codes(&format!("    shell \"A B\" vault=\"{ID}\"\n")),
        vec![Code::Name]
    );
    assert_eq!(
        codes(&format!(
            "    shell \"A\" vault=\"{ID}\"\n    shell \"A\" vault=\"{ID}\"\n"
        )),
        vec![Code::Duplicate]
    );
}

#[test]
fn agents_sensitive_and_mcp() {
    let text = format!(
        r#"agents format=1

default mode="auto"

sensitive "{ID}"

repo "github.com/oz/skeletal" {{
    mcp "npx" "-y" "@modelcontextprotocol/server-github" wants="GITHUB_TOKEN"
}}
"#
    );
    let p = parse(&text).unwrap();
    assert_eq!(p.canonical(), text);
    let SkelFile::Agents(a) = &p.file else {
        panic!()
    };
    assert_eq!(a.sensitive, [ID]);
    assert_eq!(
        a.repos[0].mcp[0].argv[2],
        "@modelcontextprotocol/server-github"
    );
    assert_eq!(a.repos[0].mcp[0].wants, ["GITHUB_TOKEN"]);
    // A damaged id, or the same vault twice, is an error.
    assert_eq!(
        err_codes("agents format=1\nsensitive \"vlt_x\"\n"),
        vec![Code::VaultId]
    );
    assert_eq!(
        err_codes(&format!("agents format=1\nsensitive \"{ID}\" \"{ID}\"\n")),
        vec![Code::Duplicate]
    );
}

#[test]
fn agents_programs() {
    let h = "0f".repeat(32);
    let text = format!(
        r#"agents format=1

default mode="ask"

program "/home/oz/bin/deploy.sh" hash="{h}" {{
    get "openai" vault="{ID}"
    get "stripe" vault="{ID}"
}}
"#
    );
    let p = parse(&text).unwrap();
    assert_eq!(p.canonical(), text);
    let SkelFile::Agents(a) = &p.file else {
        panic!()
    };
    assert_eq!(a.programs[0].path, "/home/oz/bin/deploy.sh");
    assert_eq!(a.programs[0].gets[1].item, "stripe");
    let rule = |body: &str| format!("agents format=1\n{body}\n");
    // Relative paths, damaged or missing hashes, damaged ids and repeats
    // are errors.
    assert_eq!(
        err_codes(&rule(&format!("program \"deploy.sh\" hash=\"{h}\""))),
        vec![Code::Value]
    );
    assert_eq!(
        err_codes(&rule("program \"/bin/x\" hash=\"ABC\"")),
        vec![Code::Value]
    );
    assert_eq!(err_codes(&rule("program \"/bin/x\"")), vec![Code::Value]);
    assert_eq!(
        err_codes(&rule(&format!(
            "program \"/bin/x\" hash=\"{h}\" {{\n get \"a\" vault=\"vlt_x\"\n}}"
        ))),
        vec![Code::VaultId]
    );
    assert_eq!(
        err_codes(&rule(&format!(
            "program \"/bin/x\" hash=\"{h}\"\nprogram \"/bin/x\" hash=\"{h}\""
        ))),
        vec![Code::Duplicate]
    );
    assert_eq!(
        err_codes(&rule(&format!(
            "program \"/bin/x\" hash=\"{h}\" {{\n allow \"a\"\n}}"
        ))),
        vec![Code::UnknownNode]
    );
}

#[test]
fn strict_kdl_v2() {
    // KDL v1 booleans are an error, not a fallback.
    assert_eq!(
        err_codes("skeletal format=1\nwant true\n"),
        vec![Code::Syntax]
    );
    assert_eq!(
        err_codes("skeletal format=1\nwant \"A\n"),
        vec![Code::Syntax]
    );
}

#[test]
fn encoding() {
    assert_eq!(err_codes("skeletal format=1\r\n"), vec![Code::Encoding]);
    assert_eq!(
        err_codes("\u{feff}skeletal format=1\n"),
        vec![Code::Encoding]
    );
    assert_eq!(
        parse_bytes(b"skeletal format=1 \xff\n").unwrap_err()[0].code,
        Code::Encoding
    );
}

#[test]
fn roots_and_format() {
    assert_eq!(err_codes(""), vec![Code::NotSkeletal]);
    assert_eq!(err_codes("// only a comment\n"), vec![Code::NotSkeletal]);
    assert_eq!(err_codes("login \"x\"\n"), vec![Code::NotSkeletal]);
    assert_eq!(err_codes("skeletal\n"), vec![Code::Format]);
    assert_eq!(err_codes("skeletal format=\"1\"\n"), vec![Code::Format]);
    assert_eq!(err_codes("skeletal format=0\n"), vec![Code::Format]);
    assert_eq!(
        err_codes("skeletal format=1\nskeletal format=1\n"),
        vec![Code::Duplicate]
    );
    assert_eq!(err_codes("lock format=1\n"), vec![Code::Unsupported]);
}

#[test]
fn newer_format_is_read_only_and_untouched() {
    let text = "vault   \"x\" format=2 shiny=#true\nhologram \"y\"\n";
    let p = parse(text).unwrap();
    assert!(p.read_only());
    assert_eq!(
        p.file,
        SkelFile::Newer {
            kind: FileKind::Vault,
            format: 2
        }
    );
    assert_eq!(p.canonical(), text);
}

#[test]
fn vault_errors() {
    let s = sealed('A');
    assert_eq!(
        err_codes(&vault_file("wallet \"x\"\n")),
        vec![Code::UnknownNode]
    );
    assert_eq!(
        err_codes(&vault_file(
            "note \"x\" {\n    text \"a\"\n}\nlogin \"x\" {\n    username \"b\"\n}\n"
        )),
        vec![Code::Duplicate]
    );
    assert_eq!(
        err_codes(&vault_file(
            "login \"x\" {\n    url \"a\"\n    url \"b\"\n}\n"
        )),
        vec![Code::Duplicate]
    );
    assert_eq!(err_codes(&vault_file("login \"a b\"\n")), vec![Code::Name]);
    assert_eq!(
        err_codes(&vault_file("login \"x\" colour=\"red\"\n")),
        vec![Code::UnknownProperty]
    );
    assert_eq!(
        err_codes(&vault_file("login \"x\" {\n    Url \"a\"\n}\n")),
        vec![Code::Name]
    );
    assert_eq!(
        err_codes(&vault_file("login \"x\" {\n    url\n}\n")),
        vec![Code::Value]
    );
    assert_eq!(
        err_codes(&vault_file("login \"x\" {\n    url #null\n}\n")),
        vec![Code::Value]
    );
    assert_eq!(
        err_codes(&vault_file(
            "login \"x\" {\n    password (sealed)\"age1:abc\"\n}\n"
        )),
        vec![Code::Sealed]
    );
    assert_eq!(
        err_codes(&vault_file(
            "login \"x\" {\n    password (secret)\"a\"\n}\n"
        )),
        vec![Code::Value]
    );
    assert_eq!(
        err_codes(&vault_file(&format!(
            "login \"x\" {{\n    password (sealed)\"{s}\" {{\n        generate length=2\n    }}\n}}\n"
        ))),
        vec![Code::Value]
    );
    assert_eq!(
        err_codes(&vault_file(
            "login \"x\" {\n    password {\n        generate words=6 length=20\n    }\n}\n"
        )),
        vec![Code::Generate]
    );
    assert_eq!(
        err_codes(&vault_file(
            "login \"x\" {\n    password {\n        generate sets=\"emoji\"\n    }\n}\n"
        )),
        vec![Code::Generate]
    );
    assert_eq!(
        err_codes(&vault_file(
            "login \"x\" {\n    password {\n        shuffle\n    }\n}\n"
        )),
        vec![Code::Value, Code::UnknownNode]
    );
    assert_eq!(
        err_codes("vault \"personal\" id=\"vlt_nope\" format=1\n"),
        vec![Code::VaultId]
    );
    assert_eq!(
        err_codes("vault \"personal\" format=1\n"),
        vec![Code::VaultId]
    );
    assert_eq!(
        err_codes(&format!("vault \"Personal\" id=\"{ID}\" format=1\n")),
        vec![Code::Name]
    );
    assert_eq!(
        err_codes(&vault_file("login \"x\" {\n    url (ref)\"nope\"\n}\n")),
        vec![Code::Reference]
    );
}

#[test]
fn generate_without_value_is_fine() {
    let p = parse(&vault_file(
        "login \"x\" {\n    password {\n        generate words=6\n    }\n}\n",
    ))
    .unwrap();
    let SkelFile::Vault(v) = &p.file else {
        panic!()
    };
    assert_eq!(
        v.items[0].fields[0].generate.as_ref().unwrap().words,
        Some(6)
    );
}

#[test]
fn warnings_for_plain_secrets() {
    assert_eq!(
        codes(&vault_file("login \"x\" {\n    password \"hunter2\"\n}\n")),
        vec![Code::PlainSecret]
    );
    assert_eq!(
        codes(&vault_file("login \"x\" {\n    db-token \"abc\"\n}\n")),
        vec![Code::PlainSecret]
    );
    assert_eq!(
        codes(&vault_file(
            "login \"x\" {\n    region \"sk-proj-9fJ2kLm8Qx7Zp3Rt6Vw1Yb4N\"\n}\n"
        )),
        vec![Code::HighEntropy]
    );
    assert_eq!(
        codes(&vault_file(
            "login \"x\" {\n    url \"https://oz:pw@example.com\"\n}\n"
        )),
        vec![Code::UrlCredentials]
    );
    assert!(codes(&vault_file("login \"x\" {\n    region \"eu-west-1\"\n}\n")).is_empty());
}

#[test]
fn repo_errors() {
    let head = "skeletal format=1\n\nvault \"dev\" store=\"ref:refs/skeletal/vault\"\n\n";
    assert_eq!(
        err_codes(&format!("{head}env {{\n    DB \"postgres://x\"\n}}\n")),
        vec![Code::Reference]
    );
    assert_eq!(
        err_codes(&format!("{head}env {{\n    DB (ref)\"prod/db\"\n}}\n")),
        vec![Code::Scope]
    );
    assert_eq!(
        err_codes("skeletal format=1\nvault \"x\" store=\"git:ext::sh -c id\"\n"),
        vec![Code::Store]
    );
    assert_eq!(
        err_codes("skeletal format=1\nvault \"x\"\n"),
        vec![Code::Store]
    );
    assert_eq!(
        err_codes(&format!("{head}agents {{\n    allow \"dev/*\"\n}}\n")),
        vec![Code::UnknownNode]
    );
    assert_eq!(
        err_codes(&format!("{head}want \"A\" \"A\"\n")),
        vec![Code::Duplicate]
    );
    assert_eq!(err_codes(&format!("{head}want \"1A\"\n")), vec![Code::Name]);
    // Loader variables can't be wanted or set from a vault (W6).
    for bad in [
        "LD_PRELOAD",
        "BASH_ENV",
        "PATH",
        "node_options",
        "DYLD_INSERT_LIBRARIES",
        "GIT_ASKPASS",
        "GIT_CONFIG_COUNT",
        "SSH_ASKPASS",
        "EDITOR",
        "LESSOPEN",
        "https_proxy",
        "RUSTC_WRAPPER",
        "RUSTFLAGS",
        "BASH_FUNC_ls",
        "_JAVA_OPTIONS",
        "NODE_EXTRA_CA_CERTS",
        "PYTHONINSPECT",
    ] {
        assert_eq!(
            err_codes(&format!("{head}want \"{bad}\"\n")),
            vec![Code::Name],
            "{bad}"
        );
    }
    // Ordinary secrets still pass.
    for ok in [
        "OPENAI_API_KEY",
        "DATABASE_URL",
        "GITHUB_TOKEN",
        "CARGO_REGISTRY_TOKEN",
    ] {
        assert!(parse(&format!("{head}want \"{ok}\"\n")).is_ok(), "{ok}");
    }
    assert_eq!(
        err_codes(&format!(
            "{head}env {{\n    LD_PRELOAD (ref)\"dev/x#value\"\n}}\n"
        )),
        vec![Code::Name]
    );
    assert_eq!(
        err_codes(&format!("{head}env {{\n}}\nenv {{\n}}\n")),
        vec![Code::Duplicate]
    );
    assert_eq!(
        err_codes(&format!(
            "{head}vault \"dev\" store=\"ref:refs/skeletal/v2\"\n"
        )),
        vec![Code::Duplicate]
    );
}

#[test]
fn comments_in_odd_places_are_errors() {
    assert_eq!(
        err_codes("skeletal format=1\nwant \"A\" /* why */ \"B\"\n"),
        vec![Code::CommentPosition]
    );
    assert_eq!(
        err_codes("skeletal format=1\nwant /-\"A\" \"B\"\n"),
        vec![Code::CommentPosition]
    );
}

#[test]
fn limits() {
    let mut deep = String::from("skeletal format=1\nagents {\n");
    for _ in 0..7 {
        deep.push_str("a {\n");
    }
    for _ in 0..8 {
        deep.push_str("}\n");
    }
    assert_eq!(err_codes(&deep), vec![Code::Limit]);
    let many = format!("skeletal format=1\nwant {}\n", "\"A\" ".repeat(65));
    assert_eq!(err_codes(&many), vec![Code::Limit]);
    let big = format!(
        "skeletal format=1\nwant \"{}\"\n",
        "A".repeat(limits::STRING_BYTES + 1)
    );
    assert_eq!(err_codes(&big), vec![Code::Limit]);
}

#[test]
fn diagnostics_have_positions_and_fixes() {
    let d = parse(&vault_file(
        "login \"x\" {\n    url \"a\"\n    url \"b\"\n}\n",
    ))
    .unwrap_err();
    assert_eq!(d[0].position.line, 5);
    assert_eq!(d[0].position.column, 5);
    assert!(!d[0].fix.is_empty());
    assert!(d[0].to_string().starts_with("error[SKEL-E107] 5:5:"));
}

#[test]
fn errors_never_echo_sealed_or_plain_values() {
    let d = parse(&vault_file(
        "login \"x\" {\n    password (sealed)\"skeletal:v1:topsecretvalue\"\n}\n",
    ))
    .unwrap_err();
    assert!(!d[0].to_string().contains("topsecretvalue"));
    let w = parse(&vault_file("login \"x\" {\n    password \"hunter2\"\n}\n")).unwrap();
    assert!(!w.warnings[0].to_string().contains("hunter2"));
}

#[test]
fn empty_line_comments_are_dropped() {
    // Found by the fuzzer: kdl drops an empty `//` at the end of the file
    // on the second parse, so the layout must not keep it the first time.
    let text = format!(
        "vault \"personal\" id=\"{ID}\" format=1\n\nlogin \"github\" {{\n    url \"https://github.com\" //\n    k \"username\" \"oz\"\n}}// \n"
    );
    let want = format!(
        "vault \"personal\" id=\"{ID}\" format=1\n\nlogin \"github\" {{\n    url \"https://github.com\"\n    k \"username\" \"oz\"\n}}\n"
    );
    let once = parse(&text).unwrap().canonical();
    assert_eq!(once, want);
    assert_eq!(parse(&once).unwrap().canonical(), want);
}
