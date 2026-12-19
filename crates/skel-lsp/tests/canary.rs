//! Canary for the real `skel-lsp` binary (SPEC-005 §8, E5): text typed in
//! the editor never shows up on stdout (outside formatting, which hands
//! the editor's own buffer back) or on stderr, even when the editor sends
//! garbage or asks for logs.

use std::io::{Read, Write};
use std::os::unix::fs::DirBuilderExt;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::{Value, json};

const CANARY: &str = "CANARY-hunter2-c41d7";
const URI: &str = "file:///tmp/canary/personal.skel.kdl";

fn frame(v: &Value) -> Vec<u8> {
    let body = v.to_string();
    let mut out = format!("Content-Length: {}\r\n\r\n", body.len()).into_bytes();
    out.extend(body.as_bytes());
    out
}

/// Runs `skel-lsp` with this input; returns stdout and stderr.
fn run(args: &[&str], input: &[u8]) -> (String, String) {
    static N: AtomicUsize = AtomicUsize::new(0);
    let n = N.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::SystemTime::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let tmp = std::env::temp_dir().join(format!(
        "skel-lsp-canary-{}-{n}-{nanos}",
        std::process::id()
    ));
    // A new private folder: fails rather than use one someone else made.
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&tmp)
        .expect("temp dir");
    let mut child = Command::new(env!("CARGO_BIN_EXE_skel-lsp"))
        .args(args)
        .env_clear()
        .env("HOME", &tmp)
        .env("XDG_RUNTIME_DIR", &tmp)
        .env("SKELETAL_HOME", &tmp)
        // Anything that might turn logging or backtraces on.
        .env("RUST_LOG", "trace")
        .env("RUST_BACKTRACE", "full")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn skel-lsp");
    let mut stdin = child.stdin.take().expect("stdin");
    let input = input.to_vec();
    let writer = std::thread::spawn(move || {
        let _ = stdin.write_all(&input);
    });
    let mut out = String::new();
    let mut err = String::new();
    let mut so = child.stdout.take().expect("stdout");
    let mut se = child.stderr.take().expect("stderr");
    let reader = std::thread::spawn(move || {
        let mut e = String::new();
        let _ = se.read_to_string(&mut e);
        e
    });
    let _ = so.read_to_string(&mut out);
    err.push_str(&reader.join().expect("stderr reader"));
    let _ = writer.join();
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&tmp);
    (out, err)
}

fn vault() -> String {
    format!(
        "vault \"personal\" id=\"vlt_4q7k2m3x3w6r5t7v6y2z2a4b6c\" format=1\n\n\
         login \"github\" {{\n    password \"{CANARY}\"\n    totp \"{CANARY}\n    username \"oz\"\n}}\n"
    )
}

fn init(id: i64) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "method": "initialize",
            "params": { "capabilities": { "general": { "positionEncodings": ["utf-16"] } },
                        "processId": null, "rootUri": null } })
}

fn note(method: &str, params: Value) -> Value {
    json!({ "jsonrpc": "2.0", "method": method, "params": params })
}

fn req(id: i64, method: &str, params: Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params })
}

fn assert_clean(what: &str, out: &str, err: &str) {
    for s in [out, err] {
        assert!(!s.contains(CANARY), "{what}: canary leaked");
        assert!(!s.contains("hunter2"), "{what}: part of the canary leaked");
    }
}

#[test]
fn a_whole_session_never_echoes_typed_text() {
    for args in [&["--offline"][..], &[][..]] {
        let mut input = frame(&init(1));
        input.extend(frame(&note("initialized", json!({}))));
        input.extend(frame(&note(
            "textDocument/didOpen",
            json!({ "textDocument": { "uri": URI, "languageId": "kdl", "version": 1, "text": vault() } }),
        )));
        input.extend(frame(&note(
            "textDocument/didChange",
            json!({ "textDocument": { "uri": URI, "version": 2 },
                    "contentChanges": [{ "range": { "start": { "line": 4, "character": 4 }, "end": { "line": 4, "character": 4 } },
                                         "text": format!("{CANARY} ") }] }),
        )));
        let mut id = 2;
        for m in [
            "textDocument/documentSymbol",
            "textDocument/foldingRange",
            "textDocument/semanticTokens/full",
            "textDocument/documentLink",
        ] {
            input.extend(frame(&req(
                id,
                m,
                json!({ "textDocument": { "uri": URI } }),
            )));
            id += 1;
        }
        for line in 0..8 {
            for character in [0, 6, 14, 24] {
                let at = json!({ "textDocument": { "uri": URI }, "position": { "line": line, "character": character } });
                for m in [
                    "textDocument/hover",
                    "textDocument/completion",
                    "textDocument/definition",
                    "textDocument/references",
                    "textDocument/prepareRename",
                ] {
                    let mut p = at.clone();
                    p["context"] = json!({ "includeDeclaration": true });
                    input.extend(frame(&req(id, m, p)));
                    id += 1;
                }
                input.extend(frame(&req(
                    id,
                    "textDocument/codeAction",
                    json!({ "textDocument": { "uri": URI },
                            "range": { "start": { "line": line, "character": character }, "end": { "line": line, "character": character } },
                            "context": { "diagnostics": [] } }),
                )));
                id += 1;
            }
        }
        input.extend(frame(&req(
            id,
            "textDocument/inlayHint",
            json!({ "textDocument": { "uri": URI },
                    "range": { "start": { "line": 0, "character": 0 }, "end": { "line": 99, "character": 0 } } }),
        )));
        // A method nobody knows, and params of the wrong shape, both quoting
        // the canary.
        input.extend(frame(&req(
            id + 1,
            "skeletal/whatever",
            json!({ "x": CANARY }),
        )));
        input.extend(frame(&req(
            id + 2,
            "textDocument/hover",
            json!({ "textDocument": CANARY }),
        )));
        input.extend(frame(&note(
            "textDocument/didSave",
            json!({ "textDocument": { "uri": URI }, "text": CANARY }),
        )));
        input.extend(frame(&req(id + 3, "shutdown", Value::Null)));
        input.extend(frame(&note("exit", Value::Null)));
        let (out, err) = run(args, &input);
        assert!(out.contains("publishDiagnostics"), "the server ran");
        assert_clean("session", &out, &err);
    }
}

#[test]
fn garbage_from_the_editor_never_echoes_it() {
    let cases: Vec<Vec<u8>> = vec![
        // Bad initialize params.
        frame(&json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": { "capabilities": CANARY } })),
        // A body that isn't JSON.
        format!("Content-Length: 30\r\n\r\n{{\"{CANARY}\": ").into_bytes(),
        // A bad header.
        format!("Content-Length: {CANARY}\r\n\r\n").into_bytes(),
        // Fine until a broken message mid-session.
        [
            frame(&init(1)),
            frame(&note("initialized", json!({}))),
            frame(&note(
                "textDocument/didOpen",
                json!({ "textDocument": { "uri": URI, "languageId": "kdl", "version": 1, "text": vault() } }),
            )),
            format!("Content-Length: 40\r\n\r\n{{\"jsonrpc\":\"2.0\",\"method\":\"{CANARY}").into_bytes(),
        ]
        .concat(),
    ];
    for (i, input) in cases.iter().enumerate() {
        let (out, err) = run(&["--offline"], input);
        assert_clean(&format!("case {i}"), &out, &err);
    }
}
