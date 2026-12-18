//! Protocol tests: a client talks to the server over an in-memory
//! connection, as an editor would.

use std::thread;
use std::time::Duration;

use lsp_server::{Connection, Message, Notification, Request, RequestId, Response};
use serde_json::{Value, json};

use crate::server;

const SEALED: &str = "skeletal:v1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

fn vault() -> String {
    format!(
        "vault \"personal\" id=\"vlt_4q7k2m3x3w6r5t7v6y2z2a4b6c\" format=1\n\n\
         login \"github\" {{\n    password (sealed)\"{SEALED}\"\n    username \"oz\"\n}}\n"
    )
}

struct Client {
    conn: Connection,
    next: i32,
    server: Option<thread::JoinHandle<()>>,
    /// Every message the server sent, as JSON text.
    seen: Vec<String>,
}

impl Client {
    fn start(caps: Value) -> Client {
        let (server, client) = Connection::memory();
        let handle = thread::spawn(move || {
            let _ = server::run(server);
        });
        let mut c = Client {
            conn: client,
            next: 1,
            server: Some(handle),
            seen: Vec::new(),
        };
        let init = c.request(
            "initialize",
            json!({ "capabilities": caps, "processId": null, "rootUri": null }),
        );
        assert!(
            init["capabilities"]["inlayHintProvider"]
                .as_bool()
                .unwrap_or(false)
        );
        c.notify("initialized", json!({}));
        c
    }

    fn send(&self, m: Message) {
        self.conn.sender.send(m).expect("send");
    }

    fn recv(&mut self) -> Message {
        let m = self
            .conn
            .receiver
            .recv_timeout(Duration::from_secs(10))
            .expect("server answered");
        self.seen
            .push(serde_json::to_string(&m).unwrap_or_default());
        m
    }

    fn request(&mut self, method: &str, params: Value) -> Value {
        let id = RequestId::from(self.next);
        self.next += 1;
        self.send(Request::new(id.clone(), method.to_owned(), params).into());
        loop {
            if let Message::Response(Response {
                id: rid,
                response_result,
            }) = self.recv()
                && rid == id
            {
                return match response_result {
                    Ok(v) => v,
                    Err(e) => json!({ "error": e.message }),
                };
            }
        }
    }

    fn notify(&self, method: &str, params: Value) {
        self.send(Notification::new(method.to_owned(), params).into());
    }

    /// The next diagnostics published.
    fn diagnostics(&mut self) -> Value {
        loop {
            if let Message::Notification(n) = self.recv()
                && n.method == "textDocument/publishDiagnostics"
            {
                return n.params;
            }
        }
    }

    fn open(&mut self, uri: &str, text: &str) -> Value {
        self.notify(
            "textDocument/didOpen",
            json!({ "textDocument": { "uri": uri, "languageId": "kdl", "version": 1, "text": text } }),
        );
        self.diagnostics()
    }

    fn doc(uri: &str) -> Value {
        json!({ "textDocument": { "uri": uri } })
    }

    fn shutdown(mut self) {
        self.request("shutdown", Value::Null);
        self.notify("exit", Value::Null);
        if let Some(h) = self.server.take() {
            h.join().expect("server thread");
        }
    }
}

const URI: &str = "file:///home/oz/.skeletal/personal.skel.kdl";

#[test]
fn clean_vault_has_no_diagnostics() {
    let mut c = Client::start(json!({}));
    let d = c.open(URI, &vault());
    assert_eq!(d["diagnostics"], json!([]), "{d}");
    c.shutdown();
}

#[test]
fn pills_tokens_outline_and_folding() {
    let mut c = Client::start(json!({}));
    let text = vault();
    c.open(URI, &text);

    let hints = c.request(
        "textDocument/inlayHint",
        json!({ "textDocument": { "uri": URI },
                "range": { "start": { "line": 0, "character": 0 }, "end": { "line": 99, "character": 0 } } }),
    );
    assert_eq!(hints.as_array().map(Vec::len), Some(1));
    assert_eq!(hints[0]["label"], server::PILL);
    assert_eq!(hints[0]["position"], json!({ "line": 3, "character": 13 }));

    let toks = c.request("textDocument/semanticTokens/full", Client::doc(URI));
    // line 3, column 21 (after `(sealed)`), the quoted string, type 0.
    assert_eq!(
        toks["data"],
        json!([3, 21, SEALED.len() + 2, 0, 0]),
        "{toks}"
    );

    let syms = c.request("textDocument/documentSymbol", Client::doc(URI));
    assert_eq!(syms[1]["name"], "github");
    assert_eq!(syms[1]["detail"], "login");
    assert_eq!(syms[1]["children"][0]["name"], "password");

    let folds = c.request("textDocument/foldingRange", Client::doc(URI));
    assert_eq!(
        folds,
        json!([{ "startLine": 2, "endLine": 4, "kind": "region" }])
    );
    c.shutdown();
}

#[test]
fn incremental_edits_and_formatting() {
    let mut c = Client::start(json!({}));
    let text = vault();
    c.open(URI, &text);
    // Indent `username` badly, then format it back.
    c.notify(
        "textDocument/didChange",
        json!({ "textDocument": { "uri": URI, "version": 2 },
                "contentChanges": [{ "range": { "start": { "line": 4, "character": 0 }, "end": { "line": 4, "character": 4 } }, "text": "  " }] }),
    );
    let d = c.diagnostics();
    assert_eq!(d["version"], 2);
    let edits = c.request("textDocument/formatting", json!({ "textDocument": { "uri": URI }, "options": { "tabSize": 4, "insertSpaces": true } }));
    assert_eq!(edits[0]["newText"], text, "{edits}");

    // A syntax error: diagnostics, and formatting does nothing.
    c.notify(
        "textDocument/didChange",
        json!({ "textDocument": { "uri": URI, "version": 3 },
                "contentChanges": [{ "text": "vault \"x\" {" }] }),
    );
    let d = c.diagnostics();
    assert_eq!(d["diagnostics"][0]["code"], "SKEL-E100", "{d}");
    let edits = c.request("textDocument/formatting", json!({ "textDocument": { "uri": URI }, "options": { "tabSize": 4, "insertSpaces": true } }));
    assert_eq!(edits, Value::Null);
    c.shutdown();
}

#[test]
fn completion_in_an_item() {
    let mut c = Client::start(json!({}));
    let text = vault().replace("    username \"oz\"\n", "    username \"oz\"\n    \n");
    c.open(URI, &text);
    let items = c.request(
        "textDocument/completion",
        json!({ "textDocument": { "uri": URI }, "position": { "line": 5, "character": 4 } }),
    );
    let labels: Vec<_> = items
        .as_array()
        .into_iter()
        .flatten()
        .map(|i| i["label"].as_str().unwrap_or(""))
        .collect();
    assert_eq!(labels, ["url", "totp", "notes"]);
    c.shutdown();
}

/// Completion works on text that isn't valid KDL yet: an unclosed item,
/// an unterminated `sets="…`.
#[test]
fn completion_on_half_typed_text() {
    let mut c = Client::start(json!({}));
    let head = "vault \"personal\" id=\"vlt_4q7k2m3x3w6r5t7v6y2z2a4b6c\" format=1\n\nlogin \"x\" {\n    username \"u\"\n    ";
    c.open(URI, head);
    let labels = |v: Value| -> Vec<String> {
        v.as_array()
            .into_iter()
            .flatten()
            .map(|i| i["label"].as_str().unwrap_or("").to_owned())
            .collect()
    };
    let items = c.request(
        "textDocument/completion",
        json!({ "textDocument": { "uri": URI }, "position": { "line": 4, "character": 4 } }),
    );
    assert_eq!(labels(items), ["password", "url", "totp", "notes"]);

    let text = format!("{head}password {{\n        generate sets=\"letters ");
    c.notify(
        "textDocument/didChange",
        json!({ "textDocument": { "uri": URI, "version": 2 }, "contentChanges": [{ "text": text }] }),
    );
    c.diagnostics();
    let items = c.request(
        "textDocument/completion",
        json!({ "textDocument": { "uri": URI }, "position": { "line": 5, "character": 30 } }),
    );
    assert_eq!(
        labels(items),
        ["letters", "lower", "upper", "digits", "symbols"]
    );
    c.shutdown();
}

#[test]
fn lockfile_is_read_only_and_others_are_ignored() {
    let mut c = Client::start(json!({}));
    let lock = "file:///repo/skeletal.lock.kdl";
    let d = c.open(lock, "lock format=1\n");
    assert_eq!(d["diagnostics"], json!([]));
    let r = c.request("textDocument/formatting", json!({ "textDocument": { "uri": lock }, "options": { "tabSize": 4, "insertSpaces": true } }));
    assert!(
        r["error"].as_str().is_some_and(|e| e.contains("read-only")),
        "{r}"
    );
    c.notify(
        "textDocument/didChange",
        json!({ "textDocument": { "uri": lock, "version": 2 }, "contentChanges": [{ "text": "lock format=1\n//x\n" }] }),
    );
    let d = c.diagnostics();
    assert_eq!(d["diagnostics"][0]["code"], "SKEL-L103");

    // A file the server doesn't claim gets nothing.
    c.notify(
        "textDocument/didOpen",
        json!({ "textDocument": { "uri": "file:///x/other.kdl", "languageId": "kdl", "version": 1, "text": "a" } }),
    );
    let r = c.request(
        "textDocument/documentSymbol",
        Client::doc("file:///x/other.kdl"),
    );
    assert_eq!(r, Value::Null);
    c.shutdown();
}

#[test]
fn utf8_positions_when_offered() {
    let mut c = Client::start(json!({ "general": { "positionEncodings": ["utf-8", "utf-16"] } }));
    let text = vault().replace("username \"oz\"", "username \"ö\"\n    pin (sealed)\"x\"");
    let d = c.open(URI, &text);
    // The damaged sealed value on line 5, found by byte columns.
    assert_eq!(
        d["diagnostics"][0]["range"]["start"],
        json!({ "line": 5, "character": 8 }),
        "{d}"
    );
    c.shutdown();
}

/// No message from the server ever holds text typed into a sealed field's
/// place (E5), whatever is asked. Formatting is left out: it hands the
/// editor back its own buffer.
#[test]
fn canary_never_leaves_the_server() {
    const CANARY: &str = "CANARY-hunter2-7f3a9";
    let mut c = Client::start(json!({}));
    let text = vault().replace(
        "username \"oz\"",
        &format!("username \"oz\"\n    totp \"{CANARY}\""),
    );
    let d = c.open(URI, &text);
    assert!(d.to_string().contains("SKEL-W101"), "{d}");
    for m in [
        "textDocument/documentSymbol",
        "textDocument/foldingRange",
        "textDocument/semanticTokens/full",
    ] {
        c.request(m, Client::doc(URI));
    }
    c.request(
        "textDocument/inlayHint",
        json!({ "textDocument": { "uri": URI },
                "range": { "start": { "line": 0, "character": 0 }, "end": { "line": 99, "character": 0 } } }),
    );
    for line in 0..8 {
        for character in [0, 4, 10, 20] {
            c.request(
                "textDocument/completion",
                json!({ "textDocument": { "uri": URI }, "position": { "line": line, "character": character } }),
            );
        }
    }
    // The same secret as a block node's first argument, and half typed.
    for (v, bad) in [
        (
            3,
            text.replace(
                &format!("totp \"{CANARY}\""),
                &format!("totp \"{CANARY}\" {{\n    }}"),
            ),
        ),
        (
            4,
            text.replace(&format!("totp \"{CANARY}\""), &format!("totp \"{CANARY}")),
        ),
    ] {
        c.notify(
            "textDocument/didChange",
            json!({ "textDocument": { "uri": URI, "version": v }, "contentChanges": [{ "text": bad }] }),
        );
        c.diagnostics();
        for m in [
            "textDocument/documentSymbol",
            "textDocument/foldingRange",
            "textDocument/semanticTokens/full",
        ] {
            c.request(m, Client::doc(URI));
        }
        for line in 0..8 {
            for character in [0, 4, 10, 20] {
                c.request(
                    "textDocument/completion",
                    json!({ "textDocument": { "uri": URI }, "position": { "line": line, "character": character } }),
                );
            }
        }
    }
    let seen = c.seen.join("\n");
    assert!(!seen.contains(CANARY));
    assert!(!seen.contains("hunter2"));
    c.shutdown();
}
