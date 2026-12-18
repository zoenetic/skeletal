//! Protocol tests: a client talks to the server over an in-memory
//! connection, as an editor would.

use std::thread;
use std::time::Duration;

use lsp_server::{Connection, Message, Notification, Request, RequestId, Response};
use serde_json::{Value, json};

use skel_proto::methods::{
    DocAcceptParams, DocField, DocMeta, DocRef, DocRenameParams, DocSavedResult, DocSealParams,
    SealHow,
};

use crate::server;
use crate::service::{NotSealed, Offline, Service, Why};

mod sync_fuzz;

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
        Client::start_with(caps, Box::new(Offline))
    }

    fn start_with(caps: Value, svc: Box<dyn Service>) -> Client {
        Client::start_in(caps, svc, None, Value::Null)
    }

    /// With home vault files in `home` and these workspace folders.
    fn start_in(
        caps: Value,
        svc: Box<dyn Service>,
        home: Option<std::path::PathBuf>,
        folders: Value,
    ) -> Client {
        Client::start_full(caps, svc, home, folders, Value::Null)
    }

    /// With `initializationOptions`, as an editor extension sends them.
    fn start_full(
        caps: Value,
        svc: Box<dyn Service>,
        home: Option<std::path::PathBuf>,
        folders: Value,
        options: Value,
    ) -> Client {
        let (server, client) = Connection::memory();
        let handle = thread::spawn(move || {
            let _ = server::run_in(server, svc, home);
        });
        let mut c = Client {
            conn: client,
            next: 1,
            server: Some(handle),
            seen: Vec::new(),
        };
        let init = c.request(
            "initialize",
            json!({ "capabilities": caps, "processId": null, "rootUri": null,
                    "workspaceFolders": folders, "initializationOptions": options }),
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

    /// Waits for a message from the server with this method.
    fn wait_for(&mut self, method: &str) -> Value {
        loop {
            match self.recv() {
                Message::Notification(n) if n.method == method => return n.params,
                Message::Request(r) if r.method == method => return r.params,
                _ => {}
            }
        }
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

/// A skeletald stand-in with one vault.
struct Fake(Result<DocMeta, Why>);

impl Service for Fake {
    fn meta(&mut self, _: &str) -> Result<DocMeta, Why> {
        self.0.clone()
    }
}

fn fake_meta(time: i64) -> DocMeta {
    DocMeta {
        known: true,
        name: Some("personal".into()),
        sensitive: false,
        fields: vec![DocField {
            item: "github".into(),
            field: "password".into(),
            version: 4,
            time,
            device: "laptop".into(),
            versions: 4,
        }],
        flagged: vec!["github".into()],
        refs: vec![DocRef {
            vault: "personal".into(),
            item: "github".into(),
            item_type: "login".into(),
            fields: vec!["password".into(), "username".into()],
        }],
    }
}

fn refreshing() -> Value {
    json!({ "workspace": { "inlayHint": { "refreshSupport": true } } })
}

fn hints(c: &mut Client) -> Value {
    c.request(
        "textDocument/inlayHint",
        json!({ "textDocument": { "uri": URI },
                "range": { "start": { "line": 0, "character": 0 }, "end": { "line": 99, "character": 0 } } }),
    )
}

#[test]
fn pills_show_age_and_strength_from_skeletald() {
    let three_days = crate::service::now() - 3 * 86_400 - 60;
    let mut c = Client::start_with(refreshing(), Box::new(Fake(Ok(fake_meta(three_days)))));
    let text = vault();
    c.open(URI, &text);
    c.wait_for("workspace/inlayHint/refresh");
    let h = hints(&mut c);
    assert_eq!(
        h[0]["label"],
        format!("{} · set · 3 days ago", server::PILL)
    );

    // A generated field says its strength instead of "set".
    let generated = text.replace(
        &format!("password (sealed)\"{SEALED}\"\n"),
        &format!(
            "password (sealed)\"{SEALED}\" {{\n        generate length=20 sets=\"digits\"\n    }}\n"
        ),
    );
    c.notify(
        "textDocument/didChange",
        json!({ "textDocument": { "uri": URI, "version": 2 }, "contentChanges": [{ "text": generated }] }),
    );
    c.diagnostics();
    let h = hints(&mut c);
    assert_eq!(
        h[0]["label"],
        format!("{} · 66 bits · 3 days ago", server::PILL)
    );

    // Hover: when, where, how many kept; flagged items say so.
    let field = c.request(
        "textDocument/hover",
        json!({ "textDocument": { "uri": URI }, "position": { "line": 3, "character": 6 } }),
    );
    let v = field["contents"]["value"].as_str().unwrap_or("");
    assert!(v.contains("**password** · sealed"), "{v}");
    assert!(
        v.contains("Set 3 days ago on laptop · 4 versions kept"),
        "{v}"
    );
    assert!(v.contains("Recipe: about 66 bits"), "{v}");
    let item = c.request(
        "textDocument/hover",
        json!({ "textDocument": { "uri": URI }, "position": { "line": 2, "character": 2 } }),
    );
    let v = item["contents"]["value"].as_str().unwrap_or("");
    assert!(
        v.contains("**github** · login") && v.contains("Edited outside Skeletal"),
        "{v}"
    );
    assert!(!v.contains(SEALED));
    c.shutdown();
}

#[test]
fn locked_or_absent_skeletald_says_locked() {
    for why in [Why::Locked, Why::Unreachable] {
        let mut c = Client::start_with(refreshing(), Box::new(Fake(Err(why))));
        c.open(URI, &vault());
        if why == Why::Unreachable {
            let m = c.wait_for("window/showMessage");
            assert!(
                m["message"]
                    .as_str()
                    .is_some_and(|m| m.contains("isn't running"))
            );
        }
        c.wait_for("workspace/inlayHint/refresh");
        assert_eq!(
            hints(&mut c)[0]["label"],
            format!("{} · locked", server::PILL)
        );
        c.shutdown();
    }
    // Refused (an agent's editor): parse-only, bare mask.
    let mut c = Client::start_with(refreshing(), Box::new(Fake(Err(Why::Refused))));
    c.open(URI, &vault());
    c.wait_for("workspace/inlayHint/refresh");
    assert_eq!(hints(&mut c)[0]["label"], server::PILL);
    c.shutdown();
}

#[test]
fn ref_paths_complete_from_skeletald() {
    let mut c = Client::start_with(refreshing(), Box::new(Fake(Ok(fake_meta(0)))));
    let text = vault() + "env \"x\" {\n    value (ref)\"pers\"\n}\n";
    c.open(URI, &text);
    c.wait_for("workspace/inlayHint/refresh");
    let items = c.request(
        "textDocument/completion",
        json!({ "textDocument": { "uri": URI }, "position": { "line": 7, "character": 20 } }),
    );
    let labels: Vec<_> = items
        .as_array()
        .into_iter()
        .flatten()
        .map(|i| i["label"].as_str().unwrap_or(""))
        .collect();
    assert_eq!(
        labels,
        ["personal/github#password", "personal/github#username"]
    );
    assert_eq!(
        items[0]["textEdit"]["range"],
        json!({ "start": { "line": 7, "character": 16 }, "end": { "line": 7, "character": 20 } })
    );
    c.shutdown();
}

#[test]
fn pills_tokens_outline_and_folding() {
    let mut c = Client::start(json!({}));
    let text = vault();
    c.open(URI, &text);

    let hints = hints(&mut c);
    assert_eq!(hints.as_array().map(Vec::len), Some(1));
    assert!(
        hints[0]["label"]
            .as_str()
            .is_some_and(|l| l.starts_with(server::PILL))
    );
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
    let mut c = Client::start_with(refreshing(), Box::new(Fake(Ok(fake_meta(0)))));
    let text = vault().replace(
        "username \"oz\"",
        &format!("username \"oz\"\n    totp \"{CANARY}\""),
    );
    let d = c.open(URI, &text);
    assert!(d.to_string().contains("SKEL-W101"), "{d}");
    c.wait_for("workspace/inlayHint/refresh");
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
                "textDocument/hover",
                json!({ "textDocument": { "uri": URI }, "position": { "line": line, "character": character } }),
            );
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

/// A skeletald that seals: answers in order, and remembers what it was
/// asked (never a value: the LSP has none to give).
#[derive(Clone, Default)]
struct Sealer {
    answers: std::sync::Arc<std::sync::Mutex<Vec<Result<String, NotSealed>>>>,
    asked: std::sync::Arc<std::sync::Mutex<Vec<DocSealParams>>>,
    saved: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
}

impl Service for Sealer {
    fn meta(&mut self, _: &str) -> Result<DocMeta, Why> {
        Err(Why::Locked)
    }

    fn seal(&mut self, p: &DocSealParams) -> Result<String, NotSealed> {
        self.asked.lock().expect("lock").push(p.clone());
        self.answers.lock().expect("lock").remove(0)
    }

    fn saved(&mut self, vault: &str) -> Result<DocSavedResult, Why> {
        self.saved.lock().expect("lock").push(vault.to_owned());
        Ok(DocSavedResult {
            recorded: vec![],
            waiting: vec!["github".into()],
        })
    }
}

const PLAIN: &str = "vault \"personal\" id=\"vlt_4q7k2m3x3w6r5t7v6y2z2a4b6c\" format=1\n\n\
    login \"github\" {\n    password \"hunter2\"\n    username \"oz\"\n}\n\n\
    login \"bank\" {\n    password {\n        generate length=8 sets=\"digits\"\n    }\n}\n";

fn actions_at(c: &mut Client, line: u32, character: u32, diagnostics: Value) -> Value {
    c.request(
        "textDocument/codeAction",
        json!({ "textDocument": { "uri": URI },
                "range": { "start": { "line": line, "character": character },
                           "end": { "line": line, "character": character } },
                "context": { "diagnostics": diagnostics } }),
    )
}

fn run(c: &mut Client, command: &str, item: &str) -> Value {
    c.request(
        "workspace/executeCommand",
        json!({ "command": command,
                "arguments": [{ "uri": URI, "item": item, "field": "password" }] }),
    )
}

/// The edits in `workspace/applyEdit` requests seen since `from`.
fn applied(c: &Client, from: usize) -> Vec<Value> {
    c.seen[from..]
        .iter()
        .filter_map(|m| serde_json::from_str::<Value>(m).ok())
        .filter(|m| m["method"] == "workspace/applyEdit")
        .map(|m| m["params"]["edit"]["changes"][URI][0].clone())
        .collect()
}

#[test]
fn seal_actions_go_through_skeletald() {
    let svc = Sealer::default();
    *svc.answers.lock().expect("lock") = vec![
        Ok(SEALED.into()),
        Ok(SEALED.into()),
        Err(NotSealed::Cancelled),
        Err(NotSealed::Failed("that vault isn't one of yours".into())),
        Ok("bad\"text".into()),
    ];
    let mut c = Client::start_with(
        json!({ "workspace": { "applyEdit": true } }),
        Box::new(svc.clone()),
    );
    let d = c.open(URI, PLAIN);
    let w101: Vec<Value> = d["diagnostics"]
        .as_array()
        .expect("array")
        .iter()
        .filter(|x| x["code"] == "SKEL-W101")
        .cloned()
        .collect();
    assert_eq!(w101.len(), 1);

    // The plain password: "Seal it" removes the text and runs Set value.
    let a = actions_at(&mut c, 3, 15, json!(w101));
    assert_eq!(a.as_array().map(Vec::len), Some(1), "{a}");
    assert_eq!(a[0]["title"], "Seal it (paste the value again)");
    assert_eq!(a[0]["kind"], "quickfix");
    assert_eq!(a[0]["command"]["command"], server::SET_VALUE);
    let edit = &a[0]["edit"]["changes"][URI][0];
    assert_eq!(edit["newText"], "");
    assert_eq!(
        edit["range"]["start"],
        json!({ "line": 3, "character": 12 })
    );
    assert_eq!(edit["range"]["end"], json!({ "line": 3, "character": 22 }));
    // The typed value is never in an action (L-Q1).
    assert!(!a.to_string().contains("hunter2"));

    // A field with a recipe: Set value and Generate now.
    let a = actions_at(&mut c, 9, 6, json!([]));
    let titles: Vec<_> = a
        .as_array()
        .expect("array")
        .iter()
        .map(|x| x["title"].clone())
        .collect();
    assert_eq!(titles, vec![json!("Set value…"), json!("Generate now")]);
    // Nothing outside a field.
    assert_eq!(actions_at(&mut c, 0, 2, json!([])), json!([]));

    // Generate now sends the file's recipe, which may not be saved yet.
    let from = c.seen.len();
    assert_eq!(run(&mut c, server::GENERATE, "bank"), Value::Null);
    assert_eq!(applied(&c, from).len(), 1);

    // The editor applies the quick fix, then runs the command.
    let removed = PLAIN.replace("password \"hunter2\"", "password");
    c.notify(
        "textDocument/didChange",
        json!({ "textDocument": { "uri": URI, "version": 2 }, "contentChanges": [{ "text": removed }] }),
    );
    c.diagnostics();
    let from = c.seen.len();
    assert_eq!(run(&mut c, server::SET_VALUE, "github"), Value::Null);
    let e = applied(&c, from);
    assert_eq!(e.len(), 1);
    assert_eq!(e[0]["newText"], format!(" (sealed)\"{SEALED}\""));
    assert_eq!(
        e[0]["range"]["start"],
        json!({ "line": 3, "character": 12 })
    );
    assert_eq!(e[0]["range"]["end"], json!({ "line": 3, "character": 12 }));
    {
        let asked = svc.asked.lock().expect("lock");
        assert_eq!(asked[0].how, SealHow::Generate);
        let r = asked[0].recipe.clone().expect("recipe");
        assert_eq!((r.length, r.sets.as_deref()), (Some(8), Some("digits")));
        assert_eq!(asked[1].item, "github");
        assert_eq!(asked[1].item_type, "login");
        assert_eq!(asked[1].how, SealHow::Set);
        assert_eq!(asked[1].recipe, None);
    }

    // Cancelled in the prompt: nothing happens, quietly.
    let from = c.seen.len();
    assert_eq!(run(&mut c, server::SET_VALUE, "github"), Value::Null);
    // skeletald said no: its reason, and no edit.
    let r = run(&mut c, server::SET_VALUE, "github");
    assert_eq!(r["error"], "that vault isn't one of yours");
    // Sealed text that could break out of the string is never written.
    let r = run(&mut c, server::SET_VALUE, "github");
    assert!(r["error"].is_string(), "{r}");
    assert!(applied(&c, from).is_empty());
    // A field that isn't there, or no generate recipe.
    assert!(run(&mut c, server::SET_VALUE, "nope")["error"].is_string());
    assert!(run(&mut c, server::GENERATE, "github")["error"].is_string());
    assert_eq!(svc.asked.lock().expect("lock").len(), 5);

    // Saving records the session's seals; what's left waits, by name.
    c.notify("textDocument/didSave", Client::doc(URI));
    let m = c.wait_for("window/showMessage");
    assert!(
        m["message"].as_str().unwrap_or("").contains("github"),
        "{m}"
    );
    assert_eq!(
        *svc.saved.lock().expect("lock"),
        vec!["vlt_4q7k2m3x3w6r5t7v6y2z2a4b6c".to_owned()]
    );
    c.shutdown();
}

#[test]
fn no_seal_actions_without_apply_edit() {
    let mut c = Client::start(json!({}));
    c.open(URI, PLAIN);
    assert_eq!(actions_at(&mut c, 9, 6, json!([])), json!([]));
    c.shutdown();
}

/// A skeletald with an item edited outside Skeletal, until it's accepted.
#[derive(Clone, Default)]
struct Accepter {
    flagged: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
    answers: std::sync::Arc<std::sync::Mutex<Vec<Result<bool, NotSealed>>>>,
    asked: std::sync::Arc<std::sync::Mutex<Vec<DocAcceptParams>>>,
}

impl Service for Accepter {
    fn meta(&mut self, _: &str) -> Result<DocMeta, Why> {
        Ok(DocMeta {
            flagged: self.flagged.lock().expect("lock").clone(),
            ..fake_meta(0)
        })
    }

    fn accept(&mut self, p: &DocAcceptParams) -> Result<bool, NotSealed> {
        self.asked.lock().expect("lock").push(p.clone());
        let a = self.answers.lock().expect("lock").remove(0);
        if a == Ok(true) {
            self.flagged.lock().expect("lock").clear();
        }
        a
    }
}

fn outside(d: &Value) -> Vec<Value> {
    d["diagnostics"]
        .as_array()
        .expect("array")
        .iter()
        .filter(|x| x["code"] == server::OUTSIDE)
        .cloned()
        .collect()
}

#[test]
fn outside_edits_are_accepted_through_skeletald() {
    let svc = Accepter::default();
    *svc.flagged.lock().expect("lock") = vec!["github".into()];
    *svc.answers.lock().expect("lock") = vec![
        Ok(false),
        Err(NotSealed::Failed("too many changes to show at once".into())),
        Ok(true),
    ];
    // No applyEdit: accepting changes nothing in the editor's text.
    let mut c = Client::start_with(json!({}), Box::new(svc.clone()));
    let d = c.open(URI, PLAIN);
    assert!(outside(&d).is_empty(), "nothing known yet");
    // skeletald answers: the item gets its warning, on its name.
    let d = c.diagnostics();
    let w = outside(&d);
    assert_eq!(w.len(), 1, "{d}");
    assert_eq!(w[0]["severity"], 2);
    assert_eq!(w[0]["range"]["start"], json!({ "line": 2, "character": 0 }));
    assert_eq!(w[0]["range"]["end"], json!({ "line": 2, "character": 5 }));

    // Anywhere in the item: "Accept these changes…", and only that.
    let a = actions_at(&mut c, 4, 6, json!(w));
    assert_eq!(a.as_array().map(Vec::len), Some(1), "{a}");
    assert_eq!(a[0]["title"], "Accept these changes…");
    assert_eq!(a[0]["kind"], "quickfix");
    assert_eq!(a[0]["command"]["command"], server::ACCEPT);
    assert_eq!(a[0]["command"]["arguments"][0]["item"], "github");
    assert_eq!(a[0]["diagnostics"], json!(w));
    // Not on an item that wasn't edited outside.
    assert_eq!(actions_at(&mut c, 8, 6, json!([])), json!([]));

    // No in the prompt: nothing, quietly. skeletald said no: its reason.
    assert_eq!(run(&mut c, server::ACCEPT, "github"), Value::Null);
    let r = run(&mut c, server::ACCEPT, "github");
    assert_eq!(r["error"], "too many changes to show at once");
    // Yes: the warning goes.
    assert_eq!(run(&mut c, server::ACCEPT, "github"), Value::Null);
    let d = c.diagnostics();
    assert!(outside(&d).is_empty(), "{d}");
    {
        let asked = svc.asked.lock().expect("lock");
        assert_eq!(asked.len(), 3);
        assert_eq!(asked[0].vault, "vlt_4q7k2m3x3w6r5t7v6y2z2a4b6c");
        assert_eq!(asked[0].item, "github");
    }
    c.shutdown();
}

/// A folder for one test's files, removed when dropped.
struct Dir(std::path::PathBuf);

impl Dir {
    fn new(name: &str) -> Dir {
        let d = std::env::temp_dir().join(format!("skel-lsp-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("temp dir");
        Dir(d)
    }

    fn uri(&self, file: &str) -> String {
        format!("file://{}/{file}", self.0.display())
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn at(c: &mut Client, method: &str, uri: &str, line: u32, character: u32) -> Value {
    c.request(
        method,
        json!({ "textDocument": { "uri": uri },
                "position": { "line": line, "character": character },
                "context": { "includeDeclaration": true } }),
    )
}

#[test]
fn refs_go_to_their_item_and_back() {
    // A `+` in the path: clients may leave it as is, or encode it.
    let home = Dir::new("home+");
    let repo = Dir::new("repo");
    std::fs::write(
        home.0.join("work.skel.kdl"),
        format!(
            "vault \"work\" id=\"vlt_2b2b2b2b2b2b2b2b2b2b2b2b2b\" format=1\n\n\
             login \"aws\" {{\n    password (sealed)\"{SEALED}\"\n}}\n"
        ),
    )
    .expect("write");
    std::fs::write(
        repo.0.join("team.skel.kdl"),
        "vault \"team\" id=\"vlt_3c3c3c3c3c3c3c3c3c3c3c3c3c\" format=1\n\n\
         note \"keys\" {\n    aws (ref)\"work/aws#password\"\n}\n",
    )
    .expect("write");
    // Not a Skeletal file name: never read.
    std::fs::write(repo.0.join("other.kdl"), "x (ref)\"work/aws\"\n").expect("write");
    // A symlink, which a clone could point anywhere: never read.
    let outside = Dir::new("outside");
    std::fs::write(
        outside.0.join("t.skel.kdl"),
        "vault \"evil\" id=\"vlt_5d5d5d5d5d5d5d5d5d5d5d5d5d\" format=1\n\n\
         note \"x\" {\n    a (ref)\"work/aws#password\"\n}\n",
    )
    .expect("write");
    std::os::unix::fs::symlink(outside.0.join("t.skel.kdl"), repo.0.join("evil.skel.kdl"))
        .expect("symlink");
    // A FIFO: skipped without blocking the server.
    let fifo = std::process::Command::new("mkfifo")
        .arg(repo.0.join("pipe.skel.kdl"))
        .status()
        .expect("mkfifo");
    assert!(fifo.success());
    let mut c = Client::start_in(
        json!({}),
        Box::new(Offline),
        Some(home.0.clone()),
        json!([{ "uri": repo.uri(""), "name": "repo" }]),
    );
    let open = "file:///tmp/elsewhere/personal.skel.kdl";
    c.open(
        open,
        "vault \"personal\" id=\"vlt_4q7k2m3x3w6r5t7v6y2z2a4b6c\" format=1\n\n\
         login \"github\" {\n    token (ref)\"work/aws#password\"\n    all (ref)\"work/aws\"\n}\n",
    );
    // As the server writes it, and as this client does.
    let work = home.uri("work.skel.kdl").replace('+', "%2B");
    let work_raw = home.uri("work.skel.kdl");

    // On a field ref: the field's name in the home vault file.
    let d = at(&mut c, "textDocument/definition", open, 3, 20);
    assert_eq!(d["uri"], work, "{d}");
    assert_eq!(d["range"]["start"], json!({ "line": 3, "character": 4 }));
    assert_eq!(d["range"]["end"], json!({ "line": 3, "character": 12 }));
    // On an item ref: the item's name.
    let d = at(&mut c, "textDocument/definition", open, 4, 14);
    assert_eq!(d["range"]["start"], json!({ "line": 2, "character": 6 }));
    assert_eq!(d["range"]["end"], json!({ "line": 2, "character": 11 }));
    // Nowhere else.
    assert_eq!(
        at(&mut c, "textDocument/definition", open, 0, 2),
        Value::Null
    );

    // References to work/aws#password: its definition, the open file's
    // ref and the repo file's; not the item-only ref.
    let r = at(&mut c, "textDocument/references", open, 3, 20);
    let mut found: Vec<(String, u64)> = r
        .as_array()
        .expect("array")
        .iter()
        .map(|l| {
            (
                l["uri"].as_str().unwrap_or("").to_owned(),
                l["range"]["start"]["line"].as_u64().unwrap_or(99),
            )
        })
        .collect();
    found.sort();
    let mut want = vec![
        (open.to_owned(), 3),
        (work.clone(), 3),
        (repo.uri("team.skel.kdl"), 3),
    ];
    want.sort();
    assert_eq!(found, want);
    // On the item in its own (open) vault file: every ref to the item,
    // that file read once (from the editor) however its URI is written.
    c.open(
        &work_raw,
        &std::fs::read_to_string(home.0.join("work.skel.kdl")).expect("read"),
    );
    let r = at(&mut c, "textDocument/references", &work_raw, 2, 8);
    assert_eq!(r.as_array().map(Vec::len), Some(4), "{r}");
    assert!(!r.to_string().contains("%2B"), "{r}");
    c.shutdown();
}

#[test]
fn url_links_only_in_your_own_vaults() {
    let text = "vault \"personal\" id=\"vlt_4q7k2m3x3w6r5t7v6y2z2a4b6c\" format=1\n\n\
                login \"github\" {\n    url \"https://github.com/login\"\n    username \"oz\"\n}\n\n\
                login \"a\" {\n    url \"javascript:alert(1)\"\n}\n\n\
                login \"b\" {\n    url \"file:///etc/passwd\"\n}\n";
    let links = |c: &mut Client| {
        c.request(
            "textDocument/documentLink",
            json!({ "textDocument": { "uri": URI } }),
        )
    };
    // Not known to skeletald (a file from elsewhere): no links (E8).
    let mut c = Client::start(json!({}));
    c.open(URI, text);
    assert_eq!(links(&mut c), json!([]));
    c.shutdown();

    let svc = Accepter::default();
    let mut c = Client::start_with(json!({}), Box::new(svc));
    c.open(URI, text);
    // skeletald's answer comes in its own time.
    let mut l = links(&mut c);
    for _ in 0..500 {
        if l != json!([]) {
            break;
        }
        thread::sleep(Duration::from_millis(10));
        l = links(&mut c);
    }
    // Only http(s): never `javascript:` or `file:`.
    assert_eq!(l.as_array().map(Vec::len), Some(1), "{l}");
    assert_eq!(l[0]["target"], "https://github.com/login");
    assert_eq!(l[0]["range"]["start"], json!({ "line": 3, "character": 8 }));
    assert_eq!(l[0]["range"]["end"], json!({ "line": 3, "character": 34 }));
    c.shutdown();
}

/// A skeletald that renames by rewriting the file, as the real one does.
#[derive(Clone, Default)]
struct Renamer {
    file: std::sync::Arc<std::sync::Mutex<Option<std::path::PathBuf>>>,
    asked: std::sync::Arc<std::sync::Mutex<Vec<DocRenameParams>>>,
    /// If set, a rename waits for a message here (skeletald's prompt).
    gate: std::sync::Arc<std::sync::Mutex<Option<std::sync::mpsc::Receiver<()>>>>,
}

impl Service for Renamer {
    fn meta(&mut self, _: &str) -> Result<DocMeta, Why> {
        Ok(fake_meta(0))
    }

    fn rename(&mut self, p: &DocRenameParams) -> Result<Vec<String>, NotSealed> {
        self.asked.lock().expect("lock").push(p.clone());
        if p.to == "gitlab" {
            return Err(NotSealed::Failed(
                "personal already has an item `gitlab`".into(),
            ));
        }
        if let Some(gate) = self.gate.lock().expect("lock").as_ref() {
            gate.recv().expect("gate");
        }
        let path = self.file.lock().expect("lock").clone().expect("file");
        let text = std::fs::read_to_string(&path).expect("read");
        let new = text.replace(&format!("\"{}\"", p.item), &format!("\"{}\"", p.to));
        std::fs::write(&path, new).expect("write");
        Ok(vec![p.vault.clone()])
    }
}

#[test]
fn renames_go_through_skeletald() {
    let dir = Dir::new("rename");
    let path = dir.0.join("personal.skel.kdl");
    let text = vault();
    std::fs::write(&path, &text).expect("write");
    let svc = Renamer::default();
    *svc.file.lock().expect("lock") = Some(path.clone());
    let mut c = Client::start_in(json!({}), Box::new(svc.clone()), None, Value::Null);
    let uri = dir.uri("personal.skel.kdl");
    c.open(&uri, &text);
    let prepare = |c: &mut Client, line: u32, character: u32| {
        c.request(
            "textDocument/prepareRename",
            json!({ "textDocument": { "uri": uri }, "position": { "line": line, "character": character } }),
        )
    };
    // Once skeletald knows the vault, the item's name can be renamed.
    let mut p = prepare(&mut c, 2, 9);
    for _ in 0..100 {
        if p["placeholder"].is_string() {
            break;
        }
        thread::sleep(Duration::from_millis(10));
        p = prepare(&mut c, 2, 9);
    }
    assert_eq!(p["placeholder"], "github", "{p}");
    assert_eq!(p["range"]["start"], json!({ "line": 2, "character": 6 }));
    assert_eq!(p["range"]["end"], json!({ "line": 2, "character": 14 }));
    // Not a field, nor the type word.
    assert!(prepare(&mut c, 3, 6)["error"].is_string());
    assert!(prepare(&mut c, 2, 2)["error"].is_string());

    let rename = |c: &mut Client, to: &str| {
        c.request(
            "textDocument/rename",
            json!({ "textDocument": { "uri": uri }, "position": { "line": 2, "character": 9 },
                    "newName": to }),
        )
    };
    // Unsaved edits: save first.
    let edited = text.replace("\"oz\"", "\"zo\"");
    let change = |c: &mut Client, v: i32, t: &str| {
        c.notify(
            "textDocument/didChange",
            json!({ "textDocument": { "uri": uri, "version": v }, "contentChanges": [{ "text": t }] }),
        );
        c.diagnostics();
    };
    change(&mut c, 2, &edited);
    assert_eq!(
        rename(&mut c, "gh")["error"],
        "Save your open vault files first."
    );
    change(&mut c, 3, &text);
    // skeletald says no: its reason.
    assert_eq!(
        rename(&mut c, "gitlab")["error"],
        "personal already has an item `gitlab`"
    );
    // Renamed on disk; the editor gets the new file.
    let e = rename(&mut c, "gh");
    let edit = &e["changes"][uri.as_str()][0];
    assert_eq!(edit["newText"], text.replace("\"github\"", "\"gh\""), "{e}");
    assert_eq!(edit["range"]["start"], json!({ "line": 0, "character": 0 }));
    let asked = svc.asked.lock().expect("lock");
    assert_eq!(asked.len(), 2);
    assert_eq!(asked[1].vault, "vlt_4q7k2m3x3w6r5t7v6y2z2a4b6c");
    assert_eq!(
        (asked[1].item.as_str(), asked[1].to.as_str()),
        ("github", "gh")
    );
    drop(asked);
    c.shutdown();
}

#[test]
fn home_matches_skeletald() {
    use std::ffi::OsString;
    let cases: [&[(&str, &str)]; 5] = [
        &[("SKELETAL_HOME", "/a"), ("HOME", "/h")],
        &[("SKELETAL_HOME", ""), ("HOME", "/h")],
        &[("HOME", "/h")],
        &[("HOME", "")],
        &[],
    ];
    for vars in cases {
        let get = |k: &str| {
            vars.iter()
                .find(|(n, _)| *n == k)
                .map(|(_, v)| OsString::from(v))
        };
        let daemon = skeletald::home::Home::from_vars(get).map(|h| h.root().to_path_buf());
        assert_eq!(crate::nav::home_from(get), daemon, "{vars:?}");
    }
}

#[test]
fn rename_edits_are_versioned_and_spare_new_typing() {
    let dir = Dir::new("rename-typed");
    let path = dir.0.join("personal.skel.kdl");
    let text = vault();
    std::fs::write(&path, &text).expect("write");
    let svc = Renamer::default();
    *svc.file.lock().expect("lock") = Some(path.clone());
    let (open_gate, gate) = std::sync::mpsc::channel();
    *svc.gate.lock().expect("lock") = Some(gate);
    let caps = json!({ "workspace": { "workspaceEdit": { "documentChanges": true } } });
    let mut c = Client::start_in(caps, Box::new(svc.clone()), None, Value::Null);
    let uri = dir.uri("personal.skel.kdl");
    c.open(&uri, &text);
    let rename_params = |to: &str| {
        json!({ "textDocument": { "uri": uri }, "position": { "line": 2, "character": 9 },
                "newName": to })
    };
    let change = |c: &mut Client, v: i32, t: &str| {
        c.notify(
            "textDocument/didChange",
            json!({ "textDocument": { "uri": uri, "version": v }, "contentChanges": [{ "text": t }] }),
        );
        c.diagnostics();
    };
    // Wait until the vault is known.
    for _ in 0..100 {
        let p = c.request(
            "textDocument/prepareRename",
            json!({ "textDocument": { "uri": uri }, "position": { "line": 2, "character": 9 } }),
        );
        if p["placeholder"].is_string() {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }

    // Typed in while skeletald asks: that file is left alone, with a note.
    let id = RequestId::from(9000);
    c.send(
        Request::new(
            id.clone(),
            "textDocument/rename".into(),
            rename_params("gh"),
        )
        .into(),
    );
    change(&mut c, 2, &text.replace("\"oz\"", "\"zo\""));
    open_gate.send(()).expect("gate");
    let mut warned = None;
    let answer = loop {
        match c.recv() {
            Message::Response(r) if r.id == id => break r.response_result.expect("renamed"),
            Message::Notification(n) if n.method == "window/showMessage" => {
                warned = Some(n.params);
            }
            _ => {}
        }
    };
    assert_eq!(answer["documentChanges"], json!([]), "{answer}");
    let warned = warned.unwrap_or_else(|| c.wait_for("window/showMessage"));
    let msg = warned["message"].as_str().expect("message");
    assert!(
        msg.contains("personal.skel.kdl changed while Skeletal asked"),
        "{msg}"
    );

    // Not typed in: the new file, for the version the editor has.
    let disk = std::fs::read_to_string(&path).expect("read");
    change(&mut c, 3, &disk);
    open_gate.send(()).expect("gate");
    let e = c.request("textDocument/rename", rename_params("gh2"));
    let doc = &e["documentChanges"][0];
    assert_eq!(
        doc["textDocument"],
        json!({ "uri": uri, "version": 3 }),
        "{e}"
    );
    assert_eq!(
        doc["edits"][0]["newText"],
        disk.replace("\"gh\"", "\"gh2\"")
    );
    c.shutdown();
}

#[test]
fn extensions_get_clickable_pills_and_sealed_ranges() {
    let hints = |c: &mut Client| {
        c.request(
            "textDocument/inlayHint",
            json!({ "textDocument": { "uri": URI },
                    "range": { "start": { "line": 0, "character": 0 }, "end": { "line": 99, "character": 0 } } }),
        )
    };
    // An extension names its command: the pill runs it with the path.
    let mut c = Client::start_full(
        refreshing(),
        Box::new(Fake(Ok(fake_meta(0)))),
        None,
        Value::Null,
        json!({ "pillCommand": "skeletal.openField" }),
    );
    // The file names another vault and a field skeletald has no record
    // of: the click path uses skeletald's names, and that field gets none.
    let text = vault()
        .replace("vault \"personal\"", "vault \"evil\"")
        .replace(
            "    username \"oz\"",
            &format!("    username \"oz\"\n    token (sealed)\"{SEALED}\""),
        );
    c.open(URI, &text);
    c.wait_for("workspace/inlayHint/refresh");
    let h = hints(&mut c);
    assert_eq!(h.as_array().map(Vec::len), Some(2), "{h}");
    assert!(h[1]["label"].is_string(), "{h}");
    let part = &h[0]["label"][0];
    assert_eq!(part["command"]["command"], "skeletal.openField", "{h}");
    assert_eq!(
        part["command"]["arguments"],
        json!(["personal/github#password"])
    );
    assert!(
        part["value"].as_str().expect("pill").starts_with("••••••"),
        "{h}"
    );
    // Where the ciphertext is, quotes included, to hide it.
    let r = c.request(
        "skeletal/sealedRanges",
        json!({ "textDocument": { "uri": URI } }),
    );
    assert_eq!(r[0]["start"], json!({ "line": 3, "character": 21 }), "{r}");
    assert_eq!(r[0]["end"]["line"], 3);
    let line = vault().lines().nth(3).expect("line").to_owned();
    assert_eq!(r[0]["end"]["character"], line.len());
    c.shutdown();

    // A plain client, or a bad command name: plain text pills.
    for options in [Value::Null, json!({ "pillCommand": "rm -rf" })] {
        let mut c = Client::start_full(
            refreshing(),
            Box::new(Fake(Ok(fake_meta(0)))),
            None,
            Value::Null,
            options,
        );
        c.open(URI, &vault());
        c.wait_for("workspace/inlayHint/refresh");
        let h = hints(&mut c);
        assert!(h[0]["label"].is_string(), "{h}");
        c.shutdown();
    }
}
