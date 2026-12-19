//! The protocol loop: one thread, every request answered from the open
//! documents. Nothing here logs, stores or forwards document text (E5).

use std::collections::HashMap;
use std::time::{Duration, Instant};

use crossbeam_channel::{Receiver, Sender, select};
use skel_core::format::{SkelFile, Value, VaultFile};
use skel_core::generate::entropy_bits;
use skel_proto::methods::DocMeta;

use lsp_server::{Connection, ErrorCode, Message, Notification, Request, RequestId, Response};
use lsp_types::notification::{
    DidChangeTextDocument, DidCloseTextDocument, DidOpenTextDocument, DidSaveTextDocument,
    Notification as _, PublishDiagnostics, ShowMessage,
};
use lsp_types::request::{
    Completion, DocumentSymbolRequest, FoldingRangeRequest, Formatting, HoverRequest,
    InlayHintRefreshRequest, InlayHintRequest, Request as _, SemanticTokensFullRequest,
};
use lsp_types::{
    CompletionItem, CompletionItemKind, CompletionOptions, CompletionParams, CompletionResponse,
    CompletionTextEdit, Diagnostic, DiagnosticSeverity, DidChangeTextDocumentParams,
    DidCloseTextDocumentParams, DidOpenTextDocumentParams, DocumentFormattingParams,
    DocumentSymbol, DocumentSymbolParams, DocumentSymbolResponse, FoldingRange, FoldingRangeKind,
    FoldingRangeParams, FoldingRangeProviderCapability, Hover, HoverContents, HoverParams,
    HoverProviderCapability, InitializeParams, InlayHint, InlayHintLabel, InlayHintParams,
    MarkupContent, MarkupKind, MessageType, NumberOrString, OneOf, PositionEncodingKind,
    PublishDiagnosticsParams, SaveOptions, SemanticToken, SemanticTokenType, SemanticTokens,
    SemanticTokensFullOptions, SemanticTokensLegend, SemanticTokensOptions, SemanticTokensParams,
    SemanticTokensResult, SemanticTokensServerCapabilities, ServerCapabilities, ServerInfo,
    ShowMessageParams, SymbolKind, TextDocumentSyncCapability, TextDocumentSyncKind,
    TextDocumentSyncOptions, TextDocumentSyncSaveOptions, TextEdit, Uri,
};
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::analysis::{Analysis, Claim, Mode, Outline, Severity};
use crate::complete;
use crate::lines::{Encoding, LineIndex};
use crate::service::{self, Answer, Service, Why};

/// The semantic token type for sealed values: editors dim it; the Skeletal
/// extensions hide it behind the pill.
pub const SEALED_TOKEN: &str = "sealedValue";

/// The mask at the start of every pill. Never the value's length (E6).
pub const PILL: &str = "••••••";

/// How long to wait before asking a locked or absent skeletald again.
const RETRY: Duration = Duration::from_secs(5);

/// What skeletald said about one vault.
#[derive(Debug)]
enum Meta {
    Asked,
    Ready(DocMeta),
    Missing(Why, Instant),
}

struct Doc {
    claim: Claim,
    text: String,
    version: i32,
    lines: LineIndex,
    analysis: Analysis,
    /// The text as opened, for the lockfile's "don't edit" error.
    opened: u64,
    /// The vault id, from the last time the file parsed.
    vault: Option<String>,
}

impl Doc {
    fn new(claim: Claim, text: String, version: i32) -> Doc {
        let opened = hash(&text);
        Doc {
            claim,
            lines: LineIndex::new(&text),
            analysis: Analysis::new(claim, &text, false),
            text,
            version,
            opened,
            vault: None,
        }
        .with_vault()
    }

    fn with_vault(mut self) -> Doc {
        self.note_vault();
        self
    }

    fn note_vault(&mut self) {
        if let Some(id) = &self.analysis.vault_id {
            self.vault = Some(id.clone());
        }
    }

    fn vault_file(&self) -> Option<&VaultFile> {
        match self.analysis.parsed.as_ref().map(|p| &p.file) {
            Some(SkelFile::Vault(v)) => Some(v),
            _ => None,
        }
    }

    fn reanalyse(&mut self) {
        self.lines = LineIndex::new(&self.text);
        let edited = hash(&self.text) != self.opened;
        self.analysis = Analysis::new(self.claim, &self.text, edited);
        self.note_vault();
    }
}

fn hash(s: &str) -> u64 {
    use std::hash::{BuildHasher, BuildHasherDefault, DefaultHasher};
    BuildHasherDefault::<DefaultHasher>::default().hash_one(s)
}

pub struct Server {
    conn: Connection,
    enc: Encoding,
    docs: HashMap<String, Doc>,
    asks: Sender<String>,
    answers: Receiver<Answer>,
    metas: HashMap<String, Meta>,
    /// The client can be told to ask for inlay hints again.
    refresh_hints: bool,
    told_unreachable: bool,
    next_id: i32,
}

/// Runs the server on a connection until the client shuts it down.
pub fn run(
    conn: Connection,
    svc: Box<dyn Service>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let (id, params) = conn.initialize_start()?;
    let params: InitializeParams = serde_json::from_value(params)?;
    let enc = negotiate(&params);
    let result = serde_json::json!({
        "capabilities": capabilities(enc),
        "serverInfo": ServerInfo {
            name: "skel-lsp".into(),
            version: Some(env!("CARGO_PKG_VERSION").into()),
        },
    });
    conn.initialize_finish(id, result)?;
    let refresh_hints = params
        .capabilities
        .workspace
        .as_ref()
        .and_then(|w| w.inlay_hint.as_ref())
        .and_then(|h| h.refresh_support)
        .unwrap_or(false);
    let (asks, answers) = service::spawn(svc);
    let mut server = Server {
        conn,
        enc,
        docs: HashMap::new(),
        asks,
        answers,
        metas: HashMap::new(),
        refresh_hints,
        told_unreachable: false,
        next_id: 1,
    };
    server.main_loop()
}

fn negotiate(params: &InitializeParams) -> Encoding {
    let offered = params
        .capabilities
        .general
        .as_ref()
        .and_then(|g| g.position_encodings.as_ref());
    if offered.is_some_and(|o| o.contains(&PositionEncodingKind::UTF8)) {
        Encoding::Utf8
    } else {
        Encoding::Utf16
    }
}

pub fn capabilities(enc: Encoding) -> ServerCapabilities {
    ServerCapabilities {
        position_encoding: Some(match enc {
            Encoding::Utf8 => PositionEncodingKind::UTF8,
            Encoding::Utf16 => PositionEncodingKind::UTF16,
        }),
        text_document_sync: Some(TextDocumentSyncCapability::Options(
            TextDocumentSyncOptions {
                open_close: Some(true),
                change: Some(TextDocumentSyncKind::INCREMENTAL),
                save: Some(TextDocumentSyncSaveOptions::SaveOptions(SaveOptions {
                    include_text: Some(false),
                })),
                ..Default::default()
            },
        )),
        document_formatting_provider: Some(OneOf::Left(true)),
        document_symbol_provider: Some(OneOf::Left(true)),
        folding_range_provider: Some(FoldingRangeProviderCapability::Simple(true)),
        inlay_hint_provider: Some(OneOf::Left(true)),
        hover_provider: Some(HoverProviderCapability::Simple(true)),
        completion_provider: Some(CompletionOptions {
            trigger_characters: Some(vec![" ".into(), "\"".into(), "/".into(), "#".into()]),
            ..Default::default()
        }),
        semantic_tokens_provider: Some(SemanticTokensServerCapabilities::SemanticTokensOptions(
            SemanticTokensOptions {
                legend: SemanticTokensLegend {
                    token_types: vec![SemanticTokenType::new(SEALED_TOKEN)],
                    token_modifiers: Vec::new(),
                },
                full: Some(SemanticTokensFullOptions::Bool(true)),
                range: None,
                ..Default::default()
            },
        )),
        ..Default::default()
    }
}

type Handled = Result<serde_json::Value, (ErrorCode, String)>;

impl Server {
    fn main_loop(&mut self) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        loop {
            let answers = self.answers.clone();
            select! {
                recv(self.conn.receiver) -> msg => {
                    let Ok(msg) = msg else { return Ok(()) };
                    match msg {
                        Message::Request(req) => {
                            if self.conn.handle_shutdown(&req)? {
                                return Ok(());
                            }
                            let id = req.id.clone();
                            let resp = match self.request(req) {
                                Ok(v) => Response::new_ok(id, v),
                                Err((code, msg)) => Response::new_err(id, code as i32, msg),
                            };
                            self.conn.sender.send(resp.into())?;
                        }
                        Message::Notification(n) => self.notification(n)?,
                        Message::Response(_) => {}
                    }
                }
                recv(answers) -> a => {
                    if let Ok(a) = a {
                        self.answer(a)?;
                    }
                }
            }
        }
    }

    /// Asks skeletald about the vault a file belongs to, unless it already
    /// knows, or asked recently. `again`: ask even if it knows (on save).
    fn want_meta(&mut self, uri: &Uri, again: bool) {
        let Some(vault) = self.doc(uri).and_then(|d| d.vault.clone()) else {
            return;
        };
        let ask = match self.metas.get(&vault) {
            None => true,
            Some(Meta::Asked) => false,
            Some(Meta::Ready(_)) => again,
            Some(Meta::Missing(_, at)) => again || at.elapsed() >= RETRY,
        };
        if ask && self.asks.send(vault.clone()).is_ok() {
            self.metas.insert(vault, Meta::Asked);
        }
    }

    fn answer(&mut self, a: Answer) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let meta = match a.meta {
            Ok(m) => Meta::Ready(m),
            Err(why) => {
                if why == Why::Unreachable && !self.told_unreachable {
                    self.told_unreachable = true;
                    let n = Notification::new(
                        ShowMessage::METHOD.to_owned(),
                        ShowMessageParams {
                            typ: MessageType::INFO,
                            message: "Skeletal isn't running. Files still check and format.".into(),
                        },
                    );
                    self.conn.sender.send(n.into())?;
                }
                Meta::Missing(why, Instant::now())
            }
        };
        self.metas.insert(a.vault, meta);
        if self.refresh_hints {
            let id = RequestId::from(format!("skel-{}", self.next_id));
            self.next_id += 1;
            let r = Request::new(id, InlayHintRefreshRequest::METHOD.to_owned(), ());
            self.conn.sender.send(r.into())?;
        }
        Ok(())
    }

    fn meta_of(&self, d: &Doc) -> Option<&Meta> {
        self.metas.get(d.vault.as_ref()?)
    }

    fn request(&mut self, req: Request) -> Handled {
        match req.method.as_str() {
            Formatting::METHOD => {
                let p: DocumentFormattingParams = params(req)?;
                to_json(self.format(&p.text_document.uri)?)
            }
            DocumentSymbolRequest::METHOD => {
                let p: DocumentSymbolParams = params(req)?;
                to_json(self.doc(&p.text_document.uri).map(|d| {
                    DocumentSymbolResponse::Nested(
                        d.analysis
                            .outline
                            .iter()
                            .map(|o| symbol(d, self.enc, o))
                            .collect(),
                    )
                }))
            }
            FoldingRangeRequest::METHOD => {
                let p: FoldingRangeParams = params(req)?;
                to_json(self.doc(&p.text_document.uri).map(|d| folding(d, self.enc)))
            }
            SemanticTokensFullRequest::METHOD => {
                let p: SemanticTokensParams = params(req)?;
                to_json(
                    self.doc(&p.text_document.uri)
                        .map(|d| SemanticTokensResult::Tokens(tokens(d, self.enc))),
                )
            }
            InlayHintRequest::METHOD => {
                let p: InlayHintParams = params(req)?;
                to_json(
                    self.doc(&p.text_document.uri)
                        .map(|d| pills(d, self.meta_of(d), self.enc, service::now())),
                )
            }
            Completion::METHOD => {
                let p: CompletionParams = params(req)?;
                let pos = p.text_document_position;
                to_json(self.doc(&pos.text_document.uri).map(|d| {
                    let at = d.lines.offset(&d.text, pos.position, self.enc);
                    let cx = complete::context(&d.text, at);
                    let items = match cx {
                        complete::Context::Ref { start } => {
                            refs(d, self.meta_of(d), self.enc, start, at)
                        }
                        _ => complete::items(d.analysis.kind, &cx),
                    };
                    CompletionResponse::Array(items)
                }))
            }
            HoverRequest::METHOD => {
                let p: HoverParams = params(req)?;
                let pos = p.text_document_position_params;
                to_json(self.doc(&pos.text_document.uri).and_then(|d| {
                    let at = d.lines.offset(&d.text, pos.position, self.enc);
                    hover(d, self.meta_of(d), at, service::now())
                }))
            }
            _ => Err((ErrorCode::MethodNotFound, "not supported".into())),
        }
    }

    fn notification(
        &mut self,
        n: Notification,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        match n.method.as_str() {
            DidOpenTextDocument::METHOD => {
                let Ok(p) = serde_json::from_value::<DidOpenTextDocumentParams>(n.params) else {
                    return Ok(());
                };
                let uri = p.text_document.uri;
                let Some(claim) = Claim::of_path(path_of(&uri)) else {
                    return Ok(());
                };
                let doc = Doc::new(claim, p.text_document.text, p.text_document.version);
                self.docs.insert(uri.as_str().to_owned(), doc);
                self.publish(&uri)?;
                self.want_meta(&uri, false);
            }
            DidChangeTextDocument::METHOD => {
                let Ok(p) = serde_json::from_value::<DidChangeTextDocumentParams>(n.params) else {
                    return Ok(());
                };
                let uri = p.text_document.uri;
                let enc = self.enc;
                let Some(doc) = self.docs.get_mut(uri.as_str()) else {
                    return Ok(());
                };
                for change in p.content_changes {
                    match change.range {
                        Some(r) => {
                            let lines = LineIndex::new(&doc.text);
                            let a = lines.offset(&doc.text, r.start, enc);
                            let b = lines.offset(&doc.text, r.end, enc).max(a);
                            doc.text.replace_range(a..b, &change.text);
                        }
                        None => doc.text = change.text,
                    }
                }
                doc.version = p.text_document.version;
                doc.reanalyse();
                self.publish(&uri)?;
                self.want_meta(&uri, false);
            }
            DidSaveTextDocument::METHOD => {
                if let Ok(p) =
                    serde_json::from_value::<lsp_types::DidSaveTextDocumentParams>(n.params)
                {
                    self.want_meta(&p.text_document.uri, true);
                }
            }
            DidCloseTextDocument::METHOD => {
                let Ok(p) = serde_json::from_value::<DidCloseTextDocumentParams>(n.params) else {
                    return Ok(());
                };
                if self.docs.remove(p.text_document.uri.as_str()).is_some() {
                    self.send_diagnostics(p.text_document.uri, Vec::new(), None)?;
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn doc(&self, uri: &Uri) -> Option<&Doc> {
        self.docs.get(uri.as_str())
    }

    fn publish(&self, uri: &Uri) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let Some(d) = self.doc(uri) else {
            return Ok(());
        };
        let diags = d
            .analysis
            .problems
            .iter()
            .map(|p| Diagnostic {
                range: d.lines.range(&d.text, p.start, p.end, self.enc),
                severity: Some(match p.severity {
                    Severity::Error => DiagnosticSeverity::ERROR,
                    Severity::Warning => DiagnosticSeverity::WARNING,
                    Severity::Info => DiagnosticSeverity::INFORMATION,
                }),
                code: Some(NumberOrString::String(p.code.to_owned())),
                source: Some("skeletal".into()),
                message: p.message.clone(),
                ..Default::default()
            })
            .collect();
        self.send_diagnostics(uri.clone(), diags, Some(d.version))
    }

    fn send_diagnostics(
        &self,
        uri: Uri,
        diagnostics: Vec<Diagnostic>,
        version: Option<i32>,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let params = PublishDiagnosticsParams {
            uri,
            diagnostics,
            version,
        };
        let n = Notification::new(PublishDiagnostics::METHOD.to_owned(), params);
        self.conn.sender.send(n.into())?;
        Ok(())
    }

    fn format(&self, uri: &Uri) -> Result<Option<Vec<TextEdit>>, (ErrorCode, String)> {
        let Some(d) = self.doc(uri) else {
            return Ok(None);
        };
        if d.analysis.mode == Mode::ReadOnly {
            return Err((
                ErrorCode::RequestFailed,
                "This file is read-only here.".into(),
            ));
        }
        if !d.analysis.writable() {
            // Fix the errors first; formatting a broken file could lose text.
            return Ok(None);
        }
        let Some(p) = &d.analysis.parsed else {
            return Ok(None);
        };
        let canonical = p.canonical();
        if canonical == d.text {
            return Ok(Some(Vec::new()));
        }
        Ok(Some(vec![TextEdit {
            range: d.lines.range(&d.text, 0, d.text.len(), self.enc),
            new_text: canonical,
        }]))
    }
}

fn path_of(uri: &Uri) -> &str {
    let s = uri.as_str();
    s.split(['?', '#']).next().unwrap_or(s)
}

fn params<T: DeserializeOwned>(req: Request) -> Result<T, (ErrorCode, String)> {
    serde_json::from_value(req.params).map_err(|_| (ErrorCode::InvalidParams, "bad params".into()))
}

fn to_json<T: Serialize>(v: T) -> Handled {
    serde_json::to_value(v).map_err(|_| (ErrorCode::InternalError, "encoding".into()))
}

#[allow(deprecated)] // `DocumentSymbol::deprecated` is a required field.
fn symbol(d: &Doc, enc: Encoding, o: &Outline) -> DocumentSymbol {
    let kind = match (o.detail.is_some(), o.children.is_empty()) {
        (true, _) => SymbolKind::OBJECT,
        (false, false) => SymbolKind::NAMESPACE,
        (false, true) => SymbolKind::FIELD,
    };
    DocumentSymbol {
        name: o.name.clone(),
        detail: o.detail.clone(),
        kind,
        tags: None,
        deprecated: None,
        range: d.lines.range(&d.text, o.start, o.end, enc),
        selection_range: d.lines.range(&d.text, o.name_start, o.name_end, enc),
        children: (!o.children.is_empty())
            .then(|| o.children.iter().map(|c| symbol(d, enc, c)).collect()),
    }
}

fn folding(d: &Doc, enc: Encoding) -> Vec<FoldingRange> {
    fn walk(d: &Doc, enc: Encoding, o: &Outline, out: &mut Vec<FoldingRange>) {
        let a = d.lines.position(&d.text, o.start, enc).line;
        // The closing brace's line stays visible.
        let b = d.lines.position(&d.text, o.end.saturating_sub(1), enc).line;
        if !o.children.is_empty() && b > a {
            out.push(FoldingRange {
                start_line: a,
                end_line: b.saturating_sub(1).max(a),
                kind: Some(FoldingRangeKind::Region),
                ..Default::default()
            });
        }
        for c in &o.children {
            walk(d, enc, c, out);
        }
    }
    let mut out = Vec::new();
    for o in &d.analysis.outline {
        walk(d, enc, o, &mut out);
    }
    out
}

fn tokens(d: &Doc, enc: Encoding) -> SemanticTokens {
    let mut data = Vec::new();
    let (mut line, mut col) = (0, 0);
    for s in &d.analysis.sealed {
        let r = d.lines.range(&d.text, s.text_start, s.end, enc);
        if r.start.line != r.end.line {
            continue;
        }
        let delta_line = r.start.line - line;
        let delta_start = if delta_line == 0 {
            r.start.character - col
        } else {
            r.start.character
        };
        data.push(SemanticToken {
            delta_line,
            delta_start,
            length: r.end.character - r.start.character,
            token_type: 0,
            token_modifiers_bitset: 0,
        });
        line = r.start.line;
        col = r.start.character;
    }
    SemanticTokens {
        result_id: None,
        data,
    }
}

/// The pill text for one sealed value: strength or "set", and age, or
/// "locked". Never the value's length (E6).
fn pill_text(
    d: &Doc,
    meta: Option<&Meta>,
    item: Option<&str>,
    field: Option<&str>,
    now: i64,
) -> String {
    let (Some(item), Some(field)) = (item, field) else {
        return PILL.into();
    };
    match meta {
        Some(Meta::Missing(Why::Locked | Why::Unreachable, _)) => format!("{PILL} · locked"),
        Some(Meta::Ready(m)) if m.known => {
            let Some(f) = m.fields.iter().find(|f| f.item == item && f.field == field) else {
                return PILL.into();
            };
            let strength = recipe_bits(d, item, field)
                .map_or_else(|| "set".to_owned(), |b| format!("{b:.0} bits"));
            format!("{PILL} · {strength} · {}", service::age(f.time, now))
        }
        _ => PILL.into(),
    }
}

fn recipe_bits(d: &Doc, item: &str, field: &str) -> Option<f64> {
    let r = d
        .vault_file()?
        .item(item)?
        .field(field)?
        .generate
        .as_ref()?;
    Some(entropy_bits(r))
}

fn pills(d: &Doc, meta: Option<&Meta>, enc: Encoding, now: i64) -> Vec<InlayHint> {
    if d.analysis.mode == Mode::TooBig {
        return Vec::new();
    }
    d.analysis
        .sealed
        .iter()
        .map(|s| InlayHint {
            position: d.lines.position(&d.text, s.start, enc),
            label: InlayHintLabel::String(pill_text(
                d,
                meta,
                s.item.as_deref(),
                s.field.as_deref(),
                now,
            )),
            kind: None,
            text_edits: None,
            tooltip: None,
            padding_left: None,
            padding_right: Some(true),
            data: None,
        })
        .collect()
}

/// `(ref)` completion: every `vault/item#field` in your vaults, names only.
fn refs(
    d: &Doc,
    meta: Option<&Meta>,
    enc: Encoding,
    start: usize,
    at: usize,
) -> Vec<CompletionItem> {
    let Some(Meta::Ready(m)) = meta else {
        return Vec::new();
    };
    let range = d.lines.range(&d.text, start, at, enc);
    let mut out = Vec::new();
    for r in &m.refs {
        for f in &r.fields {
            let path = format!("{}/{}#{}", r.vault, r.item, f);
            out.push(CompletionItem {
                label: path.clone(),
                kind: Some(CompletionItemKind::REFERENCE),
                detail: Some(r.item_type.clone()),
                filter_text: Some(path.clone()),
                text_edit: Some(CompletionTextEdit::Edit(TextEdit {
                    range,
                    new_text: path,
                })),
                ..Default::default()
            });
        }
    }
    out
}

/// Hover on an item or field: type, last change, versions kept, recipe
/// strength. Never a value or its length (E6).
fn hover(d: &Doc, meta: Option<&Meta>, at: usize, now: i64) -> Option<Hover> {
    let v = d.vault_file()?;
    let inside = |o: &&Outline| o.start <= at && at < o.end;
    let item_node = d.analysis.outline.iter().skip(1).find(inside)?;
    let item = v.item(&item_node.name)?;
    let field_node = item_node.children.iter().find(inside);
    let ready = match meta {
        Some(Meta::Ready(m)) if m.known => Some(m),
        _ => None,
    };
    let locked = matches!(meta, Some(Meta::Missing(Why::Locked | Why::Unreachable, _)));
    let mut lines = Vec::new();
    match field_node.and_then(|f| item.field(&f.name)) {
        Some(f) => {
            let sealed = f.values.iter().any(|v| matches!(v, Value::Sealed(_)));
            let kind = if sealed {
                "sealed"
            } else if f.values.iter().any(|v| matches!(v, Value::Ref(_))) {
                "reference"
            } else if f.values.is_empty() {
                "not set yet"
            } else {
                "plain"
            };
            lines.push(format!("**{}** · {kind}", f.name));
            if sealed {
                let w = ready.and_then(|m| {
                    m.fields
                        .iter()
                        .find(|x| x.item == item.name && x.field == f.name)
                });
                match w {
                    Some(w) => lines.push(format!(
                        "Set {} on {} · {} kept",
                        service::age(w.time, now),
                        w.device,
                        plural(w.versions, "version")
                    )),
                    None if locked => lines.push("Unlock Skeletal to see when it was set.".into()),
                    None => {}
                }
            }
            if let Some(r) = &f.generate {
                lines.push(format!("Recipe: about {:.0} bits", entropy_bits(r)));
            }
        }
        None => {
            lines.push(format!("**{}** · {}", item.name, item.kind));
            let newest = ready.and_then(|m| {
                m.fields
                    .iter()
                    .filter(|x| x.item == item.name)
                    .max_by_key(|x| x.time)
            });
            if let Some(w) = newest {
                lines.push(format!(
                    "Changed {} on {}",
                    service::age(w.time, now),
                    w.device
                ));
            } else if locked {
                lines.push("Unlock Skeletal to see when it changed.".into());
            }
            if ready.is_some_and(|m| m.flagged.contains(&item.name)) {
                lines.push("Edited outside Skeletal.".into());
            }
        }
    }
    Some(Hover {
        contents: HoverContents::Markup(MarkupContent {
            kind: MarkupKind::Markdown,
            value: lines.join("\n\n"),
        }),
        range: None,
    })
}

fn plural(n: u32, unit: &str) -> String {
    if n == 1 {
        format!("1 {unit}")
    } else {
        format!("{n} {unit}s")
    }
}
