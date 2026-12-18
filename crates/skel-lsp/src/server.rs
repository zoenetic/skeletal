//! The protocol loop: one thread, every request answered from the open
//! documents. Nothing here logs, stores or forwards document text (E5).

use std::collections::HashMap;

use lsp_server::{Connection, ErrorCode, Message, Notification, Request, Response};
use lsp_types::notification::{
    DidChangeTextDocument, DidCloseTextDocument, DidOpenTextDocument, Notification as _,
    PublishDiagnostics,
};
use lsp_types::request::{
    Completion, DocumentSymbolRequest, FoldingRangeRequest, Formatting, InlayHintRequest,
    Request as _, SemanticTokensFullRequest,
};
use lsp_types::{
    CompletionOptions, CompletionParams, CompletionResponse, Diagnostic, DiagnosticSeverity,
    DidChangeTextDocumentParams, DidCloseTextDocumentParams, DidOpenTextDocumentParams,
    DocumentFormattingParams, DocumentSymbol, DocumentSymbolParams, DocumentSymbolResponse,
    FoldingRange, FoldingRangeKind, FoldingRangeParams, FoldingRangeProviderCapability,
    InitializeParams, InlayHint, InlayHintLabel, InlayHintParams, NumberOrString, OneOf,
    PositionEncodingKind, PublishDiagnosticsParams, SemanticToken, SemanticTokenType,
    SemanticTokens, SemanticTokensFullOptions, SemanticTokensLegend, SemanticTokensOptions,
    SemanticTokensParams, SemanticTokensResult, SemanticTokensServerCapabilities,
    ServerCapabilities, ServerInfo, SymbolKind, TextDocumentSyncCapability, TextDocumentSyncKind,
    TextDocumentSyncOptions, TextEdit, Uri,
};
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::analysis::{Analysis, Claim, Mode, Outline, Severity};
use crate::complete;
use crate::lines::{Encoding, LineIndex};

/// The semantic token type for sealed values: editors dim it; the Skeletal
/// extensions hide it behind the pill.
pub const SEALED_TOKEN: &str = "sealedValue";

/// The pill shown before a sealed value. Details (age, strength) need the
/// service and come later; with no service it's just the mask.
pub const PILL: &str = "••••••";

struct Doc {
    claim: Claim,
    text: String,
    version: i32,
    lines: LineIndex,
    analysis: Analysis,
    /// The text as opened, for the lockfile's "don't edit" error.
    opened: u64,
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
        }
    }

    fn reanalyse(&mut self) {
        self.lines = LineIndex::new(&self.text);
        let edited = hash(&self.text) != self.opened;
        self.analysis = Analysis::new(self.claim, &self.text, edited);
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
}

/// Runs the server on a connection until the client shuts it down.
pub fn run(conn: Connection) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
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
    let mut server = Server {
        conn,
        enc,
        docs: HashMap::new(),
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
                ..Default::default()
            },
        )),
        document_formatting_provider: Some(OneOf::Left(true)),
        document_symbol_provider: Some(OneOf::Left(true)),
        folding_range_provider: Some(FoldingRangeProviderCapability::Simple(true)),
        inlay_hint_provider: Some(OneOf::Left(true)),
        completion_provider: Some(CompletionOptions {
            trigger_characters: Some(vec![" ".into(), "\"".into()]),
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
        while let Ok(msg) = self.conn.receiver.recv() {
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
        Ok(())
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
                to_json(self.doc(&p.text_document.uri).map(|d| pills(d, self.enc)))
            }
            Completion::METHOD => {
                let p: CompletionParams = params(req)?;
                let pos = p.text_document_position;
                to_json(self.doc(&pos.text_document.uri).map(|d| {
                    let at = d.lines.offset(&d.text, pos.position, self.enc);
                    let cx = complete::context(&d.text, at);
                    CompletionResponse::Array(complete::items(d.analysis.kind, &cx))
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

fn pills(d: &Doc, enc: Encoding) -> Vec<InlayHint> {
    if d.analysis.mode == Mode::TooBig {
        return Vec::new();
    }
    d.analysis
        .sealed
        .iter()
        .map(|s| InlayHint {
            position: d.lines.position(&d.text, s.start, enc),
            label: InlayHintLabel::String(PILL.into()),
            kind: None,
            text_edits: None,
            tooltip: None,
            padding_left: None,
            padding_right: Some(true),
            data: None,
        })
        .collect()
}
