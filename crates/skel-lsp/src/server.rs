//! The protocol loop: one thread, every request answered from the open
//! documents. Nothing here logs, stores or forwards document text (E5).

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use crossbeam_channel::{Receiver, Sender, select};
use skel_core::format::{SkelFile, Value, VaultFile};
use skel_core::generate::entropy_bits;
use skel_proto::methods::{DocAcceptParams, DocMeta, DocSealParams, RecipeParams, SealHow};

use lsp_server::{Connection, ErrorCode, Message, Notification, Request, RequestId, Response};
use lsp_types::notification::{
    DidChangeTextDocument, DidCloseTextDocument, DidOpenTextDocument, DidSaveTextDocument,
    Notification as _, PublishDiagnostics, ShowMessage,
};
use lsp_types::request::{
    ApplyWorkspaceEdit, CodeActionRequest, Completion, DocumentLinkRequest, DocumentSymbolRequest,
    ExecuteCommand, FoldingRangeRequest, Formatting, GotoDefinition, HoverRequest,
    InlayHintRefreshRequest, InlayHintRequest, References, Request as _, SemanticTokensFullRequest,
};
use lsp_types::{
    ApplyWorkspaceEditParams, CodeAction, CodeActionKind, CodeActionOptions, CodeActionOrCommand,
    CodeActionParams, CodeActionProviderCapability, Command, DocumentChanges,
    ExecuteCommandOptions, ExecuteCommandParams, OptionalVersionedTextDocumentIdentifier,
    TextDocumentEdit, WorkspaceEdit,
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
use lsp_types::{
    DocumentLink, DocumentLinkOptions, DocumentLinkParams, GotoDefinitionParams,
    GotoDefinitionResponse, ReferenceParams,
};
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::analysis::{Analysis, Claim, FieldSpan, Mode, Outline, Severity};
use crate::complete;
use crate::lines::{Encoding, LineIndex};
use crate::nav;
use crate::service::{self, Answer, Job, NotSealed, Service, Why};
use lsp_types::request::{PrepareRenameRequest, Rename};
use lsp_types::{PrepareRenameResponse, RenameOptions, RenameParams, TextDocumentPositionParams};
use skel_core::format::FileKind;
use skel_proto::methods::DocRenameParams;

/// The semantic token type for sealed values: editors dim it; the Skeletal
/// extensions hide it behind the pill.
pub const SEALED_TOKEN: &str = "sealedValue";

/// The mask at the start of every pill. Never the value's length (E6).
pub const PILL: &str = "••••••";

/// "Set value…": skeletald asks for the value in its own prompt.
pub const SET_VALUE: &str = "skeletal.setValue";
/// "Generate now": from the field's recipe.
pub const GENERATE: &str = "skeletal.generate";

/// "Accept these changes": skeletald lists them in its own prompt (E1).
pub const ACCEPT: &str = "skeletal.accept";

/// The argument of both seal commands: which field, by name. The type and
/// recipe are read from the file when the command runs.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct FieldArg {
    uri: String,
    item: String,
    field: String,
}

/// The argument of "Accept these changes": which item, by name.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct ItemArg {
    uri: String,
    item: String,
}

/// A `doc.seal` waiting on skeletald (and maybe on you, in its prompt).
struct Sealing {
    req: RequestId,
    uri: Uri,
    item: String,
    field: String,
    label: &'static str,
}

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
    asks: Sender<Job>,
    answers: Receiver<Answer>,
    metas: HashMap<String, Meta>,
    sealing: HashMap<u64, Sealing>,
    /// Per vault, the items last shown as edited outside Skeletal.
    flags: HashMap<String, Vec<String>>,
    /// `doc.accept` calls waiting on skeletald: the request and its file.
    accepting: HashMap<u64, (RequestId, Uri)>,
    /// `doc.rename` calls waiting on skeletald, with the version of each
    /// open vault file when the rename started.
    renaming: HashMap<u64, (RequestId, HashMap<String, i32>)>,
    next_token: u64,
    /// The client can be told to ask for inlay hints again.
    refresh_hints: bool,
    /// The client applies edits the server sends (`workspace/applyEdit`):
    /// without it there are no seal actions.
    apply_edit: bool,
    /// The client takes versioned edits (`documentChanges`), so it can
    /// refuse one made for text it no longer has.
    versioned_edits: bool,
    /// The client's command for a click on a pill (the Skeletal editor
    /// extensions send one in `initializationOptions.pillCommand`); it gets
    /// the field's `vault/item#field`.
    pill_command: Option<String>,
    told_unreachable: bool,
    next_id: i32,
    /// Skeletal's home folder, for your home vault files.
    home: Option<PathBuf>,
    /// The workspace folders, for repo files.
    roots: Vec<PathBuf>,
}

/// Runs the server on a connection until the client shuts it down.
pub fn run(
    conn: Connection,
    svc: Box<dyn Service>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    run_in(conn, svc, nav::home())
}

/// As [`run`], with home vault files read from `home`.
pub fn run_in(
    conn: Connection,
    svc: Box<dyn Service>,
    home: Option<PathBuf>,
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
    let apply_edit = params
        .capabilities
        .workspace
        .as_ref()
        .and_then(|w| w.apply_edit)
        .unwrap_or(false);
    let versioned_edits = params
        .capabilities
        .workspace
        .as_ref()
        .and_then(|w| w.workspace_edit.as_ref())
        .and_then(|e| e.document_changes)
        .unwrap_or(false);
    let pill_command = params
        .initialization_options
        .as_ref()
        .and_then(|o| o.get("pillCommand"))
        .and_then(|c| c.as_str())
        .filter(|c| {
            !c.is_empty()
                && c.len() <= 64
                && c.chars()
                    .all(|ch| ch.is_ascii_alphanumeric() || "._-".contains(ch))
        })
        .map(str::to_owned);
    #[allow(deprecated)] // `root_uri`: older clients send only that.
    let roots: Vec<PathBuf> = match &params.workspace_folders {
        Some(f) => f
            .iter()
            .filter_map(|w| nav::uri_path(w.uri.as_str()))
            .collect(),
        None => params
            .root_uri
            .iter()
            .filter_map(|u| nav::uri_path(u.as_str()))
            .collect(),
    };
    let (asks, answers) = service::spawn(svc);
    let mut server = Server {
        conn,
        enc,
        docs: HashMap::new(),
        asks,
        answers,
        metas: HashMap::new(),
        sealing: HashMap::new(),
        flags: HashMap::new(),
        accepting: HashMap::new(),
        renaming: HashMap::new(),
        next_token: 1,
        refresh_hints,
        apply_edit,
        versioned_edits,
        pill_command,
        told_unreachable: false,
        next_id: 1,
        home,
        roots,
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
        definition_provider: Some(OneOf::Left(true)),
        references_provider: Some(OneOf::Left(true)),
        rename_provider: Some(OneOf::Right(RenameOptions {
            prepare_provider: Some(true),
            work_done_progress_options: Default::default(),
        })),
        document_link_provider: Some(DocumentLinkOptions {
            resolve_provider: Some(false),
            work_done_progress_options: Default::default(),
        }),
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
        code_action_provider: Some(CodeActionProviderCapability::Options(CodeActionOptions {
            code_action_kinds: Some(vec![
                CodeActionKind::QUICKFIX,
                CodeActionKind::REFACTOR_REWRITE,
            ]),
            ..Default::default()
        })),
        execute_command_provider: Some(ExecuteCommandOptions {
            commands: vec![SET_VALUE.into(), GENERATE.into(), ACCEPT.into()],
            ..Default::default()
        }),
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
                            // Answered when skeletald is done (it may be
                            // waiting on you in its prompt).
                            if req.method == ExecuteCommand::METHOD {
                                self.execute(req)?;
                                continue;
                            }
                            if req.method == Rename::METHOD {
                                self.rename(req)?;
                                continue;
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
        if ask && self.asks.send(Job::Meta(vault.clone())).is_ok() {
            self.metas.insert(vault, Meta::Asked);
        }
    }

    fn answer(&mut self, a: Answer) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let (vault, meta) = match a {
            Answer::Meta { vault, meta } => (vault, meta),
            Answer::Seal { token, sealed } => return self.sealed(token, sealed),
            Answer::Accept { token, accepted } => return self.accepted(token, accepted),
            Answer::Rename { token, moved } => return self.renamed(token, moved),
            Answer::Saved { saved, .. } => {
                if let Ok(r) = saved
                    && !r.waiting.is_empty()
                {
                    self.show(MessageType::INFO, waiting_message(&r.waiting))?;
                }
                return Ok(());
            }
        };
        let meta = match meta {
            Ok(m) => Meta::Ready(m),
            Err(why) => {
                if why == Why::Unreachable && !self.told_unreachable {
                    self.told_unreachable = true;
                    self.show(
                        MessageType::INFO,
                        "Skeletal isn't running. Files still check and format.".into(),
                    )?;
                }
                Meta::Missing(why, Instant::now())
            }
        };
        let flagged = |m: Option<&Meta>| match m {
            Some(Meta::Ready(m)) if m.known => m.flagged.clone(),
            _ => Vec::new(),
        };
        let after = flagged(Some(&meta));
        self.metas.insert(vault.clone(), meta);
        // Items edited outside Skeletal get their warning, or lose it.
        let before = self.flags.insert(vault.clone(), after.clone());
        if before.unwrap_or_default() != after {
            let uris: Vec<Uri> = self
                .docs
                .iter()
                .filter(|(_, d)| d.vault.as_deref() == Some(vault.as_str()))
                .filter_map(|(u, _)| u.parse().ok())
                .collect();
            for uri in uris {
                self.publish(&uri)?;
            }
        }
        if self.refresh_hints {
            let id = RequestId::from(format!("skel-{}", self.next_id));
            self.next_id += 1;
            let r = Request::new(id, InlayHintRefreshRequest::METHOD.to_owned(), ());
            self.conn.sender.send(r.into())?;
        }
        Ok(())
    }

    fn show(
        &self,
        typ: MessageType,
        message: String,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let n = Notification::new(
            ShowMessage::METHOD.to_owned(),
            ShowMessageParams { typ, message },
        );
        self.conn.sender.send(n.into())?;
        Ok(())
    }

    /// Runs "Set value…", "Generate now" or "Accept these changes": checks
    /// what it can, then asks skeletald, and answers the request when
    /// skeletald does.
    fn execute(&mut self, req: Request) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let id = req.id.clone();
        let started = params::<ExecuteCommandParams>(req).and_then(|p| {
            if p.command == ACCEPT {
                self.start_accept(id.clone(), p)
            } else {
                self.start_seal(id.clone(), p)
            }
        });
        match started {
            Ok(()) => Ok(()),
            Err((code, msg)) => {
                self.conn
                    .sender
                    .send(Response::new_err(id, code as i32, msg).into())?;
                Ok(())
            }
        }
    }

    fn start_accept(
        &mut self,
        id: RequestId,
        p: ExecuteCommandParams,
    ) -> Result<(), (ErrorCode, String)> {
        let arg: ItemArg = p
            .arguments
            .into_iter()
            .next()
            .and_then(|a| serde_json::from_value(a).ok())
            .ok_or_else(|| (ErrorCode::InvalidParams, "bad arguments".into()))?;
        let uri: Uri = arg
            .uri
            .parse()
            .map_err(|_| (ErrorCode::InvalidParams, "bad arguments".into()))?;
        let failed = |m: &str| (ErrorCode::RequestFailed, m.to_owned());
        let d = self
            .doc(&uri)
            .ok_or_else(|| failed("That file isn't open."))?;
        if !sealable(d) {
            return Err(failed("This file can't be changed here."));
        }
        let vault = d
            .vault
            .clone()
            .ok_or_else(|| failed("This file has no vault id."))?;
        let token = self.next_token;
        self.next_token += 1;
        self.asks
            .send(Job::Accept(
                token,
                DocAcceptParams {
                    vault,
                    item: arg.item,
                },
            ))
            .map_err(|_| failed("Skeletal isn't running."))?;
        self.accepting.insert(token, (id, uri));
        Ok(())
    }

    /// skeletald answered "Accept these changes": look again, so the
    /// warning goes.
    fn accepted(
        &mut self,
        token: u64,
        accepted: Result<bool, NotSealed>,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let Some((req, uri)) = self.accepting.remove(&token) else {
            return Ok(());
        };
        let resp = match accepted {
            Ok(yes) => {
                if yes {
                    self.want_meta(&uri, true);
                }
                Response::new_ok(req, serde_json::Value::Null)
            }
            Err(NotSealed::Cancelled) => Response::new_ok(req, serde_json::Value::Null),
            Err(e) => Response::new_err(req, ErrorCode::RequestFailed as i32, not_done(e)),
        };
        self.conn.sender.send(resp.into())?;
        Ok(())
    }

    fn start_seal(
        &mut self,
        id: RequestId,
        p: ExecuteCommandParams,
    ) -> Result<(), (ErrorCode, String)> {
        let (how, label) = match p.command.as_str() {
            SET_VALUE => (SealHow::Set, "Set value"),
            GENERATE => (SealHow::Generate, "Generate now"),
            _ => return Err((ErrorCode::InvalidParams, "unknown command".into())),
        };
        let arg: FieldArg = p
            .arguments
            .into_iter()
            .next()
            .and_then(|a| serde_json::from_value(a).ok())
            .ok_or_else(|| (ErrorCode::InvalidParams, "bad arguments".into()))?;
        let uri: Uri = arg
            .uri
            .parse()
            .map_err(|_| (ErrorCode::InvalidParams, "bad arguments".into()))?;
        let failed = |m: &str| (ErrorCode::RequestFailed, m.to_owned());
        let d = self
            .doc(&uri)
            .ok_or_else(|| failed("That file isn't open."))?;
        if !sealable(d) {
            return Err(failed("This file can't be changed here."));
        }
        let vault = d
            .vault
            .clone()
            .ok_or_else(|| failed("This file has no vault id."))?;
        let f = field_span(d, &arg.item, &arg.field)
            .ok_or_else(|| failed("That field isn't in the file any more."))?;
        let recipe = match how {
            SealHow::Set => None,
            SealHow::Generate => Some(
                field_recipe(d, &arg.item, &arg.field)
                    .ok_or_else(|| failed("This field has no generate recipe."))?,
            ),
        };
        let seal = DocSealParams {
            vault,
            item: arg.item.clone(),
            item_type: f.kind.clone(),
            field: arg.field.clone(),
            how,
            recipe,
        };
        let token = self.next_token;
        self.next_token += 1;
        self.asks
            .send(Job::Seal(token, seal))
            .map_err(|_| failed("Skeletal isn't running."))?;
        self.sealing.insert(
            token,
            Sealing {
                req: id,
                uri,
                item: arg.item,
                field: arg.field,
                label,
            },
        );
        Ok(())
    }

    /// skeletald answered a seal: write `(sealed)"…"` into the field where
    /// it is now, through the editor (LSP-4).
    // lsp-types keys `WorkspaceEdit::changes` by `Uri`.
    #[allow(clippy::mutable_key_type)]
    fn sealed(
        &mut self,
        token: u64,
        sealed: Result<String, NotSealed>,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let Some(s) = self.sealing.remove(&token) else {
            return Ok(());
        };
        let failed =
            |m: String| Response::new_err(s.req.clone(), ErrorCode::RequestFailed as i32, m);
        let resp = match sealed {
            Ok(text) => match self.seal_edit(&s, &text) {
                Some(edit) => {
                    let id = RequestId::from(format!("skel-{}", self.next_id));
                    self.next_id += 1;
                    let mut changes = HashMap::new();
                    changes.insert(s.uri.clone(), vec![edit]);
                    let r = Request::new(
                        id,
                        ApplyWorkspaceEdit::METHOD.to_owned(),
                        ApplyWorkspaceEditParams {
                            label: Some(s.label.to_owned()),
                            edit: WorkspaceEdit {
                                changes: Some(changes),
                                ..Default::default()
                            },
                        },
                    );
                    self.conn.sender.send(r.into())?;
                    Response::new_ok(s.req.clone(), serde_json::Value::Null)
                }
                None => failed("The field changed while Skeletal was asking. Try again.".into()),
            },
            Err(NotSealed::Cancelled) => Response::new_ok(s.req.clone(), serde_json::Value::Null),
            Err(e) => failed(not_done(e)),
        };
        self.conn.sender.send(resp.into())?;
        Ok(())
    }

    fn seal_edit(&self, s: &Sealing, text: &str) -> Option<TextEdit> {
        // Sealed text is `skeletal:v1:` and base64: nothing that could
        // break out of the string.
        let ok =
            |c: char| c.is_ascii_alphanumeric() || matches!(c, ':' | '+' | '/' | '=' | '-' | '_');
        if text.is_empty() || !text.chars().all(ok) {
            return None;
        }
        let d = self.doc(&s.uri)?;
        if !sealable(d) {
            return None;
        }
        let f = field_span(d, &s.item, &s.field)?;
        Some(TextEdit {
            range: d.lines.range(&d.text, f.name_end, f.values_end, self.enc),
            new_text: format!(" (sealed)\"{text}\""),
        })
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
                to_json(self.doc(&p.text_document.uri).map(|d| {
                    pills(
                        d,
                        self.meta_of(d),
                        self.enc,
                        service::now(),
                        self.pill_command.as_deref(),
                    )
                }))
            }
            SEALED_RANGES => {
                let p: SealedRangesParams = params(req)?;
                to_json(
                    self.doc(&p.text_document.uri)
                        .map(|d| sealed_ranges(d, self.enc)),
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
            CodeActionRequest::METHOD => {
                let p: CodeActionParams = params(req)?;
                let uri = p.text_document.uri.clone();
                to_json(self.doc(&uri).map(|d| {
                    // Accepting changes nothing in the editor's text.
                    let mut out = accept_action(d, self.meta_of(d), &uri, &p, self.enc);
                    if self.apply_edit {
                        out.extend(actions(d, &uri, &p, self.enc));
                    }
                    out
                }))
            }
            PrepareRenameRequest::METHOD => {
                let p: TextDocumentPositionParams = params(req)?;
                let Some((name, start, end)) = self.renamable(&p.text_document.uri, p.position)
                else {
                    return Err((
                        ErrorCode::RequestFailed,
                        "Only an item's name in one of your vault files can be renamed.".into(),
                    ));
                };
                let Some(d) = self.doc(&p.text_document.uri) else {
                    return Ok(serde_json::Value::Null);
                };
                to_json(PrepareRenameResponse::RangeWithPlaceholder {
                    range: d.lines.range(&d.text, start, end, self.enc),
                    placeholder: name,
                })
            }
            GotoDefinition::METHOD => {
                let p: GotoDefinitionParams = params(req)?;
                let pos = p.text_document_position_params;
                let Some(t) = self.target(&pos.text_document.uri, pos.position) else {
                    return Ok(serde_json::Value::Null);
                };
                let sources = self.sources();
                to_json(nav::definition(&t, &sources, self.enc).map(GotoDefinitionResponse::Scalar))
            }
            References::METHOD => {
                let p: ReferenceParams = params(req)?;
                let pos = p.text_document_position;
                let Some(t) = self.target(&pos.text_document.uri, pos.position) else {
                    return Ok(serde_json::Value::Null);
                };
                let sources = self.sources();
                to_json(nav::references(
                    &t,
                    &sources,
                    self.enc,
                    p.context.include_declaration,
                ))
            }
            DocumentLinkRequest::METHOD => {
                let p: DocumentLinkParams = params(req)?;
                to_json(
                    self.doc(&p.text_document.uri)
                        .map(|d| links(d, self.meta_of(d), self.enc)),
                )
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
                    // Record what this session sealed, then look again.
                    let vault = self.doc(&p.text_document.uri).and_then(|d| {
                        (d.claim == Claim::SkelKdl && d.analysis.kind == Some(FileKind::Vault))
                            .then(|| d.vault.clone())
                            .flatten()
                    });
                    if let Some(v) = vault {
                        let _ = self.asks.send(Job::Saved(v));
                    }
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

    /// The item name under `pos`, if it can be renamed: your own vault,
    /// and skeletald knows it.
    fn renamable(&self, uri: &Uri, pos: lsp_types::Position) -> Option<(String, usize, usize)> {
        let d = self.doc(uri)?;
        if !sealable(d) || !matches!(self.meta_of(d), Some(Meta::Ready(m)) if m.known) {
            return None;
        }
        let at = d.lines.offset(&d.text, pos, self.enc);
        nav::item_name_at(&d.analysis, &d.text, at)
    }

    /// Renames through skeletald (E4): it seals the item's values again
    /// under the new name and updates refs in your vaults, on disk. So
    /// every open vault file must be saved first; the answer then puts the
    /// new files in the editor.
    fn rename(&mut self, req: Request) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let id = req.id.clone();
        let started = params::<RenameParams>(req).and_then(|p| self.start_rename(id.clone(), p));
        if let Err((code, msg)) = started {
            self.conn
                .sender
                .send(Response::new_err(id, code as i32, msg).into())?;
        }
        Ok(())
    }

    fn start_rename(&mut self, id: RequestId, p: RenameParams) -> Result<(), (ErrorCode, String)> {
        let failed = |m: &str| (ErrorCode::RequestFailed, m.to_owned());
        let pos = p.text_document_position;
        let (item, _, _) = self
            .renamable(&pos.text_document.uri, pos.position)
            .ok_or_else(|| {
                failed("Only an item's name in one of your vault files can be renamed.")
            })?;
        let vault = self
            .doc(&pos.text_document.uri)
            .and_then(|d| d.vault.clone())
            .ok_or_else(|| failed("This file has no vault id."))?;
        let unsaved = self.docs.iter().any(|(uri, d)| {
            d.vault.is_some()
                && nav::uri_path(uri)
                    .and_then(|path| std::fs::read_to_string(path).ok())
                    .is_none_or(|disk| disk != d.text)
        });
        if unsaved {
            return Err(failed("Save your open vault files first."));
        }
        let versions = self
            .docs
            .iter()
            .filter(|(_, d)| d.vault.is_some())
            .map(|(uri, d)| (uri.clone(), d.version))
            .collect();
        let token = self.next_token;
        self.next_token += 1;
        self.asks
            .send(Job::Rename(
                token,
                DocRenameParams {
                    vault,
                    item,
                    to: p.new_name,
                },
            ))
            .map_err(|_| failed("Skeletal isn't running."))?;
        self.renaming.insert(token, (id, versions));
        Ok(())
    }

    /// skeletald renamed: each open file of a changed vault becomes what's
    /// on disk now, unless it was edited while skeletald asked (its text
    /// is no longer what was on disk, so replacing it would lose typing).
    /// Edits are versioned where the client allows, so one that crosses
    /// new typing on the way is refused by the client.
    #[allow(clippy::mutable_key_type)] // as in `Server::sealed`
    fn renamed(
        &mut self,
        token: u64,
        moved: Result<Vec<String>, NotSealed>,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let Some((req, versions)) = self.renaming.remove(&token) else {
            return Ok(());
        };
        let vaults = match moved {
            Ok(v) => v,
            Err(e) => {
                let msg = match e {
                    NotSealed::Cancelled => "Not renamed.".into(),
                    e => not_done(e),
                };
                let r = Response::new_err(req, ErrorCode::RequestFailed as i32, msg);
                self.conn.sender.send(r.into())?;
                return Ok(());
            }
        };
        let mut changes = HashMap::new();
        let mut versioned = Vec::new();
        let mut refresh = Vec::new();
        let mut typed = Vec::new();
        let mut uris: Vec<&String> = self.docs.keys().collect();
        uris.sort();
        for uri in uris {
            let d = &self.docs[uri];
            if !d.vault.as_ref().is_some_and(|v| vaults.contains(v)) {
                continue;
            }
            let (Some(path), Ok(u)) = (nav::uri_path(uri), uri.parse::<Uri>()) else {
                continue;
            };
            if versions.get(uri) != Some(&d.version) {
                typed.push(
                    path.file_name()
                        .map_or_else(|| uri.clone(), |n| n.to_string_lossy().into_owned()),
                );
                continue;
            }
            let Ok(text) = std::fs::read_to_string(path) else {
                continue;
            };
            refresh.push(u.clone());
            let te = TextEdit {
                range: d.lines.range(&d.text, 0, d.text.len(), self.enc),
                new_text: text,
            };
            if self.versioned_edits {
                versioned.push(TextDocumentEdit {
                    text_document: OptionalVersionedTextDocumentIdentifier {
                        uri: u,
                        version: Some(d.version),
                    },
                    edits: vec![OneOf::Left(te)],
                });
            } else {
                changes.insert(u, vec![te]);
            }
        }
        let edit = if self.versioned_edits {
            WorkspaceEdit {
                document_changes: Some(DocumentChanges::Edits(versioned)),
                ..Default::default()
            }
        } else {
            WorkspaceEdit {
                changes: Some(changes),
                ..Default::default()
            }
        };
        self.conn.sender.send(Response::new_ok(req, edit).into())?;
        if !typed.is_empty() {
            self.show(
                MessageType::WARNING,
                format!(
                    "Renamed on disk, but {} changed while Skeletal asked. Reload it from disk before you save.",
                    typed.join(", ")
                ),
            )?;
        }
        for u in refresh {
            self.want_meta(&u, true);
        }
        Ok(())
    }

    /// What a navigation request at `pos` is about.
    fn target(&self, uri: &Uri, pos: lsp_types::Position) -> Option<nav::Target> {
        let d = self.doc(uri)?;
        let at = d.lines.offset(&d.text, pos, self.enc);
        nav::target_at(&d.analysis, at)
    }

    /// Every file navigation looks in: open documents (their unsaved
    /// text), then files on disk.
    fn sources(&self) -> Vec<nav::Source> {
        let mut out: Vec<nav::Source> = self
            .docs
            .iter()
            .map(|(uri, d)| nav::Source {
                uri: uri.clone(),
                text: d.text.clone(),
            })
            .collect();
        out.sort_by(|a, b| a.uri.cmp(&b.uri));
        // By path: clients encode URIs in their own ways.
        let open: HashSet<PathBuf> = self.docs.keys().filter_map(|u| nav::uri_path(u)).collect();
        out.extend(nav::disk_sources(self.home.as_deref(), &self.roots, &open));
        out
    }

    fn doc(&self, uri: &Uri) -> Option<&Doc> {
        self.docs.get(uri.as_str())
    }

    fn publish(&self, uri: &Uri) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let Some(d) = self.doc(uri) else {
            return Ok(());
        };
        let mut diags: Vec<Diagnostic> = d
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
        for o in outside_edits(d, self.meta_of(d)) {
            diags.push(Diagnostic {
                range: d.lines.range(&d.text, o.name_start, o.name_end, self.enc),
                severity: Some(DiagnosticSeverity::WARNING),
                code: Some(NumberOrString::String(OUTSIDE.into())),
                source: Some("skeletal".into()),
                message: "Edited outside Skeletal. Its values aren't used until you accept the \
                          changes."
                    .into(),
                ..Default::default()
            });
        }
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

/// Why skeletald didn't seal or accept, for the editor to show.
fn not_done(e: NotSealed) -> String {
    match e {
        NotSealed::Cancelled => String::new(),
        NotSealed::Why(Why::Locked) => "Unlock Skeletal first.".into(),
        NotSealed::Why(Why::Unreachable) => "Skeletal isn't running.".into(),
        NotSealed::Why(Why::Refused) => {
            "Vaults can't be changed from an editor an agent started.".into()
        }
        NotSealed::Failed(m) => m,
    }
}

/// Items with changes that wait for "Accept these changes" (E1). Names
/// only.
fn waiting_message(names: &[String]) -> String {
    const SHOWN: usize = 5;
    let mut list = names
        .iter()
        .take(SHOWN)
        .cloned()
        .collect::<Vec<_>>()
        .join(", ");
    if names.len() > SHOWN {
        list.push_str(&format!(" and {} more", names.len() - SHOWN));
    }
    format!("Saved. Skeletal records these changes only once you accept them: {list}.")
}

/// The diagnostic code on an item edited outside Skeletal.
pub const OUTSIDE: &str = "SKEL-L106";

/// Items skeletald says were edited outside Skeletal (their MAC doesn't
/// match), as they are in the file.
fn outside_edits<'a>(d: &'a Doc, meta: Option<&Meta>) -> Vec<&'a Outline> {
    let Some(Meta::Ready(m)) = meta else {
        return Vec::new();
    };
    if !m.known || !sealable(d) {
        return Vec::new();
    }
    d.analysis
        .outline
        .iter()
        .skip(1)
        .filter(|o| m.flagged.contains(&o.name))
        .collect()
}

/// "Accept these changes" on an item edited outside Skeletal.
fn accept_action(
    d: &Doc,
    meta: Option<&Meta>,
    uri: &Uri,
    p: &CodeActionParams,
    enc: Encoding,
) -> Vec<CodeActionOrCommand> {
    let at = d.lines.offset(&d.text, p.range.start, enc);
    let Some(o) = outside_edits(d, meta)
        .into_iter()
        .find(|o| o.start <= at && at <= o.end)
    else {
        return Vec::new();
    };
    let arg = serde_json::to_value(ItemArg {
        uri: uri.as_str().to_owned(),
        item: o.name.clone(),
    })
    .unwrap_or_default();
    let diagnostics: Vec<Diagnostic> = p
        .context
        .diagnostics
        .iter()
        .filter(|x| x.code == Some(NumberOrString::String(OUTSIDE.into())))
        .cloned()
        .collect();
    let title = "Accept these changes…";
    vec![CodeActionOrCommand::CodeAction(CodeAction {
        title: title.to_owned(),
        kind: Some(CodeActionKind::QUICKFIX),
        is_preferred: Some(true),
        diagnostics: (!diagnostics.is_empty()).then_some(diagnostics),
        command: Some(Command {
            title: title.to_owned(),
            command: ACCEPT.to_owned(),
            arguments: Some(vec![arg]),
        }),
        ..Default::default()
    })]
}

/// Can seal actions change this file?
fn sealable(d: &Doc) -> bool {
    d.claim == Claim::SkelKdl
        && d.analysis.mode == Mode::Full
        && d.analysis.kind == Some(FileKind::Vault)
        && d.vault.is_some()
}

fn field_span<'a>(d: &'a Doc, item: &str, field: &str) -> Option<&'a FieldSpan> {
    let mut found = d
        .analysis
        .fields
        .iter()
        .filter(|f| f.item == item && f.field == field);
    let f = found.next()?;
    // Two of the same name: the file has to be fixed first.
    found.next().is_none().then_some(f)
}

fn field_recipe(d: &Doc, item: &str, field: &str) -> Option<RecipeParams> {
    let r = d
        .vault_file()?
        .item(item)?
        .field(field)?
        .generate
        .as_ref()?;
    Some(RecipeParams {
        length: r.length.map(u32::from),
        sets: r
            .sets
            .as_ref()
            .map(|s| s.iter().map(|c| c.as_str()).collect::<Vec<_>>().join(" ")),
        words: r.words.map(u32::from),
        separator: r.separator.clone(),
        exclude: r.exclude.clone(),
    })
}

/// Code actions for the field under the cursor (SPEC-005 section 3):
/// "Set value…", "Generate now", and moving a plain value to a sealed one
/// ("Seal it", "Make this a sealed field"). Moving removes the plain text
/// and opens "Set value…": the typed text itself never leaves the editor
/// (L-Q1, V3).
#[allow(clippy::mutable_key_type)] // as in `Server::sealed`
fn actions(d: &Doc, uri: &Uri, p: &CodeActionParams, enc: Encoding) -> Vec<CodeActionOrCommand> {
    if !sealable(d) {
        return Vec::new();
    }
    let at = d.lines.offset(&d.text, p.range.start, enc);
    let Some(f) = d
        .analysis
        .fields
        .iter()
        .find(|f| f.start <= at && at <= f.end)
    else {
        return Vec::new();
    };
    if field_span(d, &f.item, &f.field).is_none() {
        return Vec::new();
    }
    let arg = serde_json::to_value(FieldArg {
        uri: uri.as_str().to_owned(),
        item: f.item.clone(),
        field: f.field.clone(),
    })
    .unwrap_or_default();
    let command = |title: &str, cmd: &str| Command {
        title: title.to_owned(),
        command: cmd.to_owned(),
        arguments: Some(vec![arg.clone()]),
    };
    let sealed = d
        .analysis
        .sealed
        .iter()
        .any(|s| s.item.as_deref() == Some(&f.item) && s.field.as_deref() == Some(&f.field));
    let values = &d.text[f.name_end..f.values_end];
    let plain = !values.trim().is_empty() && !sealed && !values.contains("(ref)");
    let mut out = Vec::new();
    if plain {
        let remove = |diagnostics: Option<Vec<Diagnostic>>, title: &str, kind| {
            let mut changes = HashMap::new();
            changes.insert(
                uri.clone(),
                vec![TextEdit {
                    range: d.lines.range(&d.text, f.name_end, f.values_end, enc),
                    new_text: String::new(),
                }],
            );
            CodeActionOrCommand::CodeAction(CodeAction {
                title: title.to_owned(),
                kind: Some(kind),
                is_preferred: diagnostics.as_ref().map(|_| true),
                diagnostics,
                edit: Some(WorkspaceEdit {
                    changes: Some(changes),
                    ..Default::default()
                }),
                command: Some(command("Set value…", SET_VALUE)),
                ..Default::default()
            })
        };
        let flagged: Vec<Diagnostic> = p
            .context
            .diagnostics
            .iter()
            .filter(|x| {
                let code = match &x.code {
                    Some(NumberOrString::String(c)) => c.as_str(),
                    _ => "",
                };
                let o = d.lines.offset(&d.text, x.range.start, enc);
                matches!(code, "SKEL-W101" | "SKEL-W102") && f.start <= o && o <= f.end
            })
            .cloned()
            .collect();
        match flagged.first().and_then(|x| x.code.clone()) {
            Some(NumberOrString::String(c)) if c == "SKEL-W101" => out.push(remove(
                Some(flagged),
                "Seal it (paste the value again)",
                CodeActionKind::QUICKFIX,
            )),
            Some(_) => out.push(remove(
                Some(flagged),
                "Make this a sealed field",
                CodeActionKind::QUICKFIX,
            )),
            None => out.push(remove(
                None,
                "Make this a sealed field",
                CodeActionKind::REFACTOR_REWRITE,
            )),
        }
        return out;
    }
    let action = |title: &str, cmd: &str| {
        CodeActionOrCommand::CodeAction(CodeAction {
            title: title.to_owned(),
            kind: Some(CodeActionKind::REFACTOR_REWRITE),
            command: Some(command(title, cmd)),
            ..Default::default()
        })
    };
    out.push(action("Set value…", SET_VALUE));
    if field_recipe(d, &f.item, &f.field).is_some() {
        out.push(action("Generate now", GENERATE));
    }
    out
}

/// `url` fields open as links only in your own vaults (E8): a link in a
/// file from elsewhere could point anywhere.
fn links(d: &Doc, meta: Option<&Meta>, enc: Encoding) -> Vec<DocumentLink> {
    let own = matches!(meta, Some(Meta::Ready(m)) if m.known);
    if !own || !sealable(d) {
        return Vec::new();
    }
    let Some(v) = d.vault_file() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for f in d.analysis.fields.iter().filter(|f| f.field == "url") {
        let Some(field) = v.item(&f.item).and_then(|i| i.field(&f.field)) else {
            continue;
        };
        let Some(Value::String(url)) = field.values.first() else {
            continue;
        };
        if !(url.starts_with("https://") || url.starts_with("http://")) {
            continue;
        }
        let Ok(target) = url.parse::<Uri>() else {
            continue;
        };
        let values = &d.text[f.name_end..f.values_end];
        let Some(q) = values.find('"') else { continue };
        let start = f.name_end + q;
        let end = crate::analysis::word_or_string(&d.text, start).min(f.values_end);
        out.push(DocumentLink {
            range: d.lines.range(&d.text, start, end, enc),
            target: Some(target),
            tooltip: None,
            data: None,
        });
    }
    out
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

/// `skeletal/sealedRanges`: where each sealed string is (quotes
/// included), so an editor extension can hide it behind its pill.
const SEALED_RANGES: &str = "skeletal/sealedRanges";

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct SealedRangesParams {
    text_document: lsp_types::TextDocumentIdentifier,
}

fn sealed_ranges(d: &Doc, enc: Encoding) -> Vec<lsp_types::Range> {
    if d.analysis.mode == Mode::TooBig {
        return Vec::new();
    }
    d.analysis
        .sealed
        .iter()
        .map(|s| d.lines.range(&d.text, s.text_start, s.end, enc))
        .collect()
}

fn pills(
    d: &Doc,
    meta: Option<&Meta>,
    enc: Encoding,
    now: i64,
    command: Option<&str>,
) -> Vec<InlayHint> {
    if d.analysis.mode == Mode::TooBig {
        return Vec::new();
    }
    d.analysis
        .sealed
        .iter()
        .map(|s| InlayHint {
            position: d.lines.position(&d.text, s.start, enc),
            label: pill_label(
                pill_text(d, meta, s.item.as_deref(), s.field.as_deref(), now),
                command,
                meta,
                s,
            ),
            kind: None,
            text_edits: None,
            tooltip: None,
            padding_left: None,
            padding_right: Some(true),
            data: None,
        })
        .collect()
}

/// The pill, clickable when the client gave a command and skeletald knows
/// the field: the click opens it in Skeletal (the popup), by name only.
/// The path is built from skeletald's names (the vault's own name, a field
/// it has a record of), never from the file's text alone, so a file can't
/// make a pill open some other vault's field.
fn pill_label(
    text: String,
    command: Option<&str>,
    meta: Option<&Meta>,
    s: &crate::analysis::SealedSpan,
) -> InlayHintLabel {
    let resolved = match (meta, s.item.as_deref(), s.field.as_deref()) {
        (Some(Meta::Ready(m)), Some(item), Some(field)) if m.known => m
            .name
            .as_deref()
            .zip(m.fields.iter().find(|f| f.item == item && f.field == field)),
        _ => None,
    };
    let (Some(cmd), Some((vault, f))) = (command, resolved) else {
        return InlayHintLabel::String(text);
    };
    let path = format!("{vault}/{}#{}", f.item, f.field);
    InlayHintLabel::LabelParts(vec![lsp_types::InlayHintLabelPart {
        value: text,
        tooltip: Some(lsp_types::InlayHintLabelPartTooltip::String(format!(
            "Open {path} in Skeletal"
        ))),
        location: None,
        command: Some(Command {
            title: "Open in Skeletal".into(),
            command: cmd.to_owned(),
            arguments: Some(vec![serde_json::Value::String(path)]),
        }),
    }])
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
