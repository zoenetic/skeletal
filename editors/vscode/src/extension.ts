// Skeletal for VS Code: starts `skel-lsp`, hides sealed text behind the
// server's pills, and opens the popup when a pill is clicked. No secrets
// and no logic of its own (SPEC-005 §6, E9): what a pill says, where sealed
// text is and what a click opens all come from the server.

import { spawn } from "node:child_process";
import * as vscode from "vscode";
import {
  LanguageClient,
  type LanguageClientOptions,
  type Range as LspRange,
  type ServerOptions,
  State,
} from "vscode-languageclient/node";

import { openField } from "./open.ts";

const LANGUAGE = "skeletal";
const SEALED_RANGES = "skeletal/sealedRanges";

let client: LanguageClient | undefined;

// Sealed text out of sight; the pill (an inlay hint) stays.
const hidden = vscode.window.createTextEditorDecorationType({
  textDecoration: "none; display: none;",
});

export async function activate(context: vscode.ExtensionContext): Promise<void> {
  context.subscriptions.push(
    hidden,
    vscode.commands.registerCommand("skeletal.openField", (arg: unknown) =>
      openField(arg, {
        // An untrusted folder's files chose the path: no popup from them.
        trusted: vscode.workspace.isTrusted,
        popup:
          vscode.workspace.getConfiguration("skeletal").get<string>("popup.path") || "skel-popup",
        spawn,
        warn: (m) => void vscode.window.showWarningMessage(m),
      }),
    ),
    vscode.commands.registerCommand("skeletal.restartServer", restart),
    vscode.workspace.onDidChangeConfiguration((e) => {
      if (e.affectsConfiguration("skeletal.server.path")) {
        void restart();
      }
    }),
  );
  watchEditors(context);
  await restart();
}

// (Re)starts the server. A missing or crashing `skel-lsp` gets a warning,
// not a half-started extension. Calls run one at a time, so two restarts
// (the command, a setting change, activation) can't leave two servers.
let restarting: Promise<void> = Promise.resolve();
function restart(): Promise<void> {
  restarting = restarting.then(doRestart, doRestart);
  return restarting;
}

async function doRestart(): Promise<void> {
  const old = client;
  client = undefined;
  await old?.stop().catch(() => undefined);
  const c = startClient();
  c.onDidChangeState((e) => {
    if (e.newState === State.Running) {
      vscode.window.visibleTextEditors.forEach((ed) => void fetchRanges(ed.document));
    }
  });
  client = c;
  try {
    await c.start();
  } catch {
    void vscode.window.showWarningMessage(
      "Couldn't start skel-lsp. Is it installed? (Setting: skeletal.server.path)",
    );
  }
}

export async function deactivate(): Promise<void> {
  await restarting.catch(() => undefined);
  await client?.stop();
  client = undefined;
}

function startClient(): LanguageClient {
  // Machine scope: a folder's own settings can't swap the program.
  const command =
    vscode.workspace.getConfiguration("skeletal").get<string>("server.path") || "skel-lsp";
  const server: ServerOptions = { command, args: [] };
  const options: LanguageClientOptions = {
    documentSelector: [{ scheme: "file", language: LANGUAGE }],
    initializationOptions: { pillCommand: "skeletal.openField" },
  };
  return new LanguageClient("skeletal", "Skeletal", server, options);
}

// Where each editor's sealed text is, as the server last said.
const sealed = new Map<string, vscode.Range[]>();
const pending = new Map<string, ReturnType<typeof setTimeout>>();

function watchEditors(context: vscode.ExtensionContext): void {
  const refresh = (doc: vscode.TextDocument, delay: number) => {
    if (doc.languageId !== LANGUAGE || doc.uri.scheme !== "file") {
      return;
    }
    const key = doc.uri.toString();
    clearTimeout(pending.get(key));
    pending.set(
      key,
      setTimeout(() => {
        pending.delete(key);
        void fetchRanges(doc);
      }, delay),
    );
  };
  context.subscriptions.push(
    vscode.workspace.onDidOpenTextDocument((d) => refresh(d, 0)),
    vscode.workspace.onDidChangeTextDocument((e) => refresh(e.document, 150)),
    vscode.workspace.onDidCloseTextDocument((d) => sealed.delete(d.uri.toString())),
    vscode.window.onDidChangeVisibleTextEditors((es) => es.forEach((e) => refresh(e.document, 0))),
    vscode.window.onDidChangeTextEditorSelection((e) => paint(e.textEditor)),
    vscode.workspace.onDidChangeConfiguration((e) => {
      if (e.affectsConfiguration("skeletal.hideSealed")) {
        vscode.window.visibleTextEditors.forEach(paint);
      }
    }),
  );
  vscode.window.visibleTextEditors.forEach((e) => refresh(e.document, 0));
}

async function fetchRanges(doc: vscode.TextDocument): Promise<void> {
  if (!client?.isRunning()) {
    return;
  }
  const version = doc.version;
  let ranges: vscode.Range[] = [];
  try {
    const c = client;
    const got = await c.sendRequest<LspRange[] | null>(SEALED_RANGES, {
      textDocument: { uri: c.code2ProtocolConverter.asUri(doc.uri) },
    });
    ranges = (got ?? []).map((r) => c.protocol2CodeConverter.asRange(r));
  } catch {
    ranges = [];
  }
  // Typed into since: the next answer will do.
  if (doc.version !== version) {
    return;
  }
  sealed.set(doc.uri.toString(), ranges);
  for (const e of vscode.window.visibleTextEditors) {
    if (e.document === doc) {
      paint(e);
    }
  }
}

// Hides each sealed string, except on a line with a cursor or selection,
// so it can still be edited or deleted.
function paint(editor: vscode.TextEditor): void {
  if (editor.document.languageId !== LANGUAGE) {
    return;
  }
  const hide = vscode.workspace.getConfiguration("skeletal").get<boolean>("hideSealed", true);
  const ranges = hide ? sealed.get(editor.document.uri.toString()) ?? [] : [];
  const busy = editor.selections.map(
    (s) =>
      new vscode.Range(s.start.line, 0, s.end.line, Number.MAX_SAFE_INTEGER),
  );
  editor.setDecorations(
    hidden,
    ranges.filter((r) => !busy.some((b) => b.intersection(r) !== undefined)),
  );
}
