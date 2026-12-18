# Skeletal for VS Code

Edit your Skeletal vault files (`*.skel.kdl`, `skeletal.kdl`) in VS Code and its forks.

- Sealed values are hidden behind a pill such as `•••••• · 128 bits · 3 days ago`. On a line you're editing, the sealed text shows, so you can still delete or move it.
- Click a pill to open that field in Skeletal's popup. Showing or copying a value happens there, never in the editor.
- Diagnostics, formatting, outline, completion, actions (Set value…, Generate now, Seal it), go to definition, references and rename all come from `skel-lsp`.
- KDL highlighting and a file icon for Skeletal files.

The extension holds no secrets and no logic of its own: everything above is the language server's.

## Needs

`skel-lsp` and `skel-popup` on your `PATH`, and `skeletald` running for pills, actions and rename. Without skeletald the server still parses, formats and outlines.

## Settings

| Setting | Default | |
|---|---|---|
| `skeletal.server.path` | `skel-lsp` | The language server. |
| `skeletal.popup.path` | `skel-popup` | What a pill click runs, with `--item vault/item#field`. |
| `skeletal.hideSealed` | `true` | Hide sealed text behind its pill. |

In a folder you haven't trusted, pills don't open the popup, since that folder's files chose what they point at. A pill opens only a field skeletald knows in one of your vaults, and the popup asks with Skeletal's prompt before any copy or show.

The two paths can only be set in your user settings. A folder's `.vscode/settings.json` can't change them, so a cloned repo can't make the editor run another program.

## Build

```sh
npm ci --ignore-scripts
npm run check && npm test && npm run build
npx @vscode/vsce package   # a .vsix to install
```
