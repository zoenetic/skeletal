# skel-lsp

The Skeletal language server. Editing vault files in your own editor is how
you manage Skeletal; this server checks, explains, completes and formats
them. It never sees a secret: vault files hold only sealed text, and
anything typed into the editor is never logged or sent anywhere.

It claims:

| File | |
|---|---|
| `*.skel.kdl` starting with `vault` or `agents` | everything |
| `skeletal.kdl` | everything |
| `skeletal.lock.kdl` | read-only |

## Any editor

Run `skel-lsp` (stdio) for those files. Sealed values show as `••••••`
inlay hints and the `sealedValue` semantic token. The Skeletal extensions
for VS Code, Neovim and Zed add hidden ciphertext and click-to-open.

Code actions on a field in a vault file:

- **Set value…**: Skeletal opens its own prompt for the value (hidden,
  paste allowed) and the editor gets back only `(sealed)"…"`.
- **Generate now**: from the field's `generate` recipe. Replacing a value
  asks first.
- **Seal it** / **Make this a sealed field**: for a plain value. The plain
  text is removed and Set value opens, so you paste it again there; what
  you typed in the editor is never sent anywhere.

Saving the file tells Skeletal to record what you sealed. Other changes,
such as a new `(ref)` or a removed secret, wait for you to accept them.

An item changed outside Skeletal (by hand in another editor, a merge, a
rollback) gets a warning, `SKEL-L106`, on its name, and Skeletal won't use
its values. **Accept these changes…** on it opens Skeletal's own prompt,
which lists what changed by name; yes trusts the item as the file has it.
A sealed value is accepted only if it was sealed for that same field, and
is sealed again at a new version. Accepting works on the saved file, so
save first: the prompt lists what's on disk, not unsaved edits.

Helix (`languages.toml`):

```toml
[language-server.skel-lsp]
command = "skel-lsp"

[[language]]
name = "skeletal"
scope = "source.skeletal"
file-types = [{ glob = "*.skel.kdl" }, { glob = "skeletal.kdl" }, { glob = "skeletal.lock.kdl" }]
language-servers = ["skel-lsp"]
grammar = "kdl"
```

Neovim (0.11+), before the plugin exists:

```lua
vim.filetype.add({ pattern = { [".*%.skel%.kdl"] = "skeletal" },
                   filename = { ["skeletal.kdl"] = "skeletal", ["skeletal.lock.kdl"] = "skeletal" } })
vim.lsp.config("skel_lsp", { cmd = { "skel-lsp" }, filetypes = { "skeletal" } })
vim.lsp.enable("skel_lsp")
```

Emacs (eglot):

```elisp
(add-to-list 'auto-mode-alist '("\\.skel\\.kdl\\'" . kdl-mode))
(add-to-list 'eglot-server-programs '(kdl-mode . ("skel-lsp")))
```

## Navigation

- **Go to definition** on a `(ref)"vault/item#field"` opens that field (or
  item) in its vault file.
- **Find references** on a `(ref)`, or on an item or field in a vault
  file, lists every `(ref)` to it.
- Both look in open files first (unsaved text included), then in your
  home vault files (`~/.skeletal/*.skel.kdl`, or `$SKELETAL_HOME`) and in
  `*.skel.kdl` and `skeletal.kdl` at the top of each workspace folder.
  Nothing deeper is read, and symlinks are skipped.
- Your home vault files are searched before workspace files, but a file
  in a cloned repo can still declare a vault of the same name: definition
  shows where a name is declared, not that it's your vault. Navigation
  never shows values.
- A `url` field is a clickable link only in your own vaults (a file
  from elsewhere could point anywhere).
- **Rename** on an item's name in one of your vault files renames it
  through Skeletal: its own prompt asks first, the item's values are
  sealed again under the new name (the name is part of each sealed
  value), and refs to it in your vaults follow. Save your open vault
  files first; the editor then gets the new files. `skel mv` does the
  same from the terminal.

## Editor extensions

The Skeletal extensions (`editors/`) talk plain LSP plus two small things:

- `initializationOptions.pillCommand`: a client command name (letters, digits, `.`, `_`, `-`). Pills then come as one clickable label part that runs it with the field's `vault/item#field`. The extension opens that field in `skel-popup --item`.
- `skeletal/sealedRanges` (`{ textDocument }` to a list of ranges): where each sealed string is, quotes included, so the extension can hide it behind its pill.

Neither carries a value: names and places only.
