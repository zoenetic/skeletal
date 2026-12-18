# Skeletal for Neovim

For Neovim 0.11 and later. Edit your Skeletal vault files (`*.skel.kdl`, `skeletal.kdl`) with `skel-lsp`:

- Each sealed value is concealed behind its pill (an inlay hint such as `•••••• · 128 bits · 3 days ago`). On the cursor line the sealed text shows, so you can still edit or delete it.
- `<leader>so` (or `:SkeletalOpen`) opens the sealed value on the cursor line in Skeletal's popup. Showing or copying happens there, never in the editor.
- Diagnostics, formatting, outline, completion, code actions, go to definition, references and rename come from the server.

The plugin holds no secrets and no logic of its own.

## Install

With any plugin manager, point it at `editors/nvim` in this repository. With lazy.nvim:

```lua
{ dir = "/path/to/skeletal/editors/nvim" }
```

Options go in `vim.g.skeletal` before the plugin loads, or in `require("skeletal").setup({...})`:

| Option | Default | |
|---|---|---|
| `server` | `{ "skel-lsp" }` | The language server command. |
| `popup` | `"skel-popup"` | What opening a pill runs, with `--item vault/item#field`. |
| `conceal` | `true` | Conceal sealed text behind its pill. |
| `keymap` | `"<leader>so"` | Opens the pill on the cursor line; `false` for none. |

The plugin reads these only from your own config. A cloned repo can change them only through `exrc`, which Neovim asks you to trust first.

## Test

```sh
cargo build -p skel-lsp
nvim --headless -u NONE -l test/run.lua "$PWD/../../target/debug/skel-lsp" "$(mktemp -d)"
```

Licence: MIT OR Apache-2.0, like the VS Code extension.
