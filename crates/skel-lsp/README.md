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
