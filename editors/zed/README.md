# Skeletal for Zed

Edit your Skeletal vault files (`*.skel.kdl`, `skeletal.kdl`) in Zed with `skel-lsp`:

- Sealed values show the server's pill as an inlay hint (`•••••• · 128 bits · 3 days ago`). Turn on inlay hints in Zed's settings (`"inlay_hints": { "enabled": true }`).
- Diagnostics, formatting, outline, completion, code actions, go to definition, references and rename come from the server.
- KDL v2 highlighting from tree-sitter-kdl.

The extension holds no secrets and no logic of its own. It finds `skel-lsp` on your `PATH`.

## What Zed can't do yet

Zed's extension API has no way to hide text or make an inlay hint open a program. So the sealed text stays visible next to its pill, and opening a value in Skeletal's popup goes through the popup's own hotkey. Both can follow when Zed adds the API.

## Install for development

In Zed: Extensions, then "Install Dev Extension", and pick `editors/zed`. Zed builds it for `wasm32-wasip2`.

Licence: MIT OR Apache-2.0.
