# Skeletal

Secrets and password management for Linux.

Status: early development, not ready for real secrets.

## Search popup (COSMIC)

Press Ctrl+Shift+Space, type, and press Enter to copy. Skeletal's panel applet adds that shortcut the first time it runs, unless you already have a shortcut for `skel-popup` or the key is taken. Change or remove it in COSMIC Settings under Keyboard shortcuts; the applet won't add it back.

## Licences

- Libraries (`skel-core`, `skel-store`, `skel-chip`, `skel-proto`, `skel-pick`): MIT or Apache-2.0, at your choice. See `LICENSE-MIT` and `LICENSE-APACHE`.
- Programs (`skeletald`, `skel`, `skel-lsp`, `pam_skeletal`, desktop helpers, server): AGPL-3.0. See `LICENSE-AGPL`.
