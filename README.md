# Skeletal

Secrets and password management for Linux.

Status: early development, not ready for real secrets.

## Search popup (COSMIC)

Press Ctrl+Shift+Space, type, and press Enter to copy. Skeletal's panel applet adds that shortcut the first time it runs, unless you already have a shortcut for `skel-popup` or the key is taken. Change or remove it in COSMIC Settings under Keyboard shortcuts; the applet won't add it back.

## Starting at login

`skeletald` is started by systemd: `skeletald.socket` listens from login,
so no other program can take the socket first, and `skeletald` starts on
first use.

- NixOS: add this flake's `nixosModules.default` and set
  `services.skeletal.enable = true;`.
- `nix profile install`:
  ```sh
  systemctl --user link ~/.nix-profile/share/systemd/user/skeletald.{socket,service}
  systemctl --user enable --now skeletald.socket
  ```
- Other packages install the units to `/usr/lib/systemd/user`; then
  `systemctl --user enable --now skeletald.socket`.

Without the socket unit, `skel` starts `skeletald` itself.

## Licences

- Libraries (`skel-core`, `skel-store`, `skel-chip`, `skel-proto`, `skel-pick`): MIT or Apache-2.0, at your choice. See `LICENSE-MIT` and `LICENSE-APACHE`.
- Programs (`skeletald`, `skel`, `skel-lsp`, `pam_skeletal`, desktop helpers, server): AGPL-3.0. See `LICENSE-AGPL`.
