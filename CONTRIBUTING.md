# Contributing

Most code here is written by Claude and reviewed by Oz. Skeletal guards against
exactly the kind of agent that writes it, so these rules apply to every change
(security review I6 and I9).

- `main` is protected. Every change is a pull request with Oz's review.
- CI holds no secrets and runs with a read-only token. The one exception is
  the Claude review (`review.yml`), which holds only its Claude token, can
  comment on PRs, and never builds or runs PR code.
- Every new dependency is listed in the PR description with why it is needed.
  `cargo-deny` runs on every PR; `cargo-vet` follows once the crypto crates land.
- PRs that touch crypto in `skel-core`, anything in `skel-chip`, policy, or
  `.github/workflows` get the `security-review` label and a slower review.
- A gated feature ships with its guard in the same PR (I9).
- No real vault is in scope for the sessions that build Skeletal.
- Values never appear in logs, errors, test output or commit messages.

## Layout

| Crate | What | Licence |
|---|---|---|
| `skel-core` | file format, model, crypto, policy (no I/O) | MIT or Apache-2.0 |
| `skel-store` | store design and backends | MIT or Apache-2.0 |
| `skel-chip` | device keys (software now, TPM and FIDO2 later) | MIT or Apache-2.0 |
| `skel-proto` | service API types | MIT or Apache-2.0 |
| `skel-pick` | search and preview for the popups and `skel pick` | MIT or Apache-2.0 |
| `skeletald` | the Skeletal service (key holder) | AGPL-3.0 |
| `skel-cli` | the `skel` command | AGPL-3.0 |
| `skel-lsp` | the language server for editors | AGPL-3.0 |

## Checks

```
cargo fmt --all --check
cargo clippy --workspace --all-targets
cargo test --workspace
cargo deny check
nix flake check
```
