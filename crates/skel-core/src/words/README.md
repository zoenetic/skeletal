# Word lists

- `bip39-english.txt`: the 2048-word BIP-39 English list, used for recovery
  words and device-add check words (ADR-001 Q4). SHA-256
  `2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda`, the
  well-known hash of the upstream file. Taken from the `bip39` crate 3.0.0
  (CC0-1.0).
  Its BLAKE3 hash,
  `43afe08c75f902534cfd2a694bef11db381f4804cd3ef76cd05a8ad0d7199122`, is
  pinned by a test in `recovery.rs`.
