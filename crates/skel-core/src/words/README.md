# Word lists

- `bip39-english.txt`: the 2048-word BIP-39 English list, used for recovery
  words and device-add check words (ADR-001 Q4). SHA-256
  `2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda`, the
  well-known hash of the upstream file. Taken from the `bip39` crate 3.0.0
  (CC0-1.0).
  Its BLAKE3 hash,
  `43afe08c75f902534cfd2a694bef11db381f4804cd3ef76cd05a8ad0d7199122`, is
  pinned by a test in `recovery.rs`.
- `eff-large.txt`: the EFF large wordlist (7,776 words), used for generated
  passphrases (`words=N`, SPEC-001 4.3). By the Electronic Frontier
  Foundation, CC BY 3.0 US
  (https://www.eff.org/deeplinks/2016/07/new-wordlists-random-passphrases).
  Words only, dice numbers dropped; checked to be 7,776 unique sorted words
  with dice numbers 11111 to 66666 in order. SHA-256 of this file
  `6d557f0693958fb5e650b68b5bee585eb82cf4da32965505c789e924743bc522`.
  Extracted from the `eff-wordlist` crate 1.0.3 (eff.org was unreachable
  from the build machine); worth re-checking against eff.org.
  Its BLAKE3 hash,
  `af809c5955286a77b5e182b5916ae659e3a675cbbb58f65deb41fc1ed170acb9`, is
  pinned by a test in `generate.rs`.
