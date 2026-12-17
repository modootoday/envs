# Changelog

All notable changes to envs 1.0 and later are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/).

## Unreleased

- The 1.0 rewrite starts in this repository under the Apache License 2.0. The 0.x releases on npm
  (`@modootoday/envs` 0.1.0 to 0.6.0) are frozen and keep their original license.
- Rust workspace with the `envs` binary (`--version`, `--help`) and the crates later phases fill;
  CI runs format, clippy, tests on Linux, macOS and Windows, `cargo deny` and a wasm32 build.
- Release dry run (`release` workflow, manual): binaries for Linux x64/arm64, macOS arm64/x64
  and Windows x64 with build provenance, SHA-256 sums, and the npm installer plus per-platform
  packages packed but not published.
- Catalog format version 5 specification (`docs/format/catalog-v5.md`): a signed, hash-chained
  operation log with sealed blobs, and the version 4 import rules. Version 4 known-answer
  vectors made by envs 0.6.0 (`vectors/v4`) and their generator (`tools/vectors/v4`).
- `envs-crypto`: the version 5 envelope (XChaCha20-Poly1305), `ctx` domain separation, HKDF,
  HMAC, Argon2id with bounded costs, HPKE recipient wraps, Ed25519 identities verified strictly
  with canonical prime-order keys, recovery codes and passphrases, and a version 4 reader that
  opens every 0.6.0 vector.
- `envs-core`: deterministic CBOR (RFC 8949 section 4.2.1) for the shapes the catalog uses, the
  version 5 entry and its operations, and the text and id rules of the format's section 2.
  `envs-crypto`: the version 5 key schedule (`use_key`, `dek_commit`, `name_mac`), every
  sealing context, the entry signing input and hash, and payload padding.
- `envs-store`: the version 5 catalog file on SQLite with the section 8 hardening, a replay of
  every operation rule that keeps replay failures apart from read failures, the section 7.5 read
  path, a writer for every operation (a rotation refuses over unreadable live secrets unless the
  caller allows destroying them), and
  locked, durable trust records with the section 9.2 open order.
- Version 5 known-answer vectors (`vectors/v5/v5-vectors.json`) for every `ctx` construction,
  fingerprints, `use_key`, `dek_commit`, `name_mac`, padding, `normalise`, times, deterministic
  CBOR, envelopes, HPKE wraps with a fixed ephemeral key, password wraps, strict Ed25519, entry
  signatures and hashes, and a replayed two-entry catalog. Padding, `normalise`, times, CBOR,
  envelopes, both wraps, signatures and the catalog also carry refused cases, built where possible
  so that only the rule they name refuses them. The `envs-store` test `vectors_v5` checks them
  and, with `ENVS_WRITE_VECTORS=1`, rewrites them.
- Format version 5, section 2: strict Ed25519 verification now also names an `A` outside the
  prime-order subgroup as refused. Section 4 already required it of every key in the log, so no
  valid catalog changes; a verifier built from section 2 alone no longer accepts a mixed-order
  key whose signature passes the cofactorless equation.
