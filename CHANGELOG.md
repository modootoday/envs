# Changelog

All notable changes to envs 1.0 and later are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/).

## Unreleased

## [1.4.1] - 2026-12-22

- **Rotation Status Legacy/Subset Evidence Distinction (`envs-cli`)**: Distinguished `never_issued` (`last_allow_at == null`) from `unknown_issued_version` (`last_allow_at != null` without per-key version evidence in `last_secret_versions`, e.g. pre-`broker-v1.2` exchanges or `--key` subset runs) in `envs broker rotation-status` (`envs.broker.rotation-status.v1`), keeping `summary.unknown_keys` scoped strictly to `unknown_current_version` and adding explicit `summary.unknown_issued_keys` (`0` preserved).

## [1.4.0] - 2026-12-22

- **Non-Destructive Legacy Policy Adoption (`envs-cli`)**: Added `envs broker policy adopt --file <manifest> (--policy-id <uuid> --binding-id <id> [--set <set>] | --adopt <binding_id>[:<set>]=<policy_uuid>...) [--dry-run] [--json]` (`broker-v1.2`) to attach `binding_id` and `policy_key` to pre-manifest `v1` broker policies in place while preserving `policy_id`, `reader_fingerprint`, `policy_version`, and catalog audit continuity.
- **Owner Batch Approvals & Broker Governance Telemetry (`envs-cli`)**: Added offline signed Owner approval bundles (`envs broker policy plan --out-approval-request`, `envs broker approval <sign|verify>`, `envs broker policy apply --approval-bundle` with `File::lock()` atomic consumption journal and tamper/expiry/replay guards), filtered `envs broker audit` (`--repo-id`, `--policy-id`, `--policy-version`, `--run-id`, `--result adopted`, `--since`, `--limit`), unused-policy reporting (`envs broker usage`), and secret version currency audit (`envs broker rotation-status`).

## [1.3.0] - 2026-12-22

- **Declarative Broker Policy Reconcile & 3-Way Doctor (`envs-cli`)**: Added `envs broker policy plan --file <manifest>` (strictly read-only JSON & zero-dependency TOML manifests, deterministic `plan_hash`), `envs broker policy apply --file <manifest> [--plan-hash <sha256:...>]` (ordered commit pipeline with idempotency journal, post-`prepare` lookup recovery, strict fail-closed uncertain halts `broker_prepare_uncertain`/`broker_commit_uncertain`/`broker_revoke_uncertain` with zero auto-revoke, `409 idempotency_conflict` journal retention, CAS `expected_policy_version`, colon-free `binding_id`/`set_name`, and selective Reader compensation), and `envs broker doctor [--file <manifest>] [--fix-orphans]` (1:1 `items[]` parity with top-level `undeclared_orphans[]` isolation and fail-closed Hub sync verification).
- **Secret-Free Catalog Inspection (`envs-cli`, `envs-store`)**: Added `envs catalog inspect [--set <name>] [--json]` (`envs.catalog.inspect.v1`), `PushLedger::summarize_targets`, and `docs/protocol/broker-v1.md` §7 (`broker-v1.1`).

## [1.2.0] - 2026-12-21

- **Official GitHub Actions OIDC Workload Broker CLI (`envs-cli`)**: Added `envs run --oidc github --catalog <uuid> --policy <uuid> --set <set> [--broker <url>] [--key <name>]... -- <cmd>` (stateless ephemeral X25519 challenge/exchange, Mode 2 HPKE capsule decryption, child-only secret injection stripping OIDC minting credentials and long-lived secret env vars, and exact child exit-code propagation) plus owner control-plane commands `envs broker <opt-in|policy|run|audit>` (`docs/protocol/broker-v1.md`).
- **HPKE Base Byte Sealing (`envs-crypto`)**: Added arbitrary-length `seal_bytes`, `open_bytes`, and `ephemeral_x25519_keypair` helpers for RFC 9180 Base HPKE (`X25519` + `HKDF-SHA256` + `ChaCha20Poly1305`) with cross-language test-vector parity.
- **Hub Client Error Parity (`envs-cli`)**: Updated `hub_client` to parse flat `{error, message}` error JSON responses alongside legacy error envelopes.

## [1.1.0] - 2026-12-21

- **Official Remote MCP Signing CLI (`envs-cli`)**: Added standard `<domain> <noun> <verb>` subcommands `envs mcp plan list | show | approve | reject` supporting `--json`, `--yes`/`-y`, `--dry-run`, bounded `--file <path|->` JSON/JSONL batches for 200+ repository onboarding, Ed25519 Owner challenge serialization parity, and terminal BiDi/control masking.
- **WASM Crypto & Batching Helpers (`envs-wasm`)**: Added deterministic `plan_hash_hex`, `verify_owner_signature`, `seal_with_aad` / `open_with_aad`, and 500-entry `chunk_entry_ranges` helpers with `wasm32-unknown-unknown` `getrandom` (`wasm_js`) support.

## [1.0.0] - 2026-12-20

General Availability release of `envs` 1.0 under the Apache License 2.0, completing the clean-room Rust implementation across CLI, Catalog v5, Hub v2, and release packaging:

- **Catalog v5 & CLI (`envs-cli`, `envs-store`, `envs-crypto`, `envs-core`)**: Signed hash-chained SQLite catalog log (`XChaCha20-Poly1305`, HKDF, Argon2id, HPKE recipient wraps, strict Ed25519), v1 identity files with OS keychain support, full CLI suite (`login`, `init`, `set`, `get`, `history`, `rollback`, `run`, `doctor`, `identity`, `grant`, `revoke`, `rotate`, `backup`, `restore`, `load`, `export`, `push`, `status`), and verified v4 import (`envs import v4`).
- **Luau Connector Host (`envs-lua`) & Ingest (`envs-ingest`)**: Budgeted Luau sandbox with HTTPS-only SSRF/DNS-rebinding defenses, `cloudflare-workers.luau`, `github-actions.luau`, `local.luau`, local `PushLedger` drift detection, and reference-tested file layout/expansion dialects.
- **Hub v2 & Server (`envs-server`)**: Signed Hub v2 catalog/entries/head HTTP & SQLite server, internal state snapshot/hydrate endpoints for stateless container runtimes, OIDC JWKS, SSRF-hardened webhooks, RFC 8628 OAuth Device Flow (`envs hub auth`), and `envs hub <auth|link|push|pull|status|refresh|schedule|oidc|webhook|audit>`.
- **Distribution & Provenance**: Multi-platform CLI binaries, npm packages (`@modootoday/envs`), Homebrew formula, and `ghcr.io/modootoday/envs-server` with Sigstore build provenance attestations and Ubuntu 22.04 (`GLIBC <= 2.35`, `GLIBCXX <= 3.4.30`) Linux ABI verification.

## [1.0.0-rc.3] - 2026-12-20

- Linux portability & ABI ceiling gate: build `linux-x64` and `linux-arm64` release binaries in
  `.github/workflows/release.yml` inside a pinned Ubuntu 22.04 container (`GLIBC <= 2.35`,
  `GLIBCXX <= 3.4.30`) and fail closed in CI if `readelf -d` / `objdump -p` detects unexpected
  libraries or ABI symbol versions above the baseline.

## [1.0.0-rc.2] - 2026-12-20

- CI/release fix: explicitly set `shell: bash` on the cross-platform `cargo build` step in
  `.github/workflows/release.yml` so Windows (`windows-2025`) expands `$TARGET` cleanly instead of
  running under PowerShell.

## [1.0.0-rc.1] - 2026-12-20

- `envs-lua`: Sandboxed Luau host with instruction/time/memory budgets, `SecretStore`/`SecretRef`
  handle isolation, HTTPS-only `HostContext` HTTP client with private-IP SSRF and DNS rebinding
  defenses, `cloudflare-workers.luau` (bulk and versioned modes with `wrangler` vars collision
  checks), `github-actions.luau` (repository, environment, and organization sealed secrets), and
  `local.luau` (`apply_local_export` for lossless `envs-ingest` updates).
- `envs-store`: Local `PushLedger` SQLite store (`push_ledger`) recording connector pushes and
  computing `DriftReport` (`in-sync`, `stale`, `missing`, `extra`) without storing secret plaintext,
  plus `Catalog::open_read_only` for read-only snapshot inspection.
- `envs-cli`: Full 1.0 command suite (`login`, `init`, `set`, `get`, `history`, `rollback`, `run`,
  `doctor`, `identity pubkey`, `grant`, `revoke`, `rotate`, `backup`, `restore`, `load`, `export`,
  `push`, `status`), hardened snapshot copy/restore verification, and exit code `3` drift
  reporting on `envs status --exit-code`.
- Packaging & release readiness: workspace version bumped to `1.0.0-rc.1`, deterministic
  Homebrew formula generator (`packaging/homebrew/generate-formula.mjs`) derived from `SHA256SUMS`,
  SemVer-validated `npm/pack.mjs`, and release automation (`release.yml`) for provenance-attested
  multi-platform CLI archives, npm tarballs, Homebrew formula, and `ghcr.io/modootoday/envs-server`.
- `envs-server` & Hub v2: Hub v2 server SQLite/HTTP API, OIDC JWKS and SSRF-hardened webhooks,
  internal state snapshot/hydrate endpoints, `packaging/docker/Dockerfile.server`, and
  `envs hub <auth|link|push|pull|status|refresh|schedule|oidc|webhook|audit>` with RFC 8628 OAuth
  Device Flow (`--token-stdin`, fail-closed `ENVS_HUB_BEARER_TOKEN`) and catalog registration /
  entitlement lease refresh.

- The 1.0 rewrite starts in this repository under the Apache License 2.0. The 0.x releases on npm
  (`@modootoday/envs` 0.1.0 to 0.6.0) are frozen and keep their original license.
- Rust workspace with the `envs` binary (`--version`, `--help`) and the crates later phases fill;
  CI runs format, clippy, tests on Linux, macOS and Windows, `cargo deny` and a wasm32 build.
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
  locked, durable trust records with the section 9.2 open order. Creating a catalog that fails
  after its file exists removes that file (never one put at the path since) and its trust
  record changes, so a retry at the same path works.
- Version 4 import (catalog-v5 section 12) in `envs-store`: a private copy of the 0.x file and
  its WAL, an allow-listed schema, unlock by `ENVS_KEK` or a 0.x recovery code, bad items
  skipped and reported, releases and pointer confirmed by the user, fresh recovery codes, and
  per-source counts and digests computed on both sides. `envs import v4 <catalog.db> --dry-run`
  runs it without writing. A write that fails at any step,
  creation included, removes the catalog it created (never a file someone else put at the
  path) and the trust record changes it made, so a retry at the same path works; if that
  removal fails too, the error names both. Time stays linear in the number of sources, releases and
  items. The copy lives in a private `envs-import-v4-<random>` directory under the system
  temporary directory, removed when the import ends; one left by a killed import holds the
  version 4 file as it was (secret values still encrypted) and is removed by the next import
  once it is a day old.
- Format section 12 clarified: the section 8 WAL refusal is for version 5 catalogs only (the
  copied `-wal` is applied, a `-journal` file is ignored, and the importer should ask the user to
  stop every 0.x writer first); the origin `release` is the position in the confirmed order,
  from 1; retired sources are imported; items with an unknown source or release, duplicates and
  malformed rows are also skipped and reported; only regular files of at most 256 MiB are read;
  virtual tables and hidden or generated columns are refused under every allowed name.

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
- Identity file format, version 1 (`docs/format/identity-v1.md`): an identity's X25519 and
  Ed25519 private keys in a fixed-width file, sealed under a passphrase (Argon2id with the
  catalog bounds, context `identity-file`) or plain. The private keys must reproduce the stored
  public keys; no fingerprint is stored. A plain file is refused in a location group or other
  can reach, or that another user owns, unless forced. Catalog format section 4 points to it.
- `envs-crypto` key providers: the `KeyProvider` trait (`unlock` returns the 32-byte key of
  one wrap, `describe` a non-secret label) with a recovery code, a passphrase, an identity and
  `ENVS_KEK` (version 4 only) provider, and the identity file encoder, decoder and loader.
  Debug output of every secret type is redacted. The version 4 import takes a key provider.
- `envs identity new [--plain | --force-plain] <path>` creates an identity file.
  `envs import v4 <catalog.db> --identity <file> --to <new catalog>` now writes: the identity
  file becomes the owner, the trust record goes to the local state directory (`ENVS_STATE_DIR`,
  which must be absolute, or the platform default), and the fresh recovery codes are printed
  once on standard output.
- `envs-ingest` profiles (`docs/layouts/profiles.md`): eleven built-in profiles as data
  (dotenv, dotenv-flow, Vite, Next.js, Compose, Wrangler, envs-scopes, direnv, systemd, Dev
  Containers, example), a resolver that plans which files each target reads in which order
  over a caller-supplied tree, a merge that returns every value with its origin (profile, path,
  dialect, lines; process; overlay; earlier target) and findings, and detection with evidence.
  Exposure prefixes (`VITE_`, `NEXT_PUBLIC_`) tag keys and never filter them. Behavior the
  reference source leaves open is refused or reported as unconfirmed and listed as a pending
  probe. 82 precedence cases under `tests/layouts/profiles`.
- Passphrases and recovery codes are read without echo from the terminal through `rpassword`
  7.5.5 (the CLI's only new dependency, with `rtoolbox`), or one per line from piped standard
  input; never from the arguments.
- `envs-ingest` layout dialects `compose` (compose-go 2.18.0), `compose-raw` (the docker/cli
  `--env-file` reader, Compose's `raw` format), `direnv-dotenv` (direnv 2.38.2) and `systemd`
  (`EnvironmentFile=`, systemd 262.2), each read as its reference reads it and printed back
  byte for byte, with rules in `docs/layouts/` and hand-derived conformance cases in
  `tests/layouts/`, checked against the reference at its pinned tag. A strict dialect refuses
  with `ParseError::Refused` (a line and a finding code, no input text) where its reference
  fails, including Compose template syntax errors (`invalid-template`) and systemd's size
  limits (`file-too-large`, `assignment-too-long`), or where envs cannot confirm the
  reference's reading. Values are the text before interpolation; nothing is expanded yet.
- OS keychain copy of an identity (identity file format, section 8): service `envs`, account
  `identity-v1:<fingerprint>`, secret the 136-byte plain identity file encoding. A convenience
  copy, never the only one. `envs identity keychain add [--force-plain] <identity file>` stores
  it after opening the file (deleting any old entry first, so a planted macOS item's access
  list is not kept; `Local` persistence on Windows, so it does not roam; reading it back), and
  notes when a sealed file's copy now opens without the passphrase.
  `envs identity keychain remove <fingerprint>`
  deletes it, and `--identity keychain:<fingerprint>` uses it where an identity file is taken;
  the reader decodes and checks the keys and refuses an entry whose fingerprint differs.
  Without a usable keychain (a headless machine or CI without a Secret Service session, a
  locked store, or a build without it) these commands fail and name the identity file,
  `ENVS_KEK` and recovery codes instead; nothing falls back silently. A store that does not
  answer (20 seconds to open it, 120 seconds for a call that may prompt), and a locked or
  cancelled macOS keychain, count as unavailable. On macOS the entry is written create-only,
  so an item planted between the delete and the write is refused rather than updated.
- The keychain uses `keyring` 4.2.0 and `keyring-core` 1.1.0 (`v1`: Keychain Services, the
  Windows Credential Manager, and the pure-Rust zbus Secret Service client on Linux; no tokio,
  no libdbus) behind the `envs-cli` feature `os-keychain`, on by default for the binary only;
  `envs-core`, `envs-crypto`, `envs-store` and `envs-wasm` do not depend on it.
- `envs-ingest` layout dialects `envrc-literal` and `devcontainer-json`. `envrc-literal`
  never runs an `.envrc`: it takes top-level `export NAME=WORD` lines whose word is literal
  (plain bytes, single-quoted runs, `\'`), and records `dotenv` and `dotenv_if_exists` calls
  with a literal path as includes (`Document::includes`) without reading them. Every other
  line is kept and reported as `not-readable`; an exported bash or direnv special name is
  reported as `special-variable`. A file that can make direnv load nothing (`exit`, `exec`,
  `trap`, `kill`, `strict_env`, `return` outside a function, or `set` turning on errexit,
  nounset or noexec, also after `builtin`, `command` or `eval`) is refused. Edits rewrite
  only taken lines, in single quotes with `'\''` where needed.
  `devcontainer-json` reads `containerEnv` and `remoteEnv` as the Dev Containers CLI 0.93.0
  reads them with jsonc-parser 3.3.1 (comments and trailing commas), keeps every byte, and
  leaves `${localEnv:...}` and the other variables as written; each entry records its object
  (`Entry::scope`); a `containerEnv` value with a control character is reported as
  `altered-by-tool`. Setting a key rewrites its string literal in each object that holds
  it; adding a key returns the new `EditError::Unsupported`. New finding codes:
  `not-readable`, `special-variable`, `invalid-json`, `invalid-value`, `altered-by-tool`. The conformance cases are checked against direnv's stdlib
  under bash 5.1, 5.2 and 5.3, and against jsonc-parser under Node.js.
- `envs-ingest` expansion stages (`Expansion`, `docs/layouts/expansion.md`): `none`,
  `dotenv-expand-10` (10.0.0, as Next.js bundles it), `dotenv-expand-13` (13.0.0; 12.0.2 and
  12.0.3 ship the same code, so `dotenv-expand-12` names it), `compose` (compose-go v2.18.0),
  `direnv` (v2.38.2) and `devcontainer` (CLI v0.93.0). A stage resolves references over an
  ordered list of parsed documents with an environment the caller supplies; the library never
  reads its own process environment, and systemd `EnvironmentFile=` does not expand. Command
  substitution is never run and `encrypted:` values are never decrypted: both stay literal
  and are reported. Every unresolved or refused point is a finding by unit, entry, line and
  code, never by text. A compose required variable that is missing, a reference cycle that
  never stops, and work past a bound linear in the input, shared by all units of a call, are
  refused. `HostContext` gives the host folders, the container id and, for direnv, the
  directory each file is read from (`PWD`). New finding codes:
  `unset-variable`, `required-variable`, `command-substitution`, `encrypted-value`,
  `container-variable`, `unresolved-variable`, `cyclic-reference`, `expansion-limit`,
  `reserved-name`. The conformance cases are checked against each reference at its pin.
- `tools/layouts/differential` and the `layouts-differential` workflow: on pull requests
  that touch `envs-ingest` or the corpus, GitHub Actions holds every reference-verified case
  in `tests/layouts` against the pinned references, regenerates the Node.js-read dialects,
  and fuzzes each dialect, edit and expansion stage against them (5000 inputs per target,
  seeded by the pull request). The probe is the unpublished example
  `envs-ingest/examples/layouts-probe.rs`; no published API changes.
