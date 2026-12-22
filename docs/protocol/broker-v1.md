# envs Workload Key Broker Protocol, Version 1 (`broker-v1`)

Status: normative draft 1. This document defines the wire protocol, cryptographic capsule, opt-in boundary, policy anti-rollback rules, OIDC workload verification, revocation/cancellation controls, and threat model for the Official `envs` GitHub Actions OIDC Workload Broker (`https://broker.envs.build`, Option 1 + Mode 2). The key words `MUST`, `MUST NOT`, `SHOULD`, `MAY` are used as in RFC 2119.

---

## 1. Relationship to Hub v2 (`api.envs.build`) & Trust Boundary

1. **Hub v2 Zero-Knowledge Preservation**: `https://api.envs.build` (`docs/protocol/hub-v2.md`) MUST remain a strictly ciphertext-only, zero-knowledge relay. Nothing in `broker-v1` alters `hub-v2.md` §1.1 or §6.
2. **No Automatic Authority from Hub OIDC Bindings**: Existing Hub v2 read-only `oidc_bindings` (`GET /head`, `GET /entries`, `GET /blobs/{hash}`) grant zero authority to decrypt secrets and MUST NOT enable broker exchanges.
3. **Explicit Opt-In & Dedicated `reader` Identity**:
   - A catalog participates in `broker-v1` ONLY when an active catalog `owner` explicitly enables opt-in via `POST /v1/catalogs/{catalog_id}/opt-in` signed with `broker-v1-req`.
   - Each broker policy uses a dedicated per-policy `reader` Identity (`identity.add` with `role = reader` + `set.grant` on a single set). The Broker MUST reject `owner` or `writer` identities during policy registration (`400 invalid_request`).
   - Consumers SHOULD separate CI-exposed secrets into dedicated sets (e.g., `ci-*`) rather than delegating broad operational sets.
4. **Honest Confidentiality Boundary (Mode 2)**:
   - When a catalog opts into Mode 2 (`allowed_keys[]` individual-key filtering), the isolated Broker (`broker.envs.build` Worker + DO SQLite) transiently decrypts only active `enabled` values in opt-in sets inside WASM/Worker isolate RAM for milliseconds and re-seals them to `pk_job`.
   - Therefore, while `api.envs.build` preserves full Zero-Knowledge, an opt-in set's confidentiality depends on the Broker isolate and Broker KEK (not extended to `owner` keys, un-delegated sets, or Hub v2 storage).
   - **Broker Compromise Blast Radius**: A full compromise of the Broker exposes sealed `reader` keys for opted-in policies (read access to currently valid versions in those delegated sets only; no catalog writes, no `RK` root access, no non-opted sets). Recovery requires revoking affected `reader` identities via `envs revoke` + `set.rotate`, rotating the Broker KEK, and rotating the exposed downstream secret values.

---

## 2. Canonical Request Signing (`broker-v1-req`) & Policy Anti-Rollback

Control-plane endpoints (`/v1/catalogs/{id}/opt-in`, `/v1/catalogs/{id}/policies*`, `/v1/catalogs/{id}/runs/{run_id}/revoke`, `/v1/catalogs/{id}/audit`) require strict `Role::Owner` Ed25519 request authentication matching `hub-v2-req`:

### 2.1 Signing Input

```
lp(x)         = u32_be(len(x)) || x
ctx(k, p1..)  = lp("envs:v5") || lp(k) || lp(p1) || ... || lp(pn)

signing_input = ctx(
  "broker-v1-req",
  host_authority,
  method_upper,
  normalized_path,
  canonical_query,
  body_sha256_32b,
  timestamp_rfc3339,
  nonce,
  catalog_id_16b
)
```

Headers: `X-Envs-Signer` (52-char base32 fingerprint verified as an active `owner` via `api.envs.build` `hub-v2-receipt` replay), `X-Envs-Timestamp` (`±60s`), `X-Envs-Nonce` (`16..=64` ASCII `[A-Za-z0-9_-]`, persisted durably in DO SQLite `owner_nonces`), and `X-Envs-Signature` (128 lowercase hex strict RFC 8032 Ed25519).

- **Owner Proof on `opt-in enable`**: `POST /v1/catalogs/{id}/opt-in` MUST carry `acknowledge_mode2_trust_boundary: true`, `owner_x25519_hex`, `owner_ed25519_hex`, and the signed `catalog-v5` log `entries` (`[{ seq, entry_hash, entry_b64, signature }]`), plus `hub_receipt` when `hub-v2` verification is enforced, preventing third-party opt-in squatting on `catalog_id`.

### 2.2 Policy Integrity, Monotonic Versioning & Permanent Tombstones

To defeat tampering, duplicate replays, or rollback of deactivated/weakened policies:

- Every policy `(catalog_id, policy_id)` carries a strictly monotonic `policy_version: u64` starting at `1` and an immutable SHA-256 `policy_hash` over its canonical policy document.
- Every `PUT /v1/catalogs/{id}/policies/{policy_id}` MUST supply `expected_policy_version` (`0` for new creation, current `policy_version` for updates). Mismatches fail closed with `409 version_conflict`.
- Updating or creating a policy MUST NOT reuse an earlier `policy_version` or earlier `reader_fingerprint`.
- Revoking a policy (`DELETE /v1/catalogs/{id}/policies/{policy_id}`) writes `(catalog_id, policy_id, revoked_at, revoked_by)` into permanent `policy_tombstones`. Re-creating a policy under a tombstoned `policy_id` MUST fail with `409 policy_tombstoned`.
- Policy writes and revocations take effect immediately in the single-writer Durable Object (`revocation latency <= 1s`, zero read-cache staleness).

---

## 3. Ephemeral OIDC Challenge-Response Exchange (Mode 2)

### 3.1 Step 1: Issue Single-Use Challenge (`POST /v1/challenges`)

Unauthenticated endpoint protected by per-IP/per-catalog rate limits and bounded storage caps (fail closed with `429` / `503`):

Request JSON:
```json
{
  "catalog_id": "<UUIDv7>",
  "policy_id": "<UUIDv7>",
  "pk_job_x25519_hex": "<64 lowercase hex>",
  "set_name": "<set>",
  "requested_keys": ["KEY_A"]
}
```

Validation & persistence:
1. Validate `catalog_id` and `policy_id` as strict lowercase RFC 9562 UUIDv7, `pk_job_x25519_hex` as 32 valid non-low-order canonical X25519 bytes.
2. Verify catalog is opted in, policy exists (not tombstoned/revoked), policy `set_name` matches, and if `requested_keys` is supplied, every requested key is in `policy.allowed_keys`. Reject otherwise without issuing a challenge.
3. Generate `challenge_id` (UUIDv7), compute `pk_job_sha256` (lowercase hex), persist `{ challenge_id, catalog_id, policy_id, pk_job_sha256, issued_at_ms, expires_at_ms = now + 30_000, used = 0 }`, and return:

```json
{
  "challenge_id": "<UUIDv7>",
  "required_audience": "https://broker.envs.build/v1/exchange/<catalog_id>/<challenge_id>",
  "expires_at": "2026-12-21T10:00:30.000Z"
}
```

**Challenge TTL**: strictly `30 seconds`. Never accept an explicit TTL above `30s`.

### 3.2 Step 2: Atomic Exchange (`POST /v1/exchange`)

Request JSON:
```json
{
  "catalog_id": "<UUIDv7>",
  "challenge_id": "<UUIDv7>",
  "pk_job_x25519_hex": "<64 lowercase hex>",
  "oidc_jwt": "<JWT>",
  "requested_keys": ["KEY_A"]
}
```

Mandatory verification order (atomic DO transaction before decryption; fail-closed on any error with zero long-lived key fallback):

1. **Challenge Single-Use CAS & `pk_job` Binding**: Verify `challenge_id` exists, belongs to `catalog_id`, `now_ms <= expires_at_ms`, `used == 0`, and `sha256(pk_job_bytes) == pk_job_sha256`. Atomically mark `used = 1` in DO storage **before** releasing lock so concurrent races with the same `challenge_id` can succeed at most once (`409 challenge_used` for losers).
2. **JWT Signature, Issuer, Audience & Lifetime**:
   - Header `alg` MUST be one of `RS256`, `ES256`, `EdDSA` (`none`/`HS*`/`crit` rejected with `401`).
   - Signature verified against SSRF-safe cached JWKS from `https://token.actions.githubusercontent.com/.well-known/openid-configuration` (HTTPS only, no redirects, private/metadata IPs blocked, cooldown-bounded `kid` refresh).
   - `iss` MUST equal `https://token.actions.githubusercontent.com`.
   - `aud` MUST contain exact `<broker_origin>/v1/exchange/<catalog_id>/<challenge_id>`.
   - Reject missing `exp` or `iat`; require `now <= exp + 30s`, optional `nbf <= now + 30s`, and **`now - iat <= 60s`** (even if upstream GitHub token carries a longer `exp`).
   - **JWT Replay (`jti`)**: If `jti` is present, insert `(iss, jti, expires_at)` into durable `used_jtis`; duplicates fail with `401 jwt_replayed`. (Because `challenge_id` is already single-use in `aud`, missing `jti` tokens remain bound to `challenge_id` single-use.)
3. **Strict GitHub Actions Claims (A2)**:
   - Require exact integer/string match on numeric `repository_owner_id` and `repository_id`.
   - Require exact match (NO `*` wildcards) on `job_workflow_ref` (called workflow, e.g. `modootoday/x.ws.github/.github/workflows/deploy.yml@refs/heads/main`).
   - Require exact match on caller `workflow_ref` (or `workflow_ref` allowlist configured on policy) so reusable workflow callers are verified alongside callees.
   - Require exact match on `ref` (e.g. `refs/heads/main`).
   - Reject `event_name` in `pull_request` / `pull_request_target` / `pull_request_review` and reject cross-repo forks (`repository_id` != policy, `head_ref` external) unless explicitly allowlisted by policy.
   - If policy pins `environment` or `runner_environment` (e.g. `self-hosted`), enforce exact equality.
4. **Active Run Revocation Check (A5)**:
   - Compute `run_key = "${jwt.run_id}:${jwt.run_attempt ?? '1'}"`. If `(catalog_id, run_key)` or `(catalog_id, jwt.run_id)` appears in `revoked_runs`, fail with `403 run_revoked`.
5. **Hub v2 Pull, Receipt Pin Verification & Replay**:
   - Pull `/head`, `/entries`, and scoped `/blobs` from `api.envs.build` (`ENVS_HUB_SERVICE` or HTTPS).
   - Verify `hub-v2-receipt` Ed25519 signature against pinned hub pubkey + anti-rollback (`head_seq`) + anti-equivocation (`head_hash`). Reject on any tamper or mismatch (`503 hub_verification_failed`).
   - Replay `catalog-v5` log from genesis, verify `catalog_id` match and policy's `reader_fingerprint` still holds `role == "reader"` and holds `set_id` at current epoch. If revoked in catalog (`removed` or excluded from `set.rotate`), fail `403 reader_revoked`.
6. **Mode 2 Key-Filtered Decryption & HPKE Re-Sealing**:
   - Decrypt policy's `reader` X25519 key in Worker RAM using active `ENVS_BROKER_KEK_HEX` (with fallback to `ENVS_BROKER_KEK_PREV_HEX` during rotation), unwrap current `DEK(s, e)` (`prev_under_new` is unwrapped inside Broker RAM only when needed to read a current `enabled` version whose active alias or latest version resides in an earlier epoch after an unrelated `set.rotate`), and decrypt ONLY `enabled`, non-expired, non-destroyed `current` versions matching `effective_keys = intersection(policy.allowed_keys, requested_keys ?? policy.allowed_keys)`.
   - MUST NOT include `DEK(s, e)`, earlier epochs (`prev_under_new`), disabled/destroyed versions, or keys outside `effective_keys`.
   - Construct capsule plaintext JSON (`{ catalog_id, policy_id, policy_version, set_id, head_seq, head_hash, issued_at, expires_at, secrets: { "<KEY>": "<VALUE>" } }`), and seal using RFC 9180 Base HPKE (`KEM = 0x0020 DHKEM(X25519, HKDF-SHA256)`, `KDF = 0x0001 HKDF-SHA256`, `AEAD = 0x0003 ChaCha20-Poly1305`) with:

```
hpke_info = ctx(
  "broker-v1-capsule",
  catalog_id_16b,
  policy_id_16b,
  u64_be(policy_version),
  challenge_id_16b,
  pk_job_32b
)
```

   - Output `capsule = enc(32) || ciphertext_and_tag(len + 16)`.
   - Immediately zeroize `reader` secret key, `DEK`, use keys, plaintext secret values, and capsule plaintext bytes in `finally`.
7. **Sanitized Audit Log**:
   - Record `{ event_id, timestamp, catalog_id, policy_id, policy_version, challenge_id, run_id, run_attempt, repository_id, job_workflow_ref, workflow_ref, ref, result: "allow" | "deny" | "expired" | "revoked", reason_code, key_count }`.
   - MUST NEVER record `oidc_jwt`, `sk_job`, secret names/values, reader keys, KEKs, or raw headers.

---

## 4. Expiration, Run Cancellation & Revocation SLAs (A5)

- **Challenge TTL**: `30s`, single-use CAS.
- **OIDC Token Freshness**: `now - iat <= 60s`.
- **Policy Deactivation / Deletion SLA**: `<= 1s` (immediate single-DO commit; next `/v1/challenges` or `/v1/exchange` fails `403`).
- **Cancellation Detection**:
  1. GitHub App / Workflow Webhook (`POST /v1/webhooks/github`): verified with constant-time `X-Hub-Signature-256` HMAC-SHA256; on `workflow_run` / `workflow_job` `action == "completed"` with `conclusion == "cancelled"` or `status == "completed"`, immediately marks `(catalog_id, run_id)` revoked in `revoked_runs`.
  2. Operator / Hub Explicit Cancel (`POST /v1/catalogs/{id}/runs/{run_id}/revoke`): Owner-signed immediate revocation of a `run_id` / `run_attempt`.
  3. On runner-side failure/timeout/SIGINT/SIGTERM, `envs run` zeroes `sk_job` and decrypted env pairs before exit without writing to disk or `GITHUB_ENV`.
- **Retroactive Limit (Explicitly Stated)**: Once `envs run --oidc github` decrypts values in runner RAM and executes the child process, values present in the child process's `envp` cannot be retroactively wiped by remote policy deletion while that child process remains alive. Suspected credential exposure requires rotating the underlying downstream secret.

---

## 5. Cloudflare Quota Cap, KEK Rotation & Disaster Recovery

- **Incremental Infrastructure Cost**: `$0` within existing Cloudflare Workers Paid subscription (`10M` Worker requests/month, `1M` DO reads/writes included).
- **Hard Abuse & Cost Caps (Fail-Closed)**:
  - Fixed-window rate limits per IP and per `(catalog_id, policy_id)` enforced in DO storage (`429 rate_limited`).
  - Bounded SQLite retention: `challenges` pruned after expiry + 5m, `used_jtis` after `exp + 5m`, `owner_nonces` after `180s`, `revoked_runs` after `24h`, `audit_log` capped at 50,000 rows per DO.
- **KEK Rotation**: Configure `ENVS_BROKER_KEK_HEX` (new) alongside `ENVS_BROKER_KEK_PREV_HEX` (previous), re-wrap stored reader keys via admin maintenance or policy refresh, then remove `ENVS_BROKER_KEK_PREV_HEX`.
- **Disaster Recovery**: Broker stores no authoritative source-of-truth secrets (all secrets live encrypted in `api.envs.build` + local owner backups). If DO storage is lost, owners re-enable opt-in and re-register policies with fresh dedicated `reader` identities (or revoke stale identities on Hub v2).

---

## 6. CLI Contract & Backwards Compatibility

- Execution:
  `envs run --oidc github --catalog <uuid> --policy <uuid> --set <set> [--broker <url>] [--key <name>]... -- <command> [args...]`
- Management (`<domain> <noun> <verb>`):
  - `envs broker opt-in <status|enable --acknowledge-mode2|disable> ...`
  - `envs broker policy <list|create|show|revoke|plan|apply> ...`
  - `envs broker doctor [--file <manifest>] [--fix-orphans] ...`
  - `envs broker run revoke <run_id> [--attempt <n>] ...`
  - `envs broker audit [--limit <n>] ...`
  - `envs catalog inspect [--set <name>] [--json] ...`
- Compatibility: All `v1.0.0`, `v1.1.0`, and `v1.2.0` commands (`envs run --set <set>`, `envs hub *`, `mcp.envs.build`) remain 100% unchanged. Legacy `.env.d/` local mounts are unaffected and strictly preserved.

---

## 7. `broker-v1.1` Declarative Reconciliation, Idempotency & 3-Way Doctor (`envs v1.3.0`)

Extends `broker-v1` backward-compatibly (`adr:envs/20261221231637`):

1. **Manifest (`envs.broker.policy-manifest.v1`, JSON/TOML)**:
   - Root: `{ schema_version, catalog_id, policies[] }`.
   - Item: `{ binding_id, state ("present"|"absent"), expected_policy_version, owner_id, repo_id, workflow_ref, job_workflow_ref, git_ref, event_name, environment?, runner_environment, set_name, allowed_keys[] }`.
   - Normalized `policy_key = "{catalog_id}:{owner_id}:{repo_id}:{binding_id}:{set_name}"` (`binding_id` matches `^[a-z0-9][a-z0-9._-]{0,127}$` — colons forbidden so key splitting is bijective).
   - Strict pre-write validation rejects unknown fields, PR events, `*` wildcards, unpinned reusable workflows (`job_workflow_ref != workflow_ref` MUST end in `@<40-hex-sha>`), empty/duplicate `allowed_keys`, non-positive `owner_id`/`repo_id`, and duplicate `policy_key`.
   - Omission never deletes; revocation requires explicit `state: "absent"` matching `expected_policy_version`.

2. **Wire Extensions (`broker-v1-req` Owner Signed)**:
   - `POST /v1/catalogs/{id}/policies/prepare`: accepts `{ policy_id, policy_key, client_request_id, request_hash }`, deduplicating retries in DO SQLite `policy_requests` (`409 idempotency_conflict` on hash mismatch).
   - `PUT /v1/catalogs/{id}/policies/{policy_id}`: accepts `binding_id`, `policy_key`, `client_request_id`, `request_hash`; enforces `UNIQUE(catalog_id, policy_key)` (`409 policy_key_conflict`) and `policy_requests` idempotency.
   - `DELETE /v1/catalogs/{id}/policies/{policy_id}?expected_policy_version=<n>&client_request_id=<id>&request_hash=<hash>`: enforces CAS on revoke and idempotent `policy_requests` replay.
   - `GET /v1/catalogs/{id}/requests/{client_request_id}`: returns `{ found: true, status, policy_id, policy_key, policy_version, reader_fingerprint, request_hash, updated_at }` or `{ found: false }`.
   - `GET /v1/catalogs/{id}/prepared-readers`: lists non-secret prepared reader metadata.
   - `GET /v1/catalogs/{id}/policies?include_tombstones=1`: appends `tombstones[]` for 3-way reconciliation.

3. **Ordered Commit & Uncertain-Response Halt**:
   - `add` sequence: pre-validate -> `prepare` -> local `identity_add`+`set_grant` -> `hub push` + remote verification -> `PUT /policies/{id}`.
   - On response loss (`prepare`, `PUT`, or `DELETE`), CLI queries `GET /requests/{id}` (and `GET /policies/{id}`). If status remains unconfirmed (`unknown`), CLI halts immediately with **0 re-issuance and 0 auto-revocation** (`broker_state: "unknown"`, `result: "uncertain"`, `retryable: true`). Compensation revokes ONLY the newly created Reader of that request after positive non-commit or pre-commit failure confirmation.

4. **JSON Envelopes & Exit Codes**:
   - `envs broker policy plan|apply` and `envs broker doctor`: `schema_version` (`envs.broker.{plan,apply,doctor}.v1`), `catalog_id`, `catalog_head_seq`, `plan_hash`, `summary`, `items[]`, and (for `doctor`) `undeclared_orphans[]`.
   - `envs catalog inspect --json`: `envs.catalog.inspect.v1` non-secret metadata only.
   - Exit codes: `0` (settled/clean), `1` (conflict/uncertain/failed/drift, emitting JSON), `2` (usage or manifest schema validation error).

---

## 8. `broker-v1.2` Owner Batch Approvals, Filtered Audit, Usage & Rotation Status (`P1+P2`)

Extends `broker-v1.1` cleanly (`adr:envs/20261222040702`):

1. **Owner Batch Approval Artifacts (`envs.broker.approval-request.v1` / `envs.broker.approval-bundle.v1`)**:
   - `envs broker policy plan --file <manifest> --out-approval-request <req.json> [--ttl-seconds <n>]`: binds `manifest_hash = "sha256:" + hex(sha256(ctx("broker-v1.2-manifest", [canonical_manifest_json])))`, `plan_hash`, `catalog_head_seq`, and `expires_at` (default `1800`s, max `86400`s). Refuses to write an approval request when conflicts exist.
   - `envs broker approval sign --in <req.json> --out <bundle.json>`: verifies active `Owner` role in target catalog, confirms expiry, signs `ctx("broker-v1.2-approval", [canonical_request_json])` with Owner Ed25519 key, and writes `0600`.
   - `envs broker approval verify --in <bundle.json> [--file <manifest>]` & `envs broker policy apply --file <manifest> --approval-bundle <bundle.json>`: enforces Ed25519 signature, active `Owner` check, `now < expires_at`, `manifest_hash`, `plan_hash`, `catalog_head_seq`, and replay protection (`<state_dir>/broker-approvals/<catalog_id>.json`) before any mutation (`0` writes on mismatch).
2. **Audit Filtering & Secret Version Tracking**:
   - `POST /v1/exchange` stores `catalog_head_seq` and `secret_versions` (`{ key_name: integer_version }`, zero secret values) in `audit_log` for `allow` events.
   - `GET /v1/catalogs/{id}/audit` & `envs broker audit` accept `--repo-id`, `--policy-id`, `--policy-version`, `--run-id`, `--result`, `--since`, and `--limit`.
3. **Usage Analytics & Rotation Freshness**:
   - `GET /v1/catalogs/{id}/usage` & `envs broker usage` report per-policy / per-repository exchange counts, `last_allow_at`, `last_secret_versions`, and `unused` detection (`--unused-days` / `--unused-since`).
   - `envs broker rotation-status` joins `/usage` `last_allow_at` and `last_secret_versions` against local Catalog v5 active secret versions (`up_to_date | stale | never_issued | unknown_issued_version | missing_in_set | unknown_current_version`, with `summary.unknown_keys` strictly counting `unknown_current_version` and `summary.unknown_issued_keys` counting `last_allow_at != null && issued_version == null` explicitly) without printing or exporting secret plaintext.
4. **Legacy v1 Policy Adoption (`POST /v1/catalogs/{id}/policies/{policy_id}/adopt`)**:
   - Attaches `(binding_id, policy_key)` one-way onto an existing `broker-v1` policy (`binding_id = NULL`, `policy_key = NULL`) in place without generating a new `policy_id`, preparing a new `Reader`, bumping `policy_version`, or mutating Catalog v5 / Hub v2.
   - Fails closed with `409 policy_mismatch` if any permission field disagrees, `409 policy_already_adopted` once bound, `409 policy_key_conflict` on duplicate `policy_key`, `409 version_conflict` on stale `expected_policy_version`, and `403 forbidden` for `mcp_readonly`.
   - CLI: `envs broker policy adopt --file <manifest> (--policy-id <uuid> --binding-id <id> [--set <set>] | --adopt <binding_id>[:<set>]=<policy_uuid>...) [--dry-run] [--json]` (emits `envs.broker.adopt.v1`).
5. **Remote MCP Service Integration (`POST /v1/catalogs/{id}/policies/{policy_id}/revoke-approved`)**:
   - Authenticates read-only MCP delegate (`mcp_readonly`) via `broker-v1-req` headers while independently verifying the embedded Owner Ed25519 `PlanApprovalChallenge` signature, expiry, single-use nonce, and `expected_policy_version` CAS on `envs-broker`.
