# envs Hub Protocol, Version 2

Status: normative draft 1. This document defines the wire protocol, trust model, cryptographic bindings, authorization boundaries, and storage invariants for an `envs` Hub v2 server and its clients. The key words MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119.

An `envs` Hub v2 closes the withholding, pre-revoke fork, and stale-writer gaps documented in `docs/format/catalog-v5.md` section 1 without ever holding plaintext secrets, secret names, key names, data encryption keys (DEKs), wrap secrets, or passphrases.

---

## 1. Scope, Threat Model, and Zero-Knowledge Boundary

### 1.1 Zero-Knowledge Guarantee

A Hub v2 server is an untrusted, ciphertext-only relay and append-only compare-and-swap (CAS) sequencer for `catalog-v5` logs and sealed blobs.

The server MUST NEVER receive, store, index, or log:
- plaintext secret values, secret names, secret origins, version labels, or alias names/targets
- DEKs, wrap secrets, recovery codes, or user passphrases
- any decryption capability usable to open a sealed envelope or wrap

Note that `catalog-v5.md` section 1.1 treats `set_id` and set names inside sealed log entries as public structural metadata; Hub v2 control-plane APIs (`schedules`, `oidc_bindings`) key exclusively by opaque `set_id`.

Server-visible metadata is strictly bounded to:
- `catalog_id` (canonical UUIDv7) and `genesis_hash` (32-byte SHA-256 of the genesis entry)
- log entry metadata: `seq`, `entry_hash`, `prev_hash`, signer identity `fingerprint`, Ed25519 signature, timestamp, operation kind, and public `catalog-v5` fields (`docs/format/catalog-v5.md` section 1.1)
- sealed blob `SHA-256` digests, byte lengths, and opaque `set_id` associations for access scoping
- control-plane configuration: rotation schedules (keyed by opaque `set_id`), OIDC workload claim bindings, webhook endpoints (with write-only HMAC secrets), entitlement status, and audit logs

### 1.2 Client Trust Model

Clients MUST NOT treat the server as trusted for confidentiality or data integrity:
1. Every synced log entry MUST be verified locally by replaying `catalog-v5` rules from the pinned genesis entry (or a verified local checkpoint).
2. Hub responses (`GET /head`, `GET /entries`, `POST /entries`) include a server-signed **freshness receipt** (`hub-v2-receipt`, section 4). Clients verify receipts against an explicitly pinned `(hub_origin, hub_pubkey)` established by `envs hub link` — never via blind Trust-On-First-Use (TOFU) without explicit user pinning.
3. Receipt verification detects log rollback, withholding beyond the receipt age window, and server equivocation (split-view attacks).

---

## 2. Common Wire Primitives and Canonical Encodings

All cryptographic domain separation reuses `docs/format/catalog-v5.md` section 2:

```
lp(x)              = u32_be(len(x)) || x
ctx(kind, p1..pn)  = lp("envs:v5") || lp(kind) || lp(p1) || ... || lp(pn)
```

| Field | Wire / JSON Representation | Canonical Encoding & Validation Rules |
| --- | --- | --- |
| `catalog_id`, `set_id`, `event_id` | Lowercase hyphenated ASCII UUIDv7 (`36` chars `8-4-4-4-12`) | Hex digits MUST be lowercase `0-9a-f`; raw 16 bytes MUST satisfy RFC 9562 version nibble `7` and variant bits `10` (`(b[8] & 0xc0) == 0x80`). Servers MUST validate before any filesystem path join or SQLite lookup. |
| Raw UUIDv7 in `ctx` | Fixed `16` bytes | Big-endian 16-byte binary decoding of the canonical UUIDv7. |
| Timestamps | ASCII `YYYY-MM-DDTHH:MM:SS.sssZ` (`24` bytes) | UTC RFC 3339 millisecond precision, valid Gregorian date from year `0001`, seconds `00..=59`. Reject leap second `60`, non-UTC offsets, or missing fractional `.sss`. |
| Signer fingerprint | `52`-char lowercase RFC 4648 base32 | `base32(SHA-256(ctx("identity", x25519_public, ed25519_public)))`, without padding. |
| Digests & public keys | Lowercase ASCII hex | `64` chars for SHA-256 / Ed25519 public key; `128` chars for Ed25519 signatures. Uppercase hex MUST be rejected. |
| Ed25519 verification | Strict RFC 8032 (`SIG` in `catalog-v5`) | Reject `S >= L`, non-canonical `R` or `A`, small-order `R` or `A`, and `A` outside the prime-order subgroup; check `[S]B = R + [k]A`. |

---

## 3. Canonical Request Signing (`hub-v2-req`) & Fail-Closed Replay Defense

Identity-authenticated requests prove possession of an enrolled `catalog-v5` Ed25519 signing key without bearer tokens or long-lived server sessions.

### 3.1 Required Request Headers

| Header | Format | Constraint |
| --- | --- | --- |
| `X-Envs-Signer` | `52`-char lowercase base32 fingerprint | MUST match an active (non-removed) identity in the catalog (or genesis signer for `POST /v2/catalogs`). |
| `X-Envs-Timestamp` | `YYYY-MM-DDTHH:MM:SS.sssZ` (`24` bytes) | Server rejects clock skew `|server_now - timestamp| > 60s` with `401`. |
| `X-Envs-Nonce` | `16..=64` ASCII chars in `[A-Za-z0-9_-]` | Single-use within the replay window; validated against bounded replay cache. |
| `X-Envs-Signature` | `128`-char lowercase hex (`64` bytes) | Strict RFC 8032 Ed25519 signature over `hub-v2-req` input. |

### 3.2 Signing Input Construction

```
signing_input = ctx(
  "hub-v2-req",
  host_authority,
  method_upper,
  normalized_path,
  canonical_query,
  body_sha256_32b,
  timestamp_rfc3339,
  nonce,
  catalog_id_or_empty
)
```

Component rules:
1. **`host_authority`**: ASCII lowercase hostname (`1..=253` bytes, valid non-empty labels without leading/trailing `-`) with default HTTPS port `:443` stripped; any non-default port (`1..=65535`, no leading zeros) MUST be preserved. Bracketed IPv6 literals MUST be normalized to canonical lowercase RFC 5952 form (e.g., `[2001:0DB8::0001]:443` -> `[2001:db8::1]`, `[::1]:8443` -> `[::1]:8443`). Whitespace, userinfo (`@`), paths, or queries MUST be rejected with `400`. The authority MUST match the server's configured canonical public authority.
2. **`method_upper`**: Uppercase HTTP method (`GET`, `POST`, `PUT`, `DELETE`).
3. **`normalized_path`**:
   - MUST begin with `/`, contain ASCII printable bytes only, and omit `?` and `#`.
   - MUST NOT contain empty segments (`//`), backslashes (`\`), dot segments (`/.`, `/..`, `/./`, `/../`), percent-encoded slashes (`%2F`), backslashes (`%5C`), or NUL (`%00`).
   - Percent-escapes MUST use UPPERCASE hex (`%XX`) and MUST NOT encode RFC 3986 unreserved characters (`A-Z`, `a-z`, `0-9`, `-`, `.`, `_`, `~`).
   - Non-normalized paths MUST be rejected with `400` — servers MUST NOT silently normalize them before verification.
4. **`canonical_query`**:
   - If the request has no query component (or empty query), `canonical_query` is `""` (empty byte slice).
   - Otherwise, split the raw query string on `&`: reject empty pairs (leading `&`, trailing `&`, `&&`), non-ASCII/control bytes, `%00`, or malformed/lowercase percent-escapes (`%` MUST be followed by uppercase hex).
   - Split each pair at the first `=`; keys without `=` normalize to `k=`; reject empty keys.
   - Sort `(raw_key, raw_value)` pairs lexicographically by raw UTF-8/ASCII byte order (`(k.as_bytes(), v.as_bytes())`) and join with `&`.
5. **`body_sha256_32b`**: Raw 32-byte `SHA-256(request_body)` (for empty bodies, `SHA-256("")`).
6. **`timestamp_rfc3339`**: Exact 24 ASCII bytes of `X-Envs-Timestamp`.
7. **`nonce`**: Raw ASCII bytes of `X-Envs-Nonce`.
8. **`catalog_id_or_empty`**: Raw 16-byte big-endian UUIDv7 when the route targets `/v2/catalogs/{id}` or `/v2/catalogs/{id}/*`; empty `&[]` otherwise (e.g., `POST /v2/catalogs`).

### 3.3 Fail-Closed Nonce Cache and Post-Restart Replay Defense

- The replay deduplication key is `(signer_fingerprint, nonce)`.
- Nonce retention TTL MUST be `>= 120s` (covering the full `±60s` clock skew window).
- The nonce cache MUST be capacity-bounded and **fail closed (`503 Service Unavailable`)** when saturated — a server MUST NEVER evict an unexpired nonce to admit a new request.
- **Post-restart replay protection**: An in-memory nonce cache is lost across server restarts. Therefore, for mutating control-plane endpoints (`POST /v2/catalogs`, `PUT /v2/catalogs/{id}/schedules/{set_id}`, `POST /v2/catalogs/{id}/oidc-bindings`, `DELETE /v2/catalogs/{id}/oidc-bindings/{binding_id}`, `POST /v2/catalogs/{id}/webhooks`, `DELETE /v2/catalogs/{id}/webhooks/{webhook_id}`), the server MUST apply one of:
  1. **(Recommended)** Persist seen nonces (`expires_at >= now + 120s`) in `control.sqlite` inside a durable nonce table pruned after expiry, so restarts neither open a replay window nor block urgent owner revocations, OR
  2. During the full dual-skew post-restart window (`now < server_started_at + 120s`), reject requests whose `X-Envs-Timestamp <= server_started_at + 60s` with `503` + `Retry-After` so no forward-skewed request captured before restart can remain within `±60s` skew once accepted. (Note that Option 2 temporarily rejects control-plane mutations including owner `DELETE` revocations during the startup window.)
  Note: `POST /v2/catalogs/{id}/entries` is additionally protected against replay by `expected_head_seq`/`expected_head_hash` CAS.

---

## 4. Signed Freshness Receipts (`hub-v2-receipt`) & Equivocation Detection

Responses from `GET /v2/catalogs/{id}/head`, `GET /v2/catalogs/{id}/entries`, and `POST /v2/catalogs/{id}/entries` include a signed freshness receipt JSON object:

```json
{
  "hub_id": "hub-prod-us-1",
  "hub_origin": "https://hub.envs.example",
  "hub_key_id": "hub-k1",
  "catalog_id": "019b1234-5678-7abc-8def-0123456789ab",
  "genesis_hash": "<64 lowercase hex>",
  "head_seq": 5,
  "head_hash": "<64 lowercase hex>",
  "issued_at": "2026-12-19T18:00:00.000Z",
  "signature": "<128 lowercase hex>"
}
```

### 4.1 Receipt Signing Input

```
receipt_input = ctx(
  "hub-v2-receipt",
  hub_id,
  hub_origin,
  hub_key_id,
  catalog_id_16b,
  genesis_hash_32b,
  u64_be(head_seq),
  head_hash_32b,
  issued_at_rfc3339
)
```

Binding `hub_key_id` inside the signed payload prevents key-confusion attacks across overlapping hub keys.

### 4.2 Client Verification and Pinning Rules

When `envs hub link` connects a local catalog to a Hub v2 instance, the client stores the pinned `(hub_origin, hub_key_id, hub_ed25519_pubkey)` (and optional secondary overlap key during rotation) in `TrustRecord` v2 or a companion `<genesis>.hub.cbor` record.

On every receipt received during sync, pull, or push, the client MUST perform all checks below before trusting the state:
1. **Identity & Pin Match**: Verify `receipt.hub_origin == pinned_hub_origin`, resolve `receipt.hub_key_id` against the locally pinned active (or valid overlap) key for that hub, and verify the strict RFC 8032 Ed25519 signature over `receipt_input`.
2. **Catalog Match**: Verify `receipt.catalog_id` and `receipt.genesis_hash` match the local catalog.
3. **Anti-Rollback (Hard Stop)**: Check rollback before timestamp monotonicity: if `receipt.head_seq < last_seen_receipt.head_seq`, ABORT immediately with a rollback security error.
4. **Anti-Equivocation (Hard Stop)**: Check equivocation before timestamp monotonicity:
   - If `last_seen_receipt` is present with `receipt.head_seq == last_seen_receipt.head_seq` and `receipt.head_hash != last_seen_receipt.head_hash`, ABORT immediately with an equivocation error.
   - If the client has a verified local/replayed log entry at `seq == receipt.head_seq` whose `entry_hash != receipt.head_hash`, ABORT immediately with an equivocation error.
5. **Freshness & Monotonicity**: Verify `|client_now - receipt.issued_at| <= max_age` (default `300s`), and if a prior receipt was recorded (`last_seen_receipt`), verify `receipt.issued_at >= last_seen_receipt.issued_at`.

### 4.3 Hub Key Rotation Overlap

`GET /v2/health` publishes active and retiring verification keys (`[{"key_id", "ed25519_pubkey", "not_after"}]`). During an overlap window, clients linked to an earlier key MAY accept a new `hub_key_id` only if signed/endorsed by the previously pinned key or explicitly refreshed by the operator, and MUST enforce `not_after` expiration on retiring keys.

---

## 5. Gated Genesis, Incremental Verification, and Atomic Storage

### 5.1 Catalog Registration (`POST /v2/catalogs`)

To prevent unauthenticated storage exhaustion, `POST /v2/catalogs` requires BOTH:
1. Valid `hub-v2-req` identity headers signed by the genesis owner key inside the submitted entry, AND
2. A valid server registration or entitlement credential (`Authorization: Bearer <registration_token>` or hosted reverse-proxy entitlement assertion validated by the server).

The server decodes the submitted `genesis` CBOR entry using `envs-core` rules, verifies `catalog_id` matches the canonical UUIDv7 inside `genesis`, verifies `seq == 1` and strict signature validity, computes `genesis_hash`, initializes `<data_root>/v2/catalogs/<catalog_id>.sqlite` (3 tables: `meta`, `log`, `blobs`), and records the catalog in `<data_root>/v2/control.sqlite`. Duplicate genesis for the same `catalog_id` with identical bytes MAY return idempotent success or `409`; conflicting `genesis_hash` MUST return `409`.

### 5.2 Log Append (`POST /v2/catalogs/{id}/entries`)

Request body contains:
- `expected_head_seq` (`u64`) and `expected_head_hash` (64-char hex): CAS preconditions.
- `entries`: ordered non-empty array of canonical `catalog-v5` CBOR entry payloads (base64 or binary framing as negotiated).
- `blobs`: array of `{ sha256, bytes }` referenced by `version.add` / `alias.set` operations in `entries`.

Server verification & commit sequence:
1. Verify `request_body.len() <= MAX_REQUEST_BYTES` (default `4 MiB`, operator-configurable up to `64 MiB`; otherwise `413 Payload Too Large`).
2. Verify `hub-v2-req` signature, timestamp skew, nonce uniqueness, and catalog entitlement (`402 sync_paused` if paused).
3. Verify current catalog head matches `(expected_head_seq, expected_head_hash)`; on mismatch return `409 Conflict` including the current `hub-v2-receipt` so the client can fetch missed entries and rebase.
4. Authorize signer against `CatalogState` (active owner/writer role and set scope per `catalog-v5.md`).
5. Validate each appended entry incrementally in O(1) per entry using `catalog-v5` replay (`seq == prev + 1`, `prev_hash`, strict Ed25519 signature, valid op invariants, SHA-256 and byte length match every referenced blob).
6. Commit entries, referenced blobs, and updated `meta` (`head_seq`, `head_hash`) in a single SQLite `BEGIN IMMEDIATE ... COMMIT` transaction BEFORE mutating any in-memory `CatalogState` cache.

### 5.3 Blob Destruction and Forensic Caveat (`secure_delete`)

Per `docs/format/catalog-v5.md` lines 466–468:
- Catalog SQLite databases MUST enable `PRAGMA secure_delete = ON` so freed pages containing deleted sealed blobs are overwritten with zeros inside SQLite.
- Destroying a secret version removes its sealed blob from `blobs`; historical ciphertext MAY still persist on lower filesystem, SSD wear-leveling, WAL archive, or snapshot layers until underlying storage is rotated/wiped. Cryptographic erasure relies on rotating (`set.rotate` / `root.rotate`) and discarding DEKs.
- `GET /v2/catalogs/{id}/blobs/{hash}` MUST return `404 Not Found` identically for nonexistent hashes, destroyed blobs, and out-of-scope blobs.

---

## 6. Machine Workload Auth: OIDC Token Exchange & `set_scope`

Read-only CI/CD runners and serverless workloads MAY pull encrypted catalog entries and in-scope sealed blobs using `Authorization: Bearer <oidc_jwt>` on:
- `GET /v2/catalogs/{id}/head`
- `GET /v2/catalogs/{id}/entries`
- `GET /v2/catalogs/{id}/blobs/{hash}`

OIDC tokens MUST NOT be permitted on `POST /v2/catalogs/{id}/entries` or any control-plane endpoint (`PUT /v2/catalogs/{id}/schedules/{set_id}`, `GET|POST /v2/catalogs/{id}/oidc-bindings`, `DELETE /v2/catalogs/{id}/oidc-bindings/{binding_id}`, `GET|POST /v2/catalogs/{id}/webhooks`, `DELETE /v2/catalogs/{id}/webhooks/{webhook_id}`, `GET /v2/catalogs/{id}/audit`, `GET /v2/catalogs/{id}/metadata`).

### 6.1 Normative Provider Profiles

| Provider | Expected `iss` | Required Claim Matching |
| --- | --- | --- |
| **Cloudflare Workers (`oidc_tokens`)** | `https://oidc.cloudflare.com/accounts/<ACCOUNT_ID>` | Exact match (`StringEquals`) on `sub = worker:<WORKER_ID>` (or explicit preview `worker:<WORKER_ID>:preview:<PREVIEW_ID>`). NEVER use prefix/wildcard matching on `sub` so preview deployments cannot access production secrets. |
| **Cloudflare Workers (`federated_credentials`)** | `https://oidc.cloudflare.com/accounts/<ACCOUNT_ID>/federated` | Same exact `sub` rule (`worker:<WORKER_ID>` or explicit preview ID); enforce short lifetime (`exp - iat <= 300s` recommended). |
| **GitHub Actions** | `https://token.actions.githubusercontent.com` | MUST pin immutable numeric `repository_id` and `repository_owner_id` (not mutable `repository`/`repository_owner` slugs alone), plus exact `job_workflow_ref` and optional `environment`. |
| **Generic OIDC** | HTTPS issuer origin | Exact `sub` match + optional exact `custom_claims` map (`BTreeMap<String, String>`). |

### 6.2 JWT, Audience, and JWKS Verification Rules

1. **Algorithms**: Allow ONLY asymmetric algorithms `RS256`, `ES256`, and `EdDSA`. Reject `none`, `HS*`, or unsupported algorithms with `401`.
2. **Audience (`aud`)**: MUST contain an exact string match for `<hub_origin>/v2/catalogs/<catalog_id>` (reject tokens minted for other catalogs or origins).
3. **Time claims**: Reject missing `exp`; verify `now <= exp + 30s` and, if `nbf` is present, `now + 30s >= nbf`.
4. **Discovery & JWKS Caching**:
   - All fetches of `<iss>/.well-known/openid-configuration` and `jwks_uri` MUST pass the SSRF policy in section 8.
   - Cache JWKS keyed by `iss` with bounded TTL (`min(Cache-Control max-age, 3600s)`, floor `60s`).
   - On an unknown `kid`, rate-limit forced JWKS refreshes to at most once every `30s` per `iss`.

### 6.3 `set_scope` Authorization Boundary

Every OIDC binding specifies a non-empty `set_scope: [set_id, ...]` (canonical UUIDv7 values) and is strictly read-only. When servicing `GET /v2/catalogs/{id}/blobs/{hash}` for an OIDC bearer token, the server MUST confirm that `hash` is associated with at least one non-destroyed version whose `set_id` is in `binding.set_scope`. If `hash` belongs to another set, was destroyed, or does not exist, the server MUST return `404 Not Found` (preventing blob existence oracles).

---

## 7. Webhooks (`hub-v2-webhook`) & Audit Log

### 7.1 Webhook Management & Write-Only Secrets

- Owners manage webhooks via `GET|POST|DELETE /v2/catalogs/{id}/webhooks`.
- Every webhook URL MUST be `https://` and pass the SSRF host/DNS/IP checks in section 8 at registration time AND immediately before every delivery attempt.
- On `POST`, the server generates a 32-byte CSPRNG `webhook_secret`, returns it ONCE in the creation response, and stores it encrypted/write-only (`GET /webhooks` MUST NOT reveal or echo the secret).

### 7.2 Delivery Signature (`hub-v2-webhook`)

Delivery headers:
- `Content-Type: application/json`
- `X-Envs-Webhook-Event`: event type (e.g., `entry.appended`, `rotation.due`, `rotation.overdue`, `entitlement.paused`)
- `X-Envs-Webhook-Id`: canonical UUIDv7 `event_id` for receiver deduplication
- `X-Envs-Webhook-Timestamp`: UTC `YYYY-MM-DDTHH:MM:SS.sssZ`
- `X-Envs-Webhook-Signature`: `v1=<64 lowercase hex>`

Signature computation:

```
mac_bytes = HMAC-SHA256(
  key = webhook_secret_32b,
  msg = ctx("hub-v2-webhook", timestamp_rfc3339, raw_body_bytes)
)
header    = "v1=" || hex_lower(mac_bytes)
```

Receivers MUST verify `header` in constant time (`subtle::ConstantTimeEq`) over the decoded 32-byte MAC after validating `"v1="` prefix and 64 lowercase hex digits, enforce a timestamp replay window (recommended `±300s`), and deduplicate by `X-Envs-Webhook-Id`.

### 7.3 Non-Blocking Delivery Queue & Audit Log

- Webhook emission MUST enqueue onto a bounded asynchronous queue with fixed worker concurrency, bounded timeouts, exponential backoff retries, and drop counters recorded to telemetry/audit — sync endpoints MUST NOT block on webhook HTTP delivery.
- `GET /v2/catalogs/{id}/audit` provides owner-only paginated inspection of catalog access/control/delivery events stored in `control.sqlite` with configurable retention pruning and sanitized error messages.

---

## 8. Outbound HTTP & SSRF Protection Policy

All server-initiated outbound HTTP requests (OIDC discovery, JWKS retrieval, webhook delivery) MUST enforce every control below:

1. **HTTPS Only**: Scheme MUST be `https`. Reject URLs with embedded userinfo (`user:pass@`), non-HTTPS schemes, or control/whitespace characters.
2. **No Redirects**: Redirect following MUST be disabled (`3xx` treated as delivery/fetch error).
3. **DNS Pinning (Anti-Rebinding)**: Resolve DNS explicitly, validate **every** returned IP address against the deny list below, and connect directly to a validated IP address using TLS SNI + certificate verification against the original URL hostname.
4. **Resource Caps**: Enforce strict connect/request timeouts (e.g., `<= 5s`) and response body caps (e.g., `256 KiB` for OIDC metadata/JWKS, `16 KiB` for webhook responses).

### 8.1 Forbidden IPv4 CIDR Ranges

| CIDR | Description |
| --- | --- |
| `0.0.0.0/8` | Unspecified / "this network" |
| `10.0.0.0/8` | RFC 1918 private network |
| `100.64.0.0/10` | RFC 6598 CGNAT / shared address space |
| `127.0.0.0/8` | Loopback |
| `169.254.0.0/16` | Link-local & cloud metadata (`169.254.169.254`) |
| `172.16.0.0/12` | RFC 1918 private network |
| `192.0.0.0/24` | IETF protocol assignments |
| `192.0.2.0/24` | TEST-NET-1 documentation |
| `192.88.99.0/24` | Deprecated 6to4 relay anycast (RFC 7526) |
| `192.168.0.0/16` | RFC 1918 private network |
| `198.18.0.0/15` | Network benchmark testing |
| `198.51.100.0/24` | TEST-NET-2 documentation |
| `203.0.113.0/24` | TEST-NET-3 documentation |
| `224.0.0.0/4` | Multicast |
| `240.0.0.0/4` | Reserved & limited broadcast (`255.255.255.255/32`) |

### 8.2 Forbidden IPv6 CIDR Ranges

| CIDR | Description |
| --- | --- |
| `::/96` | Deprecated IPv4-compatible IPv6 (includes `::/128` unspecified and `::1/128` loopback) |
| `::ffff:0:0/96` | IPv4-mapped IPv6 (unconditionally blocked to prevent dual-stack bypass) |
| `::ffff:0:0:0/96` | RFC 2765 IPv4-translated SIIT prefix |
| `64:ff9b::/96` | RFC 6052 well-known NAT64 prefix |
| `64:ff9b:1::/48` | RFC 8215 local-use NAT64 prefix |
| `100::/64` | RFC 6666 discard-only prefix |
| `2001::/32` | RFC 4380 Teredo tunneling prefix |
| `2001:2::/48` | RFC 5180 IPv6 benchmarking prefix |
| `2001:db8::/32` | Documentation prefix |
| `2002::/16` | RFC 3056 6to4 prefix |
| `3fff::/20` | RFC 9637 documentation prefix |
| `fc00::/7` | Unique local addresses (ULA) |
| `fe80::/10` | Link-local unicast |
| `fec0::/10` | Deprecated site-local unicast (RFC 3879) |
| `ff00::/8` | Multicast |

---

## 9. HTTP API Endpoints, Error Codes, and Entitlement Pause

### 9.1 Endpoint Matrix

| Method & Path | Auth Mode | Allowed During `sync_paused` (`402`)? | Purpose |
| --- | --- | --- | --- |
| `GET /v2/health` | Unauthenticated | Yes | Returns `hub_id`, `hub_origin`, `protocol_version: 2`, active/overlap `hub_keys`. |
| `POST /v2/catalogs` | Identity + registration/entitlement | No (`402`) | Gated catalog creation from verified genesis CBOR. |
| `POST /v2/entitlements/refresh` | Dedicated internal/billing secret + catalog owner `hub-v2-req` signature | Yes | Updates catalog entitlement state; positioned outside `/v2/catalogs/{id}/*` so reverse proxies keep internal billing secret distinct from user auth while owner `hub-v2-req` (`catalog_id = None`, `body.catalog_id` in SHA-256 body) prevents cross-tenant pauses. |
| `GET /v2/catalogs/{id}/head` | Identity member or OIDC | Identity: **Yes** / OIDC: No (`402`) | Current head + signed `hub-v2-receipt`. |
| `GET /v2/catalogs/{id}/entries` | Identity member or OIDC | Identity: **Yes** / OIDC: No (`402`) | Paginated entries (`?after_seq=&limit=`, max `500`) + `hub-v2-receipt`. |
| `POST /v2/catalogs/{id}/entries` | Identity writer/owner | No (`402`) | CAS append (`expected_head_seq`/`expected_head_hash`) + atomic blobs + receipt. |
| `GET /v2/catalogs/{id}/blobs/{hash}` | Identity member or OIDC (`set_scope`) | Identity: **Yes** / OIDC: No (`402`) | Fetch sealed blob (`404` on missing, destroyed, or out-of-scope). |
| `GET /v2/catalogs/{id}/metadata` | Identity member | Yes | Schedules, head summary, and public catalog metadata (zero secrets). |
| `PUT /v2/catalogs/{id}/schedules/{set_id}` | Identity owner | No (`402`) | Set rotation interval / reminder schedule for `set_id`. |
| `GET /v2/catalogs/{id}/audit` | Identity owner | Yes | Paginated audit log for catalog events. |
| `GET /v2/catalogs/{id}/oidc-bindings` | Identity owner | Yes | List OIDC workload bindings. |
| `POST /v2/catalogs/{id}/oidc-bindings` | Identity owner | No (`402`) | Create OIDC workload binding (`set_scope`, provider claims). |
| `DELETE /v2/catalogs/{id}/oidc-bindings/{binding_id}` | Identity owner | **Yes** | Revoke an OIDC binding immediately, even when sync is paused. |
| `GET /v2/catalogs/{id}/webhooks` | Identity owner | Yes | List configured webhooks (secrets never returned). |
| `POST /v2/catalogs/{id}/webhooks` | Identity owner | No (`402`) | Register webhook URL + events; returns generated secret once. |
| `DELETE /v2/catalogs/{id}/webhooks/{webhook_id}` | Identity owner | **Yes** | Revoke a webhook immediately, even when sync is paused. |

### 9.2 Owner Safety Carve-Out During `402 sync_paused`

When a hosted catalog enters `sync_paused` (e.g., billing lapse):
- New writes (`POST /entries`, `PUT /schedules`, `POST /oidc-bindings`, `POST /webhooks`), new catalog creation (`POST /v2/catalogs`), and automated OIDC workload pulls MUST fail with `402 Payment Required` (`code: "sync_paused"`).
- Identity-authenticated reads (`GET /head`, `GET /entries`, `GET /blobs/{hash}`, `GET /metadata`, `GET /audit`, `GET /oidc-bindings`, `GET /webhooks`) and **owner `DELETE` revocations** (`DELETE /oidc-bindings/{binding_id}`, `DELETE /webhooks/{webhook_id}`) MUST remain permitted so owners can always export encrypted backups and revoke credentials.

### 9.3 Standard Error Envelope & Status Codes

Error responses MUST return `Content-Type: application/json`:

```json
{
  "error": {
    "code": "head_conflict",
    "message": "expected_head_seq does not match catalog head"
  }
}
```

| HTTP Status | Error `code` Examples | Trigger |
| --- | --- | --- |
| `400` | `invalid_request`, `invalid_uuid`, `invalid_path`, `invalid_cbor`, `ssrf_blocked` | Malformed header, non-normalized path, invalid UUIDv7, invalid CBOR/op, blocked webhook/OIDC URL. |
| `401` | `unauthorized`, `invalid_signature`, `expired_timestamp`, `invalid_oidc_token` | Missing/invalid `hub-v2-req` signature, skew `> 60s`, replayed nonce, invalid/expired OIDC JWT. |
| `402` | `sync_paused` | Hosted entitlement paused for writes or machine pulls. |
| `403` | `forbidden`, `role_required` | Valid signer lacks required catalog membership or owner/writer role. |
| `404` | `not_found` | Unknown catalog, missing blob, destroyed blob, or blob outside OIDC `set_scope`. |
| `409` | `head_conflict`, `already_exists` | CAS `expected_head_seq`/`expected_head_hash` mismatch (body includes current receipt), or duplicate conflicting id. |
| `413` | `payload_too_large` | Body exceeds `MAX_REQUEST_BYTES` (`4 MiB` default, up to `64 MiB`). |
| `429` | `rate_limited` | Per-IP / per-signer / per-catalog rate limit exceeded. |
| `503` | `service_unavailable`, `nonce_cache_saturated`, `startup_replay_guard`, `billing_unavailable` | Bounded nonce cache full, startup window replay guard, or upstream entitlement dependency failure (fail closed). |

---

## 10. Storage Layout & Hosted v4/v5 Coexistence

Hub v2 isolates its persistent state under `<data_root>/v2/` and MUST NOT share SQLite files with legacy v4 storage (`<data_root>/v1/`):
- `<data_root>/v2/control.sqlite`: catalog registry, entitlement state, schedules, OIDC bindings, webhooks (write-only encrypted secrets), audit log, and persistent control-plane nonces (`WAL` mode, `PRAGMA foreign_keys = ON`).
- `<data_root>/v2/catalogs/<catalog_id>.sqlite`: strict 3-table catalog database (`meta`, `log`, `blobs`) matching `docs/format/catalog-v5.md` with `journal_mode = DELETE` and `PRAGMA secure_delete = ON`.

When deployed behind a hosted reverse proxy (such as `apps/envs`), `/v2/*` routes directly to the internal `envs-server` listener:
- The proxy MUST forward `Host` (or canonical origin authority), `X-Envs-Signer`, `X-Envs-Timestamp`, `X-Envs-Nonce`, `X-Envs-Signature`, and `Authorization` without stripping or rewriting signed headers for `/v2/catalogs/*`.
- `POST /v2/entitlements/refresh` lives outside `/v2/catalogs/*` and requires **both** the internal shared service credential and an active `Role::Owner` `hub-v2-req` Ed25519 signature over `body.catalog_id` (`signing catalog_id` omitted) so neither unprivileged callers nor proxies without user signing authority can pause arbitrary tenants.

---

## 11. Test Vectors

`vectors/hub-v2/hub-v2-vectors.json` contains deterministic known-answer and negative vectors verified by `crates/envs-server/tests/vectors_hub_v2.rs`:
- **`request_signing`**: canonical signing inputs and strict Ed25519 verification for `POST /v2/catalogs` and `GET /v2/catalogs/{id}/entries` (`:443` stripping, non-default port retention, query parameter sorting), plus negative cases (tampered body/catalog_id, non-canonical `S >= L` signature, `..` traversal, `//`, lowercase `%xx`, unreserved `%XX`, invalid UUIDv7, invalid nonce, invalid timestamp).
- **`receipts`**: signed `hub-v2-receipt` vectors binding `hub_key_id`, plus negative cases (tampered `hub_key_id`, tampered `head_seq`, stale timestamp `> 300s`, sequence rollback, same-sequence equivocation, genesis mismatch).
- **`webhooks`**: `v1=<hex>` HMAC-SHA256 webhook vectors over `ctx("hub-v2-webhook", ...)` plus negative cases (tampered body/timestamp, uppercase hex, missing `v1=`, wrong secret).
- **`ssrf_ips`**: allow/deny matrix spanning RFC 1918, CGNAT `100.64.0.0/10`, cloud metadata `169.254.169.254`, IPv4-mapped `::ffff:0:0/96`, NAT64 `64:ff9b::/96` and `64:ff9b:1::/48`, ULA `fc00::/7`, link-local `fe80::/10`, multicast, documentation nets, and public Internet addresses.
