# envs catalog format, version 5

Status: draft 7. This document is normative for any implementation that reads or writes an envs
catalog. The key words MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119.

A version 5 catalog is a **signed, hash-chained log of operations** plus a store of sealed
blobs. The current state of the catalog (its identities, sets, keys, secrets, versions and
aliases) is defined only as the result of replaying the log from its first entry. An
implementation MAY keep derived tables or caches, but it MUST NOT trust anything that a replay,
or a checkpoint it verified itself (section 9.3), did not produce.

## 1. Threat model

A catalog holds the secrets of one project or person. It is a file that gets copied, synced and
backed up. The format protects against three parties:

- **A reader of the file with no key.** They learn only the metadata in section 1.1. If the
  catalog has a passphrase wrap, they can also test passphrase guesses offline, at the cost of
  one Argon2id call per guess (section 7.2).
- **A writer of the file with no key.** This is anyone who can change, replace, truncate or roll
  back the file: a sync service, a shared disk, a backup restore. A reader with a trust record
  (section 9.1) detects every change of theirs before a value is used, except those listed under
  "Not covered". They can also delete sealed blobs; that is detected but cannot be undone.
- **A revoked identity**: one set to `removed`, or left out of a set's wraps by a `set.rotate`.
  It keeps what it already read. It cannot open a value of the revoked scope sealed by a writer
  whose `last` is at or after the revoke. A reader whose `last` is at or after a `removed` revoke
  rejects anything the identity signs after it. After a non-owner is left out of a set's wraps,
  it rejects what that identity signs in that set.

Not covered:

- an attacker inside the process that holds an unlocked key
- host side channels
- **withholding**: a writer with no key can serve the log as it was at or after a reader's
  `last` and hide newer entries. The reader sees a valid but stale catalog.
- **pre-revoke forks**: a revoked identity can sign a branch that starts before its revoke. A
  reader whose `last` is before the revoke can accept that branch. Once a reader has seen both
  branches it stops (section 9.2) and never picks one by itself.
- **stale writers**: a writer whose `last` is before a revoke still seals under the keys it
  knows, and the revoked identity can open those values.
- **first use**: the first time a reader trusts a catalog, it cannot tell whether the log is the
  newest one (section 9.4).

A hub, described in a separate document, closes withholding, pre-revoke forks and stale writers
for shared catalogs.

Anyone who knows a recovery code or the passphrase can unlock the root key, and so every set.
They are owners in effect. When such a person leaves, the remaining owners MUST run a
`root.rotate` that drops those wraps.

### 1.1 Metadata visible without a key

- the catalog id, and every log entry's sequence, time, signer and operation types
- the public part of each operation:
  - identities, with their public keys, roles and identity labels, and who added them
  - set ids, set names and epochs
  - the wrap graph (which identity or method opens which set or the root) and the KDF parameters
  - secret ids, the set of each secret, version numbers, states, expiry and destroy times,
    padded payload lengths
  - which secrets had their aliases changed, when, and the padded length of their alias maps
- `name_mac` values. They stay the same within one set epoch and change when the set's epoch
  changes.

Hidden without a key: secret names, values, version labels, origins and alias names and targets.

## 2. Primitives and encodings

| Name | Definition |
| --- | --- |
| `AEAD` | XChaCha20-Poly1305 (draft-irtf-cfrg-xchacha-03): 32-byte key, 24-byte nonce, 16-byte tag |
| `AEAD_V4` | AES-256-GCM. Used only to read version 4 (section 12) |
| `H` | SHA-256 |
| `HKDF(ikm, info)` | HKDF-SHA256 (RFC 5869), empty salt, 32-byte output |
| `MAC` | HMAC-SHA256 |
| `HPKE` | RFC 9180 base mode: KEM 0x0020 DHKEM(X25519, HKDF-SHA256), KDF 0x0001, AEAD 0x0003 |
| `SIG` | Ed25519 (RFC 8032). Verification is strict: reject `S >= L`, a non-canonical encoding of `R` or `A`, a small-order `R` or `A`, and an `A` outside the prime-order subgroup (`[L]A` is not the identity point), then check the cofactorless equation `[S]B = R + [k]A` |
| `PWKDF` | Argon2id (RFC 9106), version 0x13, 32-byte output |
| `RAND(n)` | `n` bytes from the operating system CSPRNG |

- Integers in byte strings are big-endian. `u8`, `u32` and `u64` are fixed width.
- `lp(x) = u32(len(x)) || x`.
- `ctx(kind, p1, ..., pn) = lp("envs:v5") || lp(kind) || lp(p1) || ... || lp(pn)`. Every context,
  derivation input and signed message is built with `ctx`. Each `kind` is used for one purpose
  only.
- `vectors/v5/v5-vectors.json`, made by the reference implementation
  (`crates/envs-store/tests/vectors_v5`), holds known-answer vectors for every
  `ctx` construction, fingerprint, entry signature and hash, `use_key`, `dek_commit`, `name_mac`,
  envelope, HPKE wrap (with a fixed ephemeral key), password wrap, padding and `normalise`. It
  also holds negative cases: `S >= L`, non-canonical `R` and `A`, small-order and mixed-order
  `R` and `A`, non-deterministic CBOR, and invalid times. An implementation MUST reproduce
  every positive case and refuse every negative one. Refusal is normative; the fields that
  name the error, reason or lenient equation are informative and record what the reference
  implementation reports.
- Ids are UUIDv7, 16 bytes, with the version and variant bits of RFC 9562.
- Times are text matching `YYYY-MM-DDTHH:MM:SS.sssZ` exactly (RFC 3339, UTC, milliseconds),
  for example `2026-12-16T21:00:00.000Z`. The year is `0001` or later, the date MUST exist in the
  Gregorian calendar, and the seconds are `00` to `59`.
- Base32 is RFC 4648 lowercase without padding.
- Fingerprints are compared byte for byte in that form.
- Structures are deterministic CBOR (RFC 8949 section 4.2.1), with the shapes in Appendix A.
  A reader MUST reject:
  - anything that does not match Appendix A
  - any encoding that is not deterministic, any CBOR tag, and any indefinite length
  - a text string that is not valid UTF-8
  - trailing bytes after a structure
- Epochs, `m`, `t` and `p` MUST be below 2^32. Sequences and version numbers MUST be below 2^53.
- An identity label is at most 255 bytes. It is public, so a longer one is a replay failure.
- A secret name is 1 to 255 bytes matching `[A-Za-z_][A-Za-z0-9_.-]*`. An alias name matches
  `[a-z][a-z0-9_-]{0,62}`. Each key and each value of a payload's `labels` is at most 255 bytes.
  These rules, and the shape of `payload` and `aliases`, apply to decrypted content: breaking
  them is a read failure (section 6.1).
- "Characters" means Unicode code points.

## 3. Envelope

```
"ENVC" || u8(2) || u32(key_epoch) || u8(24) || nonce(24) || ciphertext_and_tag
```

- The format byte MUST be `2` and the nonce length `24`.
- The nonce MUST be a fresh `RAND(24)` for every seal.
- `key_epoch` is the epoch of the sealing key: the root epoch for keys under `RK`, the set epoch
  for keys derived from `DEK`, and `0` for keys derived from a passphrase or a code.
- The associated data is `header || context`, where `header` is the first 34 bytes.
- An envelope of a 32-byte key is 82 bytes.
- Every failure to open is one undifferentiated error.

## 4. Identities

- An identity is an X25519 key pair and an Ed25519 key pair. Its private keys are kept in an
  identity file, sealed under a passphrase or plain, as `docs/format/identity-v1.md` defines.
- `fingerprint = base32(H(ctx("identity", x25519_public, ed25519_public)))`, 52 characters. A
  reader always computes a fingerprint from the keys and never takes one from storage.
- Roles:
  - `owner`: changes trust, keys and sets, and writes in every set
  - `writer`: writes versions, states and aliases in the sets it holds (section 6)
  - `reader`: receives wraps, and signs nothing
  - `removed`: may do nothing. It is final: a removed identity never gets another role.
- `genesis` and `identity.add` check the keys, and a failed check is a replay failure:
  - The Ed25519 key MUST be a canonical encoding of a point that decodes, is not of small
    order, and is in the prime-order subgroup (`[L]A` is the identity point).
  - The X25519 key MUST have bit 255 clear, encode a `u` below `2^255 - 19`, and not be one of
    the points of small order.
  - Neither key may equal any public key, of either kind, of any earlier identity, removed ones
    included. Because both encodings are canonical, a byte comparison is enough.
- The genesis entry (section 5.3) defines the first owner.

## 5. The log

### 5.1 Entry

```
entry = [ catalog_id, seq, prev, time, signer, ops ]           (Appendix A)
sig   = SIG(signer_key, ctx("entry", cbor(entry)))
entry_hash = H(ctx("entry-hash", cbor(entry), sig))
```

- `catalog_id` is the same in every entry and equals the one in `meta`.
- `seq` starts at 1 and grows by exactly one.
- `prev` is the previous entry's `entry_hash`, or 32 zero bytes at `seq = 1`.
- `signer` is a fingerprint.
- An entry's operations apply all together, in order, or not at all.
- `time` is the writer's clock and is informational only. No rule of this document depends on
  it. Expiry and destroy times are compared with the reader's own clock.

### 5.2 Authority

Before each entry is applied, the replay state at that point decides whether the signer may sign
it:

- At `seq = 1` the signer is the identity the `genesis` operation names. At every other `seq`
  the signer MUST exist with the role `owner` or `writer`.
- The signer's role is taken once, from the state before the entry. Each operation's own rules
  (section 6) are checked against the state left by the operations before it in the same entry.

Authority is judged at the entry's own position in the log, never against the current state.
Section 1 lists what this means for a revoked identity.

### 5.3 Genesis

The entry with `seq = 1` holds exactly one operation, `genesis`, and is signed by the identity it
names. `genesis` MUST NOT appear in any other entry. Its root wraps are checked with that
identity already an owner.

`genesis_hash` is that entry's `entry_hash`. It identifies the catalog's history, and the trust
record is keyed by it (section 9).

## 6. Operations

Fields are in Appendix A. "Owner" means the signer's role is `owner`. An identity **holds** set
`s` if it is an owner, or if the wraps of `s` at its current epoch include a `recipient` wrap for
it. A secret is **live** if it has a version that is not `destroyed`.

| Operation | Who | Effect and rules |
| --- | --- | --- |
| `genesis` | the identity itself | first owner; root epoch 1; `root_wraps` follow the root wrap rules below |
| `identity.add` | owner | `role` is `owner`, `writer` or `reader`; neither public key was used by any earlier identity |
| `identity.role` | owner | the identity MUST exist and not be `removed`; it MUST NOT be the signer when the role is lowered or `removed`; it MUST NOT leave zero owners; see the order rules below |
| `root.rotate` | owner | new `RK`; `epoch` is the old root epoch plus 1; `root_wraps` replaces every root wrap; MUST be followed at once by a `set.rotate` for every set |
| `recovery.add` | owner | adds one root wrap of method `recovery` or `passphrase` at the current root epoch |
| `root.grant` | owner | adds one `recipient` root wrap at the current root epoch for an owner that has none |
| `set.create` | owner | a new set at epoch 1; `set_id` is new; `name` matches `[a-z0-9][a-z0-9._-]{0,62}` and is unique; carries `dek_commit` (section 7.1) |
| `set.grant` | owner | adds a `recipient` wrap of the set's current DEK for an identity that exists, is not `removed`, and does not hold the set yet |
| `set.rotate` | owner | a new set DEK; `epoch` is the set's epoch plus 1; `wraps` replaces the set's wraps; `renames` lists exactly the live secrets of the set, sorted by `secret_id`, with pairwise distinct `name_mac` values; carries `dek_commit` |
| `version.put` | owner, or writer that holds the set | see below; a new version is `enabled` |
| `version.state` | owner, or writer that holds the set | the version MUST exist in that set and not be `destroyed`; `destroy_at` is set exactly when `state` is `destroy_scheduled` |
| `alias.set` | owner, or writer that holds the set | the secret MUST be live and in that set; replaces its aliases (section 7.4) |

`version.put` rules:

- `epoch` MUST be the set's current epoch.
- For a new `secret_id`: the id MUST NOT exist anywhere in the catalog, `number` is 1, and
  `name_mac` MUST NOT equal the `name_mac` of a live secret of the set.
- For an existing `secret_id`: the secret MUST be live and in the same `set_id`, and `name_mac`
  MUST equal the secret's current `name_mac`, as set by its first `version.put` or the latest
  `set.rotate` renames; `number` is its last number plus 1.
- `payload_hash` MUST NOT have appeared in any earlier `version.put`.
- `payload_len` is `50 + 256k` for some `k >= 1`.

Checks on every wrap and sealed key:

- `wrap_id` is unique in the whole log.
- A wrap's `target` names the set of the operation that carries it, or the root for root wraps,
  and the epoch the operation creates or uses: the new epoch for `genesis`, `root.rotate`,
  `set.create` and `set.rotate`, and the current epoch for `recovery.add`, `root.grant` and
  `set.grant`.
- A `recipient` wrap names an identity that exists and is not `removed`.
- Root wraps: `recipient` wraps name owners only, and there is at least one `recipient` root
  wrap. `recovery` and `passphrase` wraps appear only as root wraps, each uses a salt never used
  before in the log, and their `m`, `t` and `p` are inside the bounds of section 7.2.
- Every envelope inside an operation is 82 bytes with format `2` and nonce length `24`, except
  `sealed_aliases`, which is `50 + 256k` bytes for some `k >= 1`.
- The header `key_epoch` of every `dek_under_root` equals the root epoch in force at that
  operation; of every `prev_under_new`, the new set epoch; of every `sealed_aliases`, the set's
  current epoch; of every password wrap, 0.

Order rules. "At once" means the listed operations come next in the same entry, in this order,
with nothing between them. The **run** is the longest sequence of consecutive `set.rotate`
operations right after the operation that requires it. "A `set.rotate` for every set" (or "for
every set it holds") means the run rotates exactly those sets, once each, in ascending `set_id`
order, and nothing else. "Every set" and "every set it
holds" are taken from the state before the first of them. An owner cannot lower or remove
itself: another owner signs the revoke and the new keys.

- Setting an identity that is not an owner to `removed` MUST be followed at once by a
  `set.rotate` for every set it holds.
- Lowering or removing an owner MUST be followed at once by one `root.rotate` and then a
  `set.rotate` for every set. The entry holds nothing else.
- A `root.rotate` MUST be followed at once by a `set.rotate` for every set.
- Revoking a non-owner from one set is a `set.rotate` whose `wraps` leave it out. Owners hold
  every set through `RK` and are revoked only by `identity.role`.
- A target holds at most one `recipient` wrap per holder.

### 6.1 Replay failures and read failures

A **replay failure** makes the log invalid from that entry on. The reader stops, reports the
entry, and MUST NOT use the catalog. It never treats the bad entry as a truncated tail. A
replay failure at or below `last.seq` is reported as tampering and nothing else. Above
`last.seq`, the user may accept a truncation to the last good entry explicitly; the next writer
then deletes the rejected rows in the same transaction as its append.
The rules of sections 2, 4, 5, 6 and 8 on public fields are replay failures: CBOR, signatures,
keys, envelope headers and lengths, KDF parameters, and every check above.

A **read failure** affects only the value being read (section 7.5): an envelope that does not
open, a `dek_commit` that does not match, decrypted content that breaks section 2 or Appendix A,
bad padding, an alias number that does not exist, a missing or wrong blob. A reader MUST NOT
let a read failure in one value change whether the log is valid.

## 7. Keys, wraps and payloads

### 7.1 Root key and set keys

- `RK` (32 random bytes) has a root epoch `r`. `DEK(s, e)` (32 random bytes) has a set epoch
  `e`.
- `RK` seals set keys and nothing else. `DEK(s, e)` is never used directly; each use has its
  own key `use_key(s, e, use) = HKDF(DEK(s, e), ctx("dek-use", catalog_id, set_id, u32(e),
  use))`, with `use` one of `version`, `aliases`, `prev`, `name` and `commit`.
- `dek_commit = MAC(use_key(s, e, "commit"), ctx("dek-commit", catalog_id, set_id, u32(e)))`
  is public in `set.create` and `set.rotate`. Every holder checks it after unwrapping `DEK(s, e)`
  from any wrap or envelope, so all holders see the same key.
- A holder of the current DEK reaches every earlier DEK of the set through `prev_under_new`. A
  `set.grant` or `set.rotate` wrap therefore gives the set's whole history.
- `dek_under_root`: `DEK(s, e)` is sealed under `RK` with `key_epoch = r` and context
  `ctx("set-dek", catalog_id, set_id, u32(e), u32(r))`.
- `prev_under_new`: `DEK(s, e)` is sealed under `use_key(s, e + 1, "prev")` with
  `key_epoch = e + 1` and context `ctx("set-dek-prev", catalog_id, set_id, u32(e))`.
- Because every `root.rotate` is followed by a `set.rotate` of every set, no current DEK is ever
  sealed under a root key that has been replaced.

### 7.2 Wraps

A wrap's `target` is 20 bytes: `set_id || u32(epoch)` for a set, or 16 zero bytes followed by
`u32(root epoch)` for the root.

- `recipient`:
  - `wrapped = enc || ct` (80 bytes) from `HPKE` with
    `info = ctx("wrap-recipient", catalog_id, target, wrap_id, fingerprint)` and empty `aad`.
  - The plaintext MUST be 32 bytes.
  - Sender authentication comes from the signed entry that carries the wrap.
- `recovery` and `passphrase`:
  - `salt` is a fresh `RAND(16)`.
  - `wrapped` is an envelope under `PWKDF(input, salt, m, t, p)`, with `key_epoch = 0` and
    context `ctx("wrap-password", catalog_id, target, wrap_id, method, salt, u32(m), u32(t),
    u32(p))`.
  - Writers use m = 65536 KiB, t = 3, p = 1. The bounds are m 65536 to 1048576 KiB, t 3 to 16,
    p 1 to 4.
- A recovery code is the top 130 bits of `RAND(17)`, written as 26 characters of
  `0123456789ABCDEFGHJKMNPQRSTVWXYZ` in groups of five.
  - `normalise` upper-cases ASCII letters, drops space, tab, CR, LF and `-`, and maps `I` and
    `L` to `1` and `O` to `0`. It MUST yield 26 characters from the alphabet.
  - The PWKDF input is those 26 ASCII bytes.
- A passphrase is UTF-8 in Unicode NFC; readers and writers normalise what the user types to NFC
  before PWKDF. NFC is stable for assigned characters across Unicode
  versions, so writers MUST refuse a passphrase with unassigned code points. Writers MUST refuse
  one shorter than 16 characters.
  Because a keyless reader can test guesses offline, writers SHOULD recommend a recovery code
  instead.
- Codes and passphrases are never stored.
- Recovery and passphrase wraps are optional in every `root.rotate`. Any recovery code it
  carries is new. Before it writes any passphrase wrap, a writer MUST try the passphrase against
  every earlier passphrase wrap in the log and refuse it if one opens. These two rules bind the
  writer; a reader cannot check them.

### 7.3 Names and payloads

- `name_mac = MAC(use_key(s, e, "name"), ctx("name", name))`, with `e` the set's current epoch.
- The payload is an envelope under `use_key(s, epoch, "version")` with `key_epoch = epoch` and
  context `ctx("version", catalog_id, set_id, secret_id, u64(number), u32(epoch))`.
  - Its plaintext is `u32(len(c)) || c || zeros`, where `c` is the `payload` of Appendix A. The
    total length is the smallest multiple of 256 that fits.
  - A reader MUST check that `len(c)` fits, that the total is that smallest multiple, and that
    the padding bytes are zero.
- A `set.rotate` needs the name of every live secret, to compute its new `name_mac`.
  - A version counts as readable only when its blob opens and its payload name reproduces the
    secret's current `name_mac`. A storage error while reading aborts the rotation; it is
    never taken to mean the version is unreadable.
  - If no version of a live secret can be read, the writer MUST NOT rotate. It reports the
    secret, and SHOULD advise restoring its blobs from a backup.
  - Only when the user explicitly asks does the writer append `version.state` to `destroyed`
    for every version of that secret. It does so in the same entry, before the `set.rotate`,
    or in a prior entry when the rotation lowers an owner (section 6). This makes the secret
    not live, and the writer reports it.
- `version.put` carries `payload_hash = H(envelope)` and `payload_len`. The envelope itself is
  stored in the blob store under its hash. The signed log fixes its content, and deleting it
  later does not touch the log.

### 7.4 Aliases

- `sealed_aliases` is an envelope under `use_key(s, e, "aliases")`, with `e` the set's current
  epoch, `key_epoch = e` and context `ctx("aliases", catalog_id, set_id, secret_id, u32(e),
  u64(seq))`, where `seq` is the sequence of the entry that carries it. Its plaintext is padded
  as in section 7.3, with `c` the `aliases` of Appendix A.
- A `set.rotate` does not re-seal aliases. A reader opens each `sealed_aliases` with the key of
  the epoch in its header, reached through `prev_under_new`.
- A rollback is an `alias.set`. A version is never rewritten.

### 7.5 Reading a value

A reader MUST do these in order:

1. replay and verify the log (section 9)
2. find the live secret in the set whose `name_mac` matches under the set's current epoch
3. take the version its `current` alias names, or the version the caller named by number. A
   secret with no `current` alias has no default value, and an alias that names a missing
   version is a read failure.
4. refuse a version that is `destroyed`, or `destroy_scheduled` with `destroy_at` passed. Refuse
   a version that is `disabled` or past `expires_at` unless the caller named it by number.
5. fetch the blob under `payload_hash`. If it is missing, fail; never fall back to another
   version. Check `len(blob) = payload_len` and `H(blob) = payload_hash`.
6. open the blob and check that its `key_epoch` equals the version's `epoch`
7. check that the decrypted `name` equals the requested name

## 8. Storage

A version 5 catalog file is a SQLite 3 database whose schema MUST be exactly:

```sql
CREATE TABLE meta (id INTEGER PRIMARY KEY CHECK (id = 1), format INTEGER NOT NULL CHECK (format = 5), catalog_id BLOB NOT NULL) STRICT
CREATE TABLE log (seq INTEGER PRIMARY KEY, entry BLOB NOT NULL, sig BLOB NOT NULL) STRICT
CREATE TABLE blobs (hash BLOB PRIMARY KEY, bytes BLOB NOT NULL) STRICT, WITHOUT ROWID
```

- A reader refuses a file whose header selects WAL (byte 18 or byte 19 equal to 2; SQLite
  enters WAL when byte 19 alone is 2): its content would depend on a side file.
- Readers and writers MUST open the file with `trusted_schema = OFF`,
  `SQLITE_DBCONFIG_DEFENSIVE`, `cell_size_check = ON`, `mmap_size = 0`, and
  `SQLITE_LIMIT_LENGTH` no larger than 64 MiB. They open it read-write when the file allows, so
  SQLite rolls back a hot journal a crashed writer left.
- Before any other statement, they MUST read `sqlite_schema` and refuse the file unless it holds
  exactly three rows, of type `table`, named `meta`, `log` and `blobs`, whose `sql` text equals
  the lines above byte for byte. Any other row, `sqlite_stat1` included, is refused. Writers
  never run `ANALYZE` or `PRAGMA optimize`.
- Because a file can be edited without SQLite's checks, a reader also checks the rows: exactly
  one `meta` row with `id = 1`, `format = 5` and a 16-byte `catalog_id`; every value of the type
  its column declares; each `log.seq` equal to the `seq` inside its entry; `sig` 64 bytes; each
  `blobs.hash` 32 bytes.
- Writers append one log row per entry, plus its blobs, in one transaction, with
  `journal_mode = DELETE`, `synchronous = FULL` and `secure_delete = ON`. A synced file then
  never depends on a side file. They SHOULD use mode 0600 in a 0700 directory.
- A blob that no `version.put` references is ignored and reported.
- Derived tables, if an implementation wants them, live in a separate cache file that is rebuilt
  from the log. Cache files, checkpoints and trust records live in the user's local state
  directory, never next to the catalog or in a synced folder.

## 9. Trust and freshness

### 9.1 Trust record

The reader keeps, outside the catalog file, one trust record per `genesis_hash`:

- `catalog_id` and `genesis_hash`
- `last = (seq, entry_hash)`, the newest entry accepted so far
- optionally a verified checkpoint: the replay state at `last`, held by the reader
- the paths where the catalog was seen. They help to find the record, and a different genesis
  at a known path is reported as a replacement (section 9.2).

A trust record is created in one of these ways:

- by the writer that creates the catalog
- by an explicit user action that names the genesis hash, such as `envs trust <genesis_hash>`
- from a project configuration under version control that names the genesis hash, confirmed by
  the user the first time. A later change of that value needs confirmation again.

The reader MUST NOT create a trust record from the catalog file alone. Opening never moves
`last` backward, whatever path the file is found at; only the explicit reset in section 9.2
does.

### 9.2 Opening

1. Check the schema and rows (section 8).
2. Read the entry at `seq = 1` and compute `genesis_hash`. First, if the project configuration
   or a trust record seen at this path expects another genesis hash, stop and report that the
   catalog was replaced, without offering to trust it. Then, if there is no trust record for
   the hash, stop and tell the user how to trust the catalog.
3. Verify every entry, from the checkpoint or from `seq = 1` (section 6.1).
4. Compare with `last`:
   - accept if the log contains `last.seq` with hash `last.entry_hash` and is at least that long
   - otherwise stop, reporting a rollback or a fork. The reader never picks a branch by itself
     and never prefers the longer one. The only way past is an explicit reset of the trust
     record by the user, such as `envs trust --reset <genesis_hash> <seq> <entry_hash>`, which
     names the entry to trust; opening never offers it as a default.
5. Update `last`, and optionally the checkpoint.

A blob that the replayed state references but the store lacks is reported. Only the versions
that need it fail to read.

### 9.3 Checkpoints

A reader MAY resume replay from a checkpoint it created and stored itself, outside the catalog
file. A checkpoint records the format version and the replay-rule version of the
implementation that made it; a reader with different rules discards it and replays from
`seq = 1`. Before it resumes, it recomputes `entry_hash` for every row up to the checkpoint and checks the
`prev` chain and the checkpoint's hash. It need not verify those signatures again.

### 9.4 First use

A trust record created without a `last` cannot tell whether the log it first sees is the newest
one. A project configuration MAY pin a minimum sequence and its hash for that case. A hub,
described in a separate document, supplies freshness for shared catalogs.

## 10. Destroy

- A blob is deleted only in the same transaction that appends a `version.state` to
  `destroyed` for its version. No clock decides it.
- The writer MUST run with `secure_delete = ON` and check that the change reached the file.
- This removes the ciphertext from this file only. Copies, backups and earlier readers keep it.
  The DELETE journal and freed filesystem blocks can also retain the ciphertext after a destroy:
  `secure_delete` covers the database pages only.
- A blob restored later from a backup is never read for a destroyed version (section 7.5).
- A `destroy_scheduled` version past its `destroy_at` cannot be read (section 7.5). The next
  writer that sees it SHOULD append the `destroyed` state.

## 11. Writing

A writer MUST:

- verify the catalog as in section 9.2
- hold the authority for every operation it signs
- seal with the current epochs and fresh nonces
- append the entry and its blobs in one transaction

Version numbers, secret ids, wrap ids and salts are never reused.

## 12. Importing version 4

Version 4 catalogs (envs 0.x) are SQLite files with `schema_meta.version` from 1 to 4. They are
untrusted input. An importer:

1. MUST copy the file, and its `-wal` file if one exists, into a private temporary directory,
   open the copy with the hardening of section 8, and never open the original. The WAL
   refusal of section 8 applies to version 5 catalogs only: SQLite applies the copied `-wal`
   file. A `-journal` file is ignored. No lock is taken on the original, so a copy taken
   during a write may miss it; the importer SHOULD tell the user to stop every 0.x writer
   first. The file and the `-wal` file are read only when each is a regular file, after
   following symbolic links, of at most 256 MiB; anything else is refused. It refuses a
   version below 1 or above 4. It refuses every `sqlite_schema` row except:
   - tables named `schema_meta`, `sources`, `keys`, `items`, `releases`, `pointer`,
     `dek_wraps`, `kek_history`, `audit`, `alias_retired`, `template_ref` and `watch_targets`
   - indexes named `items_by_key`, `items_by_revision` and `sqlite_autoindex_<table>_<n>` for
     those tables
   - the table `sqlite_sequence`

   Even under those names it refuses a virtual table and a table with a hidden or generated
   column. Columns it needs and does not find are an error; it reads nothing else.
2. Gets the version 4 data key in one of two ways:
   - `kek` method: HKDF-SHA256 over the 32-byte `ENVS_KEK`, given in standard base64 with
     padding (RFC 4648 section 4), with the stored salt and info `envs:dek-wrap:v1`, 32-byte
     output
   - `recovery` method: scrypt over the code normalised as in section 7.2, except that any
     non-zero length is accepted, with the stored N, r and p and a 32-byte output. Envs 0.x
     wrote only N = 2^15, r = 8, p = 1; refuse anything else.

   It tries only wraps with `retired_at` null, as 0.x does, and at most 16 of them.

   Then it opens the version 4 envelope with the UTF-8 context
   `envs:dek-wrap:v1:<method>:<wrap_id>`.
3. Opens each item with the context
   `envs:item:v1:<source_id>:<lowercase hex key_hash>:<revision_id>`. The plaintext is UTF-8
   `NAME=value`, split at the first `=`. These items are skipped and listed in the report, and
   the import goes on: one that does not open, one with no `=`, one whose `key_hash` is not the
   version 4 name MAC of `NAME`, one whose `NAME` is not a valid secret name, one whose source
   or release is unknown, a duplicate (same source, `NAME` and release), and a malformed row.
4. Maps each source to a set. Set names are public metadata (section 1.1), so the importer
   shows the mapping and lets the user rename before writing. The default name is the source
   alias with ASCII letters lowered, every other character outside `[a-z0-9._-]` replaced by
   `-`, leading characters outside `[a-z0-9]` dropped, `source` if nothing is left, and the
   result cut to 63 characters. Collisions get a numeric suffix within that length, and the
   report lists them. Retired sources are imported like the others.
5. Treats version 4 order, completeness, times and the `pointer` as unauthenticated:
   - It shows the releases and the pointer, and asks the user to confirm.
   - Version numbers follow the confirmed release order, oldest first.
   - Values at the confirmed pointer release are imported `enabled`, and `current` names them.
   - Values of every other release, older or newer, are imported `disabled`.
   - Every imported version, enabled or not, has the origin
     `{ "import": "v4", "file_sha256": <hex>, "release": <decimal> }`, all values text.
     `<decimal>` is the release's position in the confirmed order, from 1.
   - Version 4 normalised codes with any Unicode whitespace and case mapping; this importer
     accepts only the characters of section 7.2, so a user may need to retype a code.
6. Issues fresh recovery codes. Version 4 codes MUST NOT be reused, because the version 4 file
   lets anyone test guesses against them cheaply.
7. MUST NOT write to the version 4 file.

### 12.1 Version 4 structures

- Envelope: `"ENVC" || u8(1) || u32(kek_version) || u8(iv_len) || iv || ciphertext_and_tag`,
  with `iv_len = 12`. The header is its first 22 bytes, and the associated data is
  `header || context`.
- Name MAC: `HMAC-SHA256(HMAC-SHA256(DEK, "envs:key-name:v1"), NAME)`, written as lowercase hex.
- `vectors/v4/v4-vectors.json` holds known-answer vectors made with envs 0.6.0 by
  `tools/vectors/v4/generate.mjs`. An importer MUST open all of them.

## Appendix A. Structures (CDDL, RFC 8610)

```cddl
entry = [catalog_id: uuid, seq: uint, prev: hash, time: time, signer: fingerprint, ops: [+ op]]

op = genesis / identity-add / identity-role / root-rotate / recovery-add / root-grant /
     set-create / set-grant / set-rotate / version-put / version-state / alias-set

genesis       = ["genesis", x25519: key, ed25519: key, label: label, root_wraps: [+ wrap]]
identity-add  = ["identity.add", x25519: key, ed25519: key, role: role, label: label]
identity-role = ["identity.role", fingerprint, role / "removed"]
root-rotate   = ["root.rotate", epoch: uint, root_wraps: [+ wrap]]
recovery-add  = ["recovery.add", password-wrap]
root-grant    = ["root.grant", recipient-wrap]
set-create    = ["set.create", set_id: uuid, name: tstr, dek_under_root: envelope,
                 dek_commit: mac, wraps: [* wrap]]
set-grant     = ["set.grant", set_id: uuid, recipient-wrap]
set-rotate    = ["set.rotate", set_id: uuid, epoch: uint, dek_under_root: envelope,
                 dek_commit: mac, prev_under_new: envelope, wraps: [* wrap],
                 renames: [* [uuid, mac]]]
version-put   = ["version.put", set_id: uuid, secret_id: uuid, name_mac: mac, number: uint,
                 epoch: uint, payload_hash: hash, payload_len: uint, expires_at: time / null]
version-state = ["version.state", set_id: uuid, secret_id: uuid, number: uint, state: state,
                 destroy_at: time / null]
alias-set     = ["alias.set", set_id: uuid, secret_id: uuid, sealed_aliases: envelope]

wrap           = recipient-wrap / password-wrap
recipient-wrap = [wrap_id: uuid, target: target, "recipient", holder: fingerprint,
                  wrapped: bstr .size 80]
password-wrap  = [wrap_id: uuid, target: target, "recovery" / "passphrase",
                  [salt: bstr .size 16, m: uint, t: uint, p: uint], wrapped: envelope]

payload = [name: tstr, value: bstr, labels: {* tstr => tstr}, origin: {* tstr => tstr} / null]
aliases = {* tstr => uint}

role        = "owner" / "writer" / "reader"
state       = "enabled" / "disabled" / "destroy_scheduled" / "destroyed"
uuid        = bstr .size 16
key         = bstr .size 32
hash        = bstr .size 32
mac         = bstr .size 32
target      = bstr .size 20
envelope    = bstr
fingerprint = tstr .size 52
label       = tstr
time        = tstr .size 24
```

Map keys are unique and in deterministic CBOR order. A `set.rotate` with no `wraps` is valid:
then only owners hold the set.
