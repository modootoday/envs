# envs identity file, version 1

Status: draft 1. This document is normative for any implementation that reads or writes an envs
identity file. The key words MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119. Names such
as `ctx`, `PWKDF`, `RAND` and "envelope" are those of the catalog format
(`docs/format/catalog-v5.md`, sections 2 and 3).

An identity (catalog-v5 section 4) is an X25519 key pair, which opens `recipient` wraps, and an
Ed25519 key pair, which signs log entries. The identity file holds the private half of one
identity on one machine, either sealed under a passphrase or plain.

## 1. Threat model

- **A reader of a sealed file without the passphrase** learns the public keys and the KDF
  parameters. They can test passphrase guesses offline, at the cost of one Argon2id call per
  guess.
- **A reader of a plain file** learns the private keys. Only the file mode and its location
  keep such a reader out, so section 6 refuses a plain file in a location that is not private.
- **A writer of the file** (anyone who can change or replace it) cannot alter a sealed file
  without the change being detected when it is opened. A plain file can be replaced by one
  holding another identity; the location check of section 6 refuses a plain file that such a
  writer could reach through the file or its directory.

Not covered: a process running as the same user, a writer who can act as the user, and a user
who forces a plain file into a shared location (section 6.3).

## 2. Encoding

The file is a fixed-width byte string. Integers are big-endian.

| Offset | Length | Field | Value |
| --- | --- | --- | --- |
| 0 | 6 | `magic` | ASCII `ENVSID` |
| 6 | 1 | `version` | `1` |
| 7 | 1 | `kind` | `0` plain, `1` passphrase |
| 8 | 32 | `x25519_public` | the identity's X25519 public key |
| 40 | 32 | `ed25519_public` | the identity's Ed25519 public key |

A plain file (`kind = 0`) continues with:

| Offset | Length | Field |
| --- | --- | --- |
| 72 | 32 | `x25519_secret`: the X25519 private key, clamped (see below) |
| 104 | 32 | `ed25519_seed`: the Ed25519 private key of RFC 8032 section 5.1.5 |

It is exactly 136 bytes.

A passphrase file (`kind = 1`) continues with:

| Offset | Length | Field |
| --- | --- | --- |
| 72 | 16 | `salt` |
| 88 | 4 | `u32(m)`, in KiB |
| 92 | 4 | `u32(t)` |
| 96 | 4 | `u32(p)` |
| 100 | 114 | `sealed`: an envelope (catalog-v5 section 3) of a 64-byte plaintext |

It is exactly 214 bytes.

`x25519_secret` is stored clamped as in RFC 7748 `decodeScalar25519`: the low three bits of byte
0 are clear, the top bit of byte 31 is clear and the bit below it is set. X25519 ignores those
bits, so a writer clamps before it writes, and a reader refuses an unclamped value in either
kind; otherwise several files would hold one key.

A reader MUST refuse a file whose magic, version or kind differs, or whose length is not the
exact length of its kind. Every field has a fixed width, so each file has one encoding and
nothing else needs parsing. This is why the format is neither CBOR nor text: there is no
variable-length field that would need either, and the private keys never pass through a general
decoder.

## 3. Sealing

- `prefix` is the first 100 bytes of the file: every byte before `sealed`.
- The key is `PWKDF(passphrase, salt, m, t, p)`, where `passphrase` is the UTF-8 of what the user
  typed, normalised to NFC as in catalog-v5 section 7.2.
- `sealed` is an envelope under that key with `key_epoch = 0`, plaintext
  `x25519_secret || ed25519_seed`, and context `ctx("identity-file", prefix)`. The `kind` value
  `identity-file` is used for nothing else.
- Writers use a fresh `RAND(16)` salt, a fresh nonce, and m = 65536 KiB, t = 3, p = 1. They
  apply the writer rules of catalog-v5 section 7.2 to the passphrase: they refuse a passphrase
  with unassigned code points or shorter than 16 characters.
- Readers MUST refuse `m`, `t` or `p` outside the bounds of catalog-v5 section 7.2 before they
  run PWKDF.
- Readers MUST refuse an envelope whose format byte is not `2`, whose nonce length is not `24`,
  or whose `key_epoch` is not `0`. As in catalog-v5 section 3, every failure to open, a wrong
  passphrase included, is one undifferentiated error.

Because `prefix` is the context, a change to the public keys, the salt or the costs makes the
file fail to open.

## 4. Checking the keys

After a reader has the two private keys, from either kind, it:

1. refuses an unclamped `x25519_secret` (section 2)
2. derives the X25519 public key from `x25519_secret` (RFC 7748) and the
   Ed25519 public key from `ed25519_seed` (RFC 8032 section 5.1.5)
3. refuses the file unless both equal the stored `x25519_public` and `ed25519_public`
4. refuses the file unless both public keys pass the key checks of catalog-v5 section 4

The file stores no fingerprint. The fingerprint is computed from the derived keys as in
catalog-v5 section 4. A reader MUST NOT trust the stored public keys of a sealed file, or a
fingerprint computed from them, before it has opened the file and checked them.

## 5. Writers

- A writer creates the file exclusively and never replaces an existing file or follows a
  symbolic link at the path.
- On Unix it creates the file with mode 0600, and any missing directory on the way with mode
  0700. It makes the file durable before it reports success.
- It refuses to create a plain file in a directory that is not private (section 6), unless the
  user forced it (section 6.3).

## 6. Private locations

### 6.1 Definition

On Unix a location is **private** when all of these hold, checked on the file as opened and on
the directory that contains it:

- the path is not a symbolic link, and it names a regular file
- the file mode grants no permission to group or other (`mode & 0o077 = 0`)
- the directory mode grants no permission to group or other
- the file and the directory are both owned by the effective user running envs, as OpenSSH's
  StrictModes requires; a privileged user reading another user's file is refused too

A location that fails any of these is **shared**. A world-writable temporary directory, a home
directory readable by others and a directory owned by another user are all shared. A reader
that cannot obtain the metadata it needs, or the effective user id, treats the location as
shared.

Only the directory that immediately contains the file is checked, not its ancestors. A user's
files commonly sit below directories that others may list, such as `/home`; refusing those
would refuse nearly every real path, while an ancestor writable by others is already a
compromise of the user's whole home, which no check on one file can repair.

The reference implementation learns the effective user id without platform calls outside its
standard library: a writer compares the directory's owner with the owner of the file it has
just created, and a reader creates a probe file with a random name and mode 0600 in the
temporary directory, reads its owner and removes it. Behaviour without Unix permission bits is
described below and is unchanged by this rule.

The probe's owner comes from the temporary directory's filesystem. A mount that maps user ids
(NFS with root squashing, vfat or ntfs mounted with a fixed owner, sshfs with an id map) can
report another id. That usually only refuses more; the one case that accepts more is a
privileged user whose temporary directory sits on a root-squashed mount, so the temporary
directory SHOULD be a local filesystem. A reader that cannot create the probe refuses the plain
file and names the directory. A process killed between creating and removing the probe leaves
an empty file named `envs-uid-probe-*` in the temporary directory; it holds nothing and may be
removed at any time. The reference implementation does not sweep such files, because removing
names it did not create in a shared directory is itself a risk.

Systems without Unix permission bits express access with ACLs. The reference implementation
does not read them yet and relies on the user's profile directory, as it does for trust
records; an implementation SHOULD apply an equivalent ACL check where it can.

### 6.2 Rules

- A plain identity file in a shared location MUST be refused, by a writer before it creates the
  file and by a reader before it uses the keys.
- A passphrase file is not refused for its location: its keys are sealed. Writers still create
  it with mode 0600. So a sealed file may sit in a shared place, but a plain file put there is
  refused unless forced. Someone with write access to that place therefore cannot swap a sealed
  file for a plain one holding a key they chose; a forced read is the user's own risk.
- A reader refuses a path that is not a regular file, after following a symbolic link, before
  it opens it: opening a FIFO or a device can block or return endless bytes.
- A reader reads at most one byte more than the longest valid file (215 bytes) and refuses
  anything longer.

### 6.3 Forcing

The user MAY force a plain file into a shared location for one command, for example
`envs identity new --force-plain`. Forcing is never a default, is never stored, and a writer
or reader that forces SHOULD say that it skipped the check.

## 7. Refused cases

An implementation MUST refuse each of these:

- a magic other than `ENVSID`, a version other than `1`, a kind other than `0` or `1`
- a plain kind at the passphrase length, a passphrase kind at the plain length, a short file,
  an empty file, and any trailing byte
- `m` below 65536 or above 1048576, `t` below 3 or above 16, `p` below 1 or above 4
- a wrong passphrase, and any changed byte of a passphrase file
- a plain file whose private keys do not reproduce its public keys
- an unclamped `x25519_secret`, though it names the same key
- a plain file in a shared location, unless forced
- a path that is not a regular file, before it is opened
- a passphrase with unassigned code points or shorter than 16 characters, when writing

The reference implementation's tests (`crates/envs-crypto/src/identity_file/tests.rs`) build a
plain file and a passphrase file from fixed keys, salt and nonce, check their exact layout and
the SHA-256 of the passphrase file, and check every case above.

## 8. The OS keychain copy

An implementation MAY keep a copy of an identity's private keys in the operating system's
credential store (the **keychain**): Keychain Services on macOS, the Credential Manager on
Windows, and a Secret Service provider over D-Bus (GNOME Keyring, KWallet, KeePassXC) on Linux
and other Unix systems. The copy lets a command use the identity without a passphrase. It is a
convenience copy and never the only copy: it is made from an identity file, and removing it
never touches that file. The file stays the copy to back up.

### 8.1 Entry

| Attribute | Value |
| --- | --- |
| service | `envs` |
| account | `identity-v1:` followed by the identity's fingerprint (catalog-v5 section 4) |
| secret | the 136 bytes of a plain identity file (section 2, `kind = 0`) of that identity, as a binary secret |

The fingerprint is 52 characters of lowercase base32 and names the identity without revealing
anything secret, so the account may appear in logs and in the store's user interface. On the
command line the entry is named `keychain:<fingerprint>`; a file whose name starts with
`keychain:` is named with a directory part, for example `./keychain:x`.

The secret is the plain encoding because the keychain's own access control takes the place of
the passphrase: a sealed file there would still need the passphrase, and a stored PWKDF output
would tie the entry to one file's salt and costs. The plain encoding of an identity is unique
(section 2), so writing the same identity twice stores the same bytes.

### 8.2 Writers

- A writer stores an entry only from an identity file it has opened and whose keys passed
  section 4, with the plain encoding of those keys.
- It deletes any entry under the same account, then writes a new one; a missing entry is not
  an error, and a failed delete stops the writer before it writes. It never stores an entry
  under another identity's account. Writing over an existing entry is avoided because some
  stores keep the old entry's access list (section 8.5).
- On Windows it creates the entry with `Local` persistence, so it stays on this computer; the
  Credential Manager's default for new entries, `Enterprise`, roams with a domain profile.
- When the file was sealed, it tells the user that the keychain copy opens without the
  passphrase.
- It reads the entry back and reports success only when the bytes it reads equal the bytes it
  wrote.

### 8.3 Readers

A reader that is given `keychain:<fingerprint>`:

1. refuses a fingerprint that is not 52 characters of lowercase base32, before it asks the
   store
2. reads the secret of the entry `identity-v1:<fingerprint>` of service `envs`
3. decodes it as section 2 and refuses anything but a plain file, so every refused case of
   section 7 that concerns the bytes applies
4. checks the keys as section 4
5. refuses the entry unless the fingerprint of the checked keys equals the one in the account

The location rules of section 6 do not apply: the entry is not a file, and the store decides
who may read it. A refused entry is reported by its account name; its bytes are never shown,
and the user is told to remove the entry and add it again from the identity file.

### 8.4 No keychain

A keychain may be missing: a build without it, a headless machine or CI runner without a D-Bus
session or Secret Service provider, a locked store whose unlock prompt was dismissed, or a
platform the implementation does not support. A store that does not answer counts as
missing. The reference implementation waits 20 seconds for the store to open, which shows no
prompt, and 120 seconds for each read, write or delete, which may show an unlock or access
prompt the user must answer; then it reports that the keychain did not answer. The abandoned
call may still finish in the background and its result is dropped, so a write or delete that
timed out may still take effect in the store: the error says so, and running add or remove
again settles it.

Then a command given `keychain:<fingerprint>`, or asked to add or remove an entry, MUST fail
with an error that says the keychain is not available and names the other ways to unlock: the
identity file itself (with its passphrase when sealed), and for a version 4 catalog `ENVS_KEK`
or a recovery code. It MUST NOT fall back silently to another provider, to a file, or to an
empty identity. The reference implementation also reports a macOS keychain that is locked without a way to ask, or whose
prompt the user cancelled or failed (`errSecInteractionNotAllowed`, `userCanceledErr`,
`errSecAuthFailed`), as not available.

More than one entry under the account is refused; the error names the account and tells the
user to remove the duplicates with the store's own tool, for example
`secret-tool clear service envs username identity-v1:<fingerprint>` on Linux.

`--force-plain`, which concerns identity files only, is refused together with a `keychain:`
name rather than ignored.

Errors from the store that carry the stored bytes, such as a malformed value, are wiped and
reported without those bytes.

### 8.5 Threat model

Whoever the store lets read the entry holds the private keys, as with a plain file in a private
location. Every store here lets processes of the same user read an unlocked entry; macOS may
also ask the user before an application other than the one that wrote the entry reads it, and
a Secret Service collection unlocked at login is readable by every process of that user over
D-Bus. A user who needs a passphrase at each use keeps only the sealed file.

On macOS, writing a new secret into an existing item keeps that item's access list. Someone who
can act as the user could plant an item under the account whose list lets another application
read it without a prompt; deleting before writing gives the new entry the default list, which
names only the writing application. The reference implementation writes the new item
create-only, so an item planted between the delete and the write makes the write fail
(`errSecDuplicateItem`) instead of being updated in place. On Windows, `Local` persistence
keeps the entry out of a roaming profile, so it is not copied to other computers of a domain.
