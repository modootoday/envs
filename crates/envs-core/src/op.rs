//! The catalog-v5 log entry and its operations (Appendix A), with a strict CBOR mapping.
//! Decoding checks shape and sizes only; replay rules live in the store.

use crate::cbor::{self, CborError, Value};

pub type Uuid = [u8; 16];
pub type Key = [u8; 32];
pub type Hash = [u8; 32];
pub type Mac = [u8; 32];
pub type Target = [u8; 20];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Owner,
    Writer,
    Reader,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RoleChange {
    To(Role),
    Removed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Enabled,
    Disabled,
    DestroyScheduled,
    Destroyed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasswordKind {
    Recovery,
    Passphrase,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecipientWrap {
    pub wrap_id: Uuid,
    pub target: Target,
    pub holder: String,
    pub wrapped: [u8; 80],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasswordWrap {
    pub wrap_id: Uuid,
    pub target: Target,
    pub kind: PasswordKind,
    pub salt: [u8; 16],
    pub m: u64,
    pub t: u64,
    pub p: u64,
    pub wrapped: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Wrap {
    Recipient(RecipientWrap),
    Password(PasswordWrap),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Op {
    Genesis {
        x25519: Key,
        ed25519: Key,
        label: String,
        root_wraps: Vec<Wrap>,
    },
    IdentityAdd {
        x25519: Key,
        ed25519: Key,
        role: Role,
        label: String,
    },
    IdentityRole {
        fingerprint: String,
        change: RoleChange,
    },
    RootRotate {
        epoch: u64,
        root_wraps: Vec<Wrap>,
    },
    RecoveryAdd(PasswordWrap),
    RootGrant(RecipientWrap),
    SetCreate {
        set_id: Uuid,
        name: String,
        dek_under_root: Vec<u8>,
        dek_commit: Mac,
        wraps: Vec<Wrap>,
    },
    SetGrant {
        set_id: Uuid,
        wrap: RecipientWrap,
    },
    SetRotate {
        set_id: Uuid,
        epoch: u64,
        dek_under_root: Vec<u8>,
        dek_commit: Mac,
        prev_under_new: Vec<u8>,
        wraps: Vec<Wrap>,
        renames: Vec<(Uuid, Mac)>,
    },
    VersionPut {
        set_id: Uuid,
        secret_id: Uuid,
        name_mac: Mac,
        number: u64,
        epoch: u64,
        payload_hash: Hash,
        payload_len: u64,
        expires_at: Option<String>,
    },
    VersionState {
        set_id: Uuid,
        secret_id: Uuid,
        number: u64,
        state: State,
        destroy_at: Option<String>,
    },
    AliasSet {
        set_id: Uuid,
        secret_id: Uuid,
        sealed_aliases: Vec<u8>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub catalog_id: Uuid,
    pub seq: u64,
    pub prev: Hash,
    pub time: String,
    pub signer: String,
    pub ops: Vec<Op>,
}

/// Why an entry does not have the Appendix A shape.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShapeError {
    Cbor(CborError),
    Shape(&'static str),
}

impl std::fmt::Display for ShapeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Cbor(e) => write!(f, "{e}"),
            Self::Shape(what) => write!(f, "entry shape: {what}"),
        }
    }
}

impl std::error::Error for ShapeError {}

impl From<CborError> for ShapeError {
    fn from(e: CborError) -> Self {
        Self::Cbor(e)
    }
}

type Shaped<T> = Result<T, ShapeError>;

const FINGERPRINT_LEN: usize = 52;
const TIME_LEN: usize = 24;

fn bad<T>(what: &'static str) -> Shaped<T> {
    Err(ShapeError::Shape(what))
}

fn array(value: Value, len: usize, what: &'static str) -> Shaped<std::vec::IntoIter<Value>> {
    match value {
        Value::Array(items) if items.len() == len => Ok(items.into_iter()),
        _ => bad(what),
    }
}

fn uint(value: &Value, what: &'static str) -> Shaped<u64> {
    match value {
        Value::Uint(n) => Ok(*n),
        _ => bad(what),
    }
}

fn text(value: Value, what: &'static str) -> Shaped<String> {
    match value {
        Value::Text(t) => Ok(t),
        _ => bad(what),
    }
}

fn bytes(value: Value, what: &'static str) -> Shaped<Vec<u8>> {
    match value {
        Value::Bytes(b) => Ok(b),
        _ => bad(what),
    }
}

fn fixed<const N: usize>(value: Value, what: &'static str) -> Shaped<[u8; N]> {
    bytes(value, what)?.try_into().or_else(|_| bad(what))
}

fn fingerprint(value: Value) -> Shaped<String> {
    let fp = text(value, "fingerprint")?;
    if fp.len() != FINGERPRINT_LEN {
        return bad("fingerprint length");
    }
    Ok(fp)
}

fn time(value: Value) -> Shaped<String> {
    let t = text(value, "time")?;
    if t.len() != TIME_LEN {
        return bad("time length");
    }
    Ok(t)
}

fn time_or_null(value: Value) -> Shaped<Option<String>> {
    match value {
        Value::Null => Ok(None),
        other => time(other).map(Some),
    }
}

fn list(value: Value, what: &'static str) -> Shaped<Vec<Value>> {
    match value {
        Value::Array(items) => Ok(items),
        _ => bad(what),
    }
}

fn next(items: &mut std::vec::IntoIter<Value>) -> Value {
    items.next().unwrap_or(Value::Null)
}

fn role(name: &str) -> Option<Role> {
    match name {
        "owner" => Some(Role::Owner),
        "writer" => Some(Role::Writer),
        "reader" => Some(Role::Reader),
        _ => None,
    }
}

const fn role_name(role: Role) -> &'static str {
    match role {
        Role::Owner => "owner",
        Role::Writer => "writer",
        Role::Reader => "reader",
    }
}

const fn state_name(state: State) -> &'static str {
    match state {
        State::Enabled => "enabled",
        State::Disabled => "disabled",
        State::DestroyScheduled => "destroy_scheduled",
        State::Destroyed => "destroyed",
    }
}

fn wrap_from(value: Value) -> Shaped<Wrap> {
    let Value::Array(items) = value else {
        return bad("wrap");
    };
    if items.len() != 5 {
        return bad("wrap length");
    }
    let mut it = items.into_iter();
    let wrap_id = fixed(next(&mut it), "wrap_id")?;
    let target = fixed(next(&mut it), "target")?;
    let kind = text(next(&mut it), "wrap kind")?;
    match kind.as_str() {
        "recipient" => Ok(Wrap::Recipient(RecipientWrap {
            wrap_id,
            target,
            holder: fingerprint(next(&mut it))?,
            wrapped: fixed(next(&mut it), "recipient wrapped")?,
        })),
        "recovery" | "passphrase" => {
            let mut cost = array(next(&mut it), 4, "password cost")?;
            Ok(Wrap::Password(PasswordWrap {
                wrap_id,
                target,
                kind: if kind == "recovery" {
                    PasswordKind::Recovery
                } else {
                    PasswordKind::Passphrase
                },
                salt: fixed(next(&mut cost), "salt")?,
                m: uint(&next(&mut cost), "m")?,
                t: uint(&next(&mut cost), "t")?,
                p: uint(&next(&mut cost), "p")?,
                wrapped: bytes(next(&mut it), "password wrapped")?,
            }))
        }
        _ => bad("wrap kind"),
    }
}

fn recipient_from(value: Value) -> Shaped<RecipientWrap> {
    match wrap_from(value)? {
        Wrap::Recipient(w) => Ok(w),
        Wrap::Password(_) => bad("expected a recipient wrap"),
    }
}

fn wraps_from(value: Value, at_least_one: bool) -> Shaped<Vec<Wrap>> {
    let items = list(value, "wraps")?;
    if at_least_one && items.is_empty() {
        return bad("wraps may not be empty");
    }
    items.into_iter().map(wrap_from).collect()
}

fn op_from(value: Value) -> Shaped<Op> {
    let Value::Array(items) = value else {
        return bad("op");
    };
    let mut it = items.into_iter();
    let name = text(next(&mut it), "op name")?;
    let want = match name.as_str() {
        "genesis" | "identity.add" => 5,
        "identity.role" | "root.rotate" | "set.grant" => 3,
        "recovery.add" | "root.grant" => 2,
        "set.rotate" => 8,
        "version.put" => 9,
        "set.create" | "version.state" => 6,
        "alias.set" => 4,
        _ => return bad("unknown op"),
    };
    if it.len() + 1 != want {
        return bad("op length");
    }
    let op = match name.as_str() {
        "genesis" => Op::Genesis {
            x25519: fixed(next(&mut it), "x25519")?,
            ed25519: fixed(next(&mut it), "ed25519")?,
            label: text(next(&mut it), "label")?,
            root_wraps: wraps_from(next(&mut it), true)?,
        },
        "identity.add" => Op::IdentityAdd {
            x25519: fixed(next(&mut it), "x25519")?,
            ed25519: fixed(next(&mut it), "ed25519")?,
            role: role(&text(next(&mut it), "role")?).ok_or(ShapeError::Shape("role"))?,
            label: text(next(&mut it), "label")?,
        },
        "identity.role" => {
            let fingerprint = fingerprint(next(&mut it))?;
            let to = text(next(&mut it), "role")?;
            let change = if to == "removed" {
                RoleChange::Removed
            } else {
                RoleChange::To(role(&to).ok_or(ShapeError::Shape("role"))?)
            };
            Op::IdentityRole {
                fingerprint,
                change,
            }
        }
        "root.rotate" => Op::RootRotate {
            epoch: uint(&next(&mut it), "epoch")?,
            root_wraps: wraps_from(next(&mut it), true)?,
        },
        "recovery.add" => match wrap_from(next(&mut it))? {
            Wrap::Password(w) => Op::RecoveryAdd(w),
            Wrap::Recipient(_) => return bad("recovery.add takes a password wrap"),
        },
        "root.grant" => Op::RootGrant(recipient_from(next(&mut it))?),
        _ => return set_op_from(&name, it),
    };
    Ok(op)
}

fn set_op_from(name: &str, mut it: std::vec::IntoIter<Value>) -> Shaped<Op> {
    let op = match name {
        "set.create" => Op::SetCreate {
            set_id: fixed(next(&mut it), "set_id")?,
            name: text(next(&mut it), "set name")?,
            dek_under_root: bytes(next(&mut it), "dek_under_root")?,
            dek_commit: fixed(next(&mut it), "dek_commit")?,
            wraps: wraps_from(next(&mut it), false)?,
        },
        "set.grant" => Op::SetGrant {
            set_id: fixed(next(&mut it), "set_id")?,
            wrap: recipient_from(next(&mut it))?,
        },
        "set.rotate" => Op::SetRotate {
            set_id: fixed(next(&mut it), "set_id")?,
            epoch: uint(&next(&mut it), "epoch")?,
            dek_under_root: bytes(next(&mut it), "dek_under_root")?,
            dek_commit: fixed(next(&mut it), "dek_commit")?,
            prev_under_new: bytes(next(&mut it), "prev_under_new")?,
            wraps: wraps_from(next(&mut it), false)?,
            renames: list(next(&mut it), "renames")?
                .into_iter()
                .map(|pair| {
                    let mut p = array(pair, 2, "rename")?;
                    Ok((
                        fixed(next(&mut p), "rename secret")?,
                        fixed(next(&mut p), "rename mac")?,
                    ))
                })
                .collect::<Shaped<_>>()?,
        },
        "version.put" => Op::VersionPut {
            set_id: fixed(next(&mut it), "set_id")?,
            secret_id: fixed(next(&mut it), "secret_id")?,
            name_mac: fixed(next(&mut it), "name_mac")?,
            number: uint(&next(&mut it), "number")?,
            epoch: uint(&next(&mut it), "epoch")?,
            payload_hash: fixed(next(&mut it), "payload_hash")?,
            payload_len: uint(&next(&mut it), "payload_len")?,
            expires_at: time_or_null(next(&mut it))?,
        },
        "version.state" => Op::VersionState {
            set_id: fixed(next(&mut it), "set_id")?,
            secret_id: fixed(next(&mut it), "secret_id")?,
            number: uint(&next(&mut it), "number")?,
            state: match text(next(&mut it), "state")?.as_str() {
                "enabled" => State::Enabled,
                "disabled" => State::Disabled,
                "destroy_scheduled" => State::DestroyScheduled,
                "destroyed" => State::Destroyed,
                _ => return bad("state"),
            },
            destroy_at: time_or_null(next(&mut it))?,
        },
        _ => Op::AliasSet {
            set_id: fixed(next(&mut it), "set_id")?,
            secret_id: fixed(next(&mut it), "secret_id")?,
            sealed_aliases: bytes(next(&mut it), "sealed_aliases")?,
        },
    };
    Ok(op)
}

/// Decodes an entry from deterministic CBOR and checks its Appendix A shape.
///
/// # Errors
/// On CBOR that is not deterministic or on any shape mismatch.
pub fn decode_entry(raw: &[u8]) -> Shaped<Entry> {
    let mut it = array(cbor::decode(raw)?, 6, "entry")?;
    let catalog_id = fixed(next(&mut it), "catalog_id")?;
    let seq = uint(&next(&mut it), "seq")?;
    let prev = fixed(next(&mut it), "prev")?;
    let time = time(next(&mut it))?;
    let signer = fingerprint(next(&mut it))?;
    let ops = list(next(&mut it), "ops")?;
    if ops.is_empty() {
        return bad("ops may not be empty");
    }
    let ops = ops.into_iter().map(op_from).collect::<Shaped<Vec<_>>>()?;
    Ok(Entry {
        catalog_id,
        seq,
        prev,
        time,
        signer,
        ops,
    })
}

fn b(bytes: &[u8]) -> Value {
    Value::Bytes(bytes.to_vec())
}

fn t(text: &str) -> Value {
    Value::Text(text.to_owned())
}

fn opt_time(value: Option<&String>) -> Value {
    value.map_or(Value::Null, |s| t(s))
}

fn wrap_value(wrap: &Wrap) -> Value {
    match wrap {
        Wrap::Recipient(w) => recipient_value(w),
        Wrap::Password(w) => Value::Array(vec![
            b(&w.wrap_id),
            b(&w.target),
            t(match w.kind {
                PasswordKind::Recovery => "recovery",
                PasswordKind::Passphrase => "passphrase",
            }),
            Value::Array(vec![
                b(&w.salt),
                Value::Uint(w.m),
                Value::Uint(w.t),
                Value::Uint(w.p),
            ]),
            b(&w.wrapped),
        ]),
    }
}

fn recipient_value(w: &RecipientWrap) -> Value {
    Value::Array(vec![
        b(&w.wrap_id),
        b(&w.target),
        t("recipient"),
        t(&w.holder),
        b(&w.wrapped),
    ])
}

fn wraps_value(wraps: &[Wrap]) -> Value {
    Value::Array(wraps.iter().map(wrap_value).collect())
}

fn op_value(op: &Op) -> Value {
    let items = match op {
        Op::Genesis {
            x25519,
            ed25519,
            label,
            root_wraps,
        } => {
            vec![
                t("genesis"),
                b(x25519),
                b(ed25519),
                t(label),
                wraps_value(root_wraps),
            ]
        }
        Op::IdentityAdd {
            x25519,
            ed25519,
            role,
            label,
        } => {
            vec![
                t("identity.add"),
                b(x25519),
                b(ed25519),
                t(role_name(*role)),
                t(label),
            ]
        }
        Op::IdentityRole {
            fingerprint,
            change,
        } => vec![
            t("identity.role"),
            t(fingerprint),
            t(match change {
                RoleChange::To(r) => role_name(*r),
                RoleChange::Removed => "removed",
            }),
        ],
        Op::RootRotate { epoch, root_wraps } => {
            vec![
                t("root.rotate"),
                Value::Uint(*epoch),
                wraps_value(root_wraps),
            ]
        }
        Op::RecoveryAdd(w) => vec![t("recovery.add"), wrap_value(&Wrap::Password(w.clone()))],
        Op::RootGrant(w) => vec![t("root.grant"), recipient_value(w)],
        _ => set_items(op),
    };
    Value::Array(items)
}

fn set_items(op: &Op) -> Vec<Value> {
    match op {
        Op::SetCreate {
            set_id,
            name,
            dek_under_root,
            dek_commit,
            wraps,
        } => vec![
            t("set.create"),
            b(set_id),
            t(name),
            b(dek_under_root),
            b(dek_commit),
            wraps_value(wraps),
        ],
        Op::SetGrant { set_id, wrap } => vec![t("set.grant"), b(set_id), recipient_value(wrap)],
        Op::SetRotate {
            set_id,
            epoch,
            dek_under_root,
            dek_commit,
            prev_under_new,
            wraps,
            renames,
        } => vec![
            t("set.rotate"),
            b(set_id),
            Value::Uint(*epoch),
            b(dek_under_root),
            b(dek_commit),
            b(prev_under_new),
            wraps_value(wraps),
            Value::Array(
                renames
                    .iter()
                    .map(|(id, mac)| Value::Array(vec![b(id), b(mac)]))
                    .collect(),
            ),
        ],
        Op::VersionPut {
            set_id,
            secret_id,
            name_mac,
            number,
            epoch,
            payload_hash,
            payload_len,
            expires_at,
        } => vec![
            t("version.put"),
            b(set_id),
            b(secret_id),
            b(name_mac),
            Value::Uint(*number),
            Value::Uint(*epoch),
            b(payload_hash),
            Value::Uint(*payload_len),
            opt_time(expires_at.as_ref()),
        ],
        Op::VersionState {
            set_id,
            secret_id,
            number,
            state,
            destroy_at,
        } => vec![
            t("version.state"),
            b(set_id),
            b(secret_id),
            Value::Uint(*number),
            t(state_name(*state)),
            opt_time(destroy_at.as_ref()),
        ],
        Op::AliasSet {
            set_id,
            secret_id,
            sealed_aliases,
        } => {
            vec![t("alias.set"), b(set_id), b(secret_id), b(sealed_aliases)]
        }
        Op::Genesis { .. }
        | Op::IdentityAdd { .. }
        | Op::IdentityRole { .. }
        | Op::RootRotate { .. }
        | Op::RecoveryAdd(_)
        | Op::RootGrant(_) => Vec::new(),
    }
}

/// Encodes an entry in deterministic CBOR.
#[must_use]
pub fn encode_entry(entry: &Entry) -> Vec<u8> {
    cbor::encode(&Value::Array(vec![
        b(&entry.catalog_id),
        Value::Uint(entry.seq),
        b(&entry.prev),
        t(&entry.time),
        t(&entry.signer),
        Value::Array(entry.ops.iter().map(op_value).collect()),
    ]))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fp() -> String {
        "a".repeat(52)
    }

    fn sample() -> Entry {
        let recipient = RecipientWrap {
            wrap_id: [1; 16],
            target: [2; 20],
            holder: fp(),
            wrapped: [3; 80],
        };
        let password = PasswordWrap {
            wrap_id: [4; 16],
            target: [0; 20],
            kind: PasswordKind::Recovery,
            salt: [5; 16],
            m: 65536,
            t: 3,
            p: 1,
            wrapped: vec![6; 82],
        };
        Entry {
            catalog_id: [7; 16],
            seq: 1,
            prev: [0; 32],
            time: "2026-12-16T23:00:00.000Z".into(),
            signer: fp(),
            ops: vec![
                Op::Genesis {
                    x25519: [8; 32],
                    ed25519: [9; 32],
                    label: "laptop".into(),
                    root_wraps: vec![
                        Wrap::Recipient(recipient.clone()),
                        Wrap::Password(password.clone()),
                    ],
                },
                Op::IdentityAdd {
                    x25519: [18; 32],
                    ed25519: [19; 32],
                    role: Role::Writer,
                    label: "ci".into(),
                },
                Op::IdentityRole {
                    fingerprint: fp(),
                    change: RoleChange::Removed,
                },
                Op::RootRotate {
                    epoch: 2,
                    root_wraps: vec![Wrap::Recipient(recipient.clone())],
                },
                Op::SetCreate {
                    set_id: [10; 16],
                    name: "prod".into(),
                    dek_under_root: vec![11; 82],
                    dek_commit: [12; 32],
                    wraps: vec![Wrap::Recipient(recipient.clone())],
                },
                Op::RecoveryAdd(password),
                Op::RootGrant(recipient.clone()),
                Op::SetRotate {
                    set_id: [10; 16],
                    epoch: 2,
                    dek_under_root: vec![11; 82],
                    dek_commit: [12; 32],
                    prev_under_new: vec![13; 82],
                    wraps: vec![],
                    renames: vec![([14; 16], [15; 32])],
                },
                Op::VersionPut {
                    set_id: [10; 16],
                    secret_id: [14; 16],
                    name_mac: [15; 32],
                    number: 1,
                    epoch: 2,
                    payload_hash: [16; 32],
                    payload_len: 256,
                    expires_at: None,
                },
                Op::VersionState {
                    set_id: [10; 16],
                    secret_id: [14; 16],
                    number: 1,
                    state: State::DestroyScheduled,
                    destroy_at: Some("2027-01-16T23:00:00.000Z".into()),
                },
                Op::AliasSet {
                    set_id: [10; 16],
                    secret_id: [14; 16],
                    sealed_aliases: vec![17; 90],
                },
                Op::SetGrant {
                    set_id: [10; 16],
                    wrap: recipient,
                },
            ],
        }
    }

    #[test]
    fn entries_round_trip_byte_for_byte() {
        let entry = sample();
        let raw = encode_entry(&entry);
        let back = decode_entry(&raw).unwrap();
        assert_eq!(back, entry);
        assert_eq!(encode_entry(&back), raw);
    }

    #[test]
    fn wrong_shapes_are_refused() {
        let mut entry = sample();
        entry.signer = "short".into();
        assert!(decode_entry(&encode_entry(&entry)).is_err());
        let mut entry = sample();
        entry.time = "2026-12-16".into();
        assert!(decode_entry(&encode_entry(&entry)).is_err());
        let mut entry = sample();
        entry.ops.clear();
        assert!(decode_entry(&encode_entry(&entry)).is_err());
        let unknown = cbor::encode(&Value::Array(vec![
            b(&[7; 16]),
            Value::Uint(1),
            b(&[0; 32]),
            t("2026-12-16T23:00:00.000Z"),
            t(&fp()),
            Value::Array(vec![Value::Array(vec![t("secret.drop")])]),
        ]));
        assert_eq!(decode_entry(&unknown), Err(ShapeError::Shape("unknown op")));
        let empty_root = Op::RootRotate {
            epoch: 1,
            root_wraps: vec![],
        };
        let mut entry = sample();
        entry.ops = vec![empty_root];
        assert!(decode_entry(&encode_entry(&entry)).is_err());
    }
}
