//! Entry and whole-catalog vectors: a two-entry log built with envs-core, its signatures and
//! hashes, a replay and read of it, and tampered copies that replay MUST refuse.

use std::collections::BTreeMap;

use curve25519_dalek::edwards::CompressedEdwardsY;
use envs_core::op::{
    Entry, Op, PasswordKind, PasswordWrap, RecipientWrap, Wrap, decode_entry, encode_entry,
};
use envs_crypto::identity::{Identity, fingerprint, verify};
use envs_crypto::kdf::sha256;
use envs_crypto::v5::{self, SetEpoch, Use};
use envs_crypto::{Key32, envelope, fixed};
use envs_store::payload::{self, Payload};
use envs_store::read::{aliases, find};
use envs_store::replay::root_target;
use envs_store::{Keys, LogRow, Unlock, replay};
use zeroize::Zeroizing;

use crate::fixture::{TIME, array_of, bytes_of, hex, identity, key, take, uuid};
use crate::json::{Json, n, obj, s};

const SET_NAME: &str = "app";
const NAME: &str = "DATABASE_URL";
const VALUE: &[u8] = b"postgres://fixture:not-a-secret@localhost/test";

fn row(entry: &Entry, signer: &Identity) -> LogRow {
    let bytes = encode_entry(entry);
    LogRow {
        seq: entry.seq,
        sig: signer.sign(&v5::entry_message(&bytes)),
        entry: bytes,
    }
}

fn genesis(cat: &[u8; 16], x25519: [u8; 32], ed25519: [u8; 32], label: &str) -> Entry {
    let fp = fingerprint(&x25519, &ed25519);
    let info = v5::wrap_recipient_info(cat, &root_target(1), &uuid("wrap/root/owner"), &fp);
    let wrapped = fixed::recipient_wrap_with_ikm_e(
        &x25519,
        &info,
        &key("root key/1"),
        &take("ikm_e/root/owner"),
    )
    .unwrap();
    Entry {
        catalog_id: *cat,
        seq: 1,
        prev: [0; 32],
        time: TIME.to_owned(),
        signer: fp.clone(),
        ops: vec![Op::Genesis {
            x25519,
            ed25519,
            label: label.to_owned(),
            root_wraps: vec![Wrap::Recipient(RecipientWrap {
                wrap_id: uuid("wrap/root/owner"),
                target: root_target(1),
                holder: fp,
                wrapped: wrapped.try_into().unwrap(),
            })],
        }],
    }
}

struct Built {
    cat: [u8; 16],
    owner: Identity,
    owner_x25519_secret: [u8; 32],
    owner_ed25519_seed: [u8; 32],
    rows: Vec<LogRow>,
    blobs: Vec<([u8; 32], Vec<u8>)>,
}

fn sealed_padded(key: &Key32, epoch: u32, nonce: &str, content: &[u8], ctx: &[u8]) -> Vec<u8> {
    let padded = v5::pad(content).unwrap();
    fixed::envelope_with_nonce(key, epoch, &take(nonce), &padded, ctx).unwrap()
}

fn build() -> Built {
    let cat = uuid("catalog");
    let owner = identity("owner");
    let first = genesis(
        &cat,
        owner.identity.x25519_public(),
        owner.identity.ed25519_public(),
        "owner",
    );
    let row1 = row(&first, &owner.identity);
    let set_id = uuid("set/app");
    let secret_id = uuid("secret/DATABASE_URL");
    let dek = key("dek/app/1");
    let at = SetEpoch {
        catalog_id: &cat,
        set_id: &set_id,
        epoch: 1,
    };
    let dek_under_root = fixed::envelope_with_nonce(
        &key("root key/1"),
        1,
        &take("nonce/set-dek"),
        dek.expose(),
        &v5::set_dek_context(at, 1),
    )
    .unwrap();
    let content = payload::encode(&Payload {
        name: NAME.to_owned(),
        value: Zeroizing::new(VALUE.to_vec()),
        labels: BTreeMap::from([("env".to_owned(), "test".to_owned())]),
        origin: None,
    });
    let blob = sealed_padded(
        &v5::use_key(&dek, at, Use::Version),
        1,
        "nonce/version/1",
        &content,
        &v5::version_context(at, &secret_id, 1),
    );
    let sealed_aliases = sealed_padded(
        &v5::use_key(&dek, at, Use::Aliases),
        1,
        "nonce/aliases/2",
        &payload::encode_aliases(&BTreeMap::from([("current".to_owned(), 1)])),
        &v5::aliases_context(at, &secret_id, 2),
    );
    let payload_hash = sha256(&blob);
    let second = Entry {
        catalog_id: cat,
        seq: 2,
        prev: v5::entry_hash(&row1.entry, &row1.sig),
        time: TIME.to_owned(),
        signer: owner.identity.fingerprint(),
        ops: vec![
            Op::SetCreate {
                set_id,
                name: SET_NAME.to_owned(),
                dek_under_root,
                dek_commit: v5::dek_commit(&dek, at),
                wraps: Vec::new(),
            },
            Op::VersionPut {
                set_id,
                secret_id,
                name_mac: v5::name_mac(&dek, at, NAME),
                number: 1,
                epoch: 1,
                payload_hash,
                payload_len: u64::try_from(blob.len()).unwrap(),
                expires_at: None,
            },
            Op::AliasSet {
                set_id,
                secret_id,
                sealed_aliases,
            },
        ],
    };
    let row2 = row(&second, &owner.identity);
    Built {
        cat,
        owner: owner.identity,
        owner_x25519_secret: owner.x25519_secret,
        owner_ed25519_seed: owner.ed25519_seed,
        rows: vec![row1, row2],
        blobs: vec![(payload_hash, blob)],
    }
}

fn entry_case(bytes: &[u8], x25519_secret: [u8; 32], ed25519_seed: [u8; 32]) -> Json {
    let entry = decode_entry(bytes).unwrap();
    assert_eq!(encode_entry(&entry), bytes);
    let signer = Identity::from_secrets(
        Key32::from_bytes(x25519_secret),
        &Key32::from_bytes(ed25519_seed),
    )
    .unwrap();
    assert_eq!(signer.fingerprint(), entry.signer);
    let message = v5::entry_message(bytes);
    let sig = signer.sign(&message);
    verify(&signer.ed25519_public(), &message, &sig).unwrap();
    obj([
        ("signer_x25519_secret", hex(&x25519_secret)),
        ("signer_ed25519_seed", hex(&ed25519_seed)),
        ("signer_ed25519_public", hex(&signer.ed25519_public())),
        ("entry", hex(bytes)),
        ("signing_input", hex(&message)),
        ("sig", hex(&sig)),
        ("entry_hash", hex(&v5::entry_hash(bytes, &sig))),
    ])
}

pub fn entries_generate() -> Json {
    let built = build();
    let owner = identity("owner");
    Json::Array(
        built
            .rows
            .iter()
            .map(|r| entry_case(&r.entry, owner.x25519_secret, owner.ed25519_seed))
            .collect(),
    )
}

pub fn entries_check(section: &Json) {
    for c in section.list() {
        let got = entry_case(
            &bytes_of(c.get("entry")),
            array_of(c.get("signer_x25519_secret")),
            array_of(c.get("signer_ed25519_seed")),
        );
        assert_eq!(got, *c);
    }
}

fn rows_json(rows: &[LogRow]) -> Json {
    Json::Array(
        rows.iter()
            .map(|r| {
                obj([
                    ("seq", n(r.seq)),
                    ("entry", hex(&r.entry)),
                    ("sig", hex(&r.sig)),
                ])
            })
            .collect(),
    )
}

fn rows_of(value: &Json) -> Vec<LogRow> {
    value
        .list()
        .iter()
        .map(|r| LogRow {
            seq: r.get("seq").num(),
            entry: bytes_of(r.get("entry")),
            sig: array_of(r.get("sig")),
        })
        .collect()
}

/// Replays, then reads the one value through the owner's identity the way section 7.5 does.
fn replay_and_read(built: &Built) -> Json {
    let state = replay(&built.cat, &built.rows).unwrap();
    let keys = Keys::new(&state, Unlock::Identity(&built.owner)).unwrap();
    let (set, secret) = find(&state, &keys, SET_NAME, NAME).unwrap();
    let number = aliases(&state, &keys, secret).unwrap()["current"];
    let version = secret.version(number).unwrap();
    let (hash, blob) = &built.blobs[0];
    assert_eq!(
        (version.payload_hash, version.payload_len),
        (*hash, u64::try_from(blob.len()).unwrap())
    );
    assert_eq!(sha256(blob), *hash);
    let dek = keys.dek(&set.id, version.epoch).unwrap();
    let at = SetEpoch {
        catalog_id: &built.cat,
        set_id: &set.id,
        epoch: version.epoch,
    };
    let (epoch, padded) = envelope::open(
        &v5::use_key(&dek, at, Use::Version),
        blob,
        &v5::version_context(at, &secret.id, number),
    )
    .unwrap();
    assert_eq!(epoch, version.epoch);
    let read = payload::decode(v5::unpad(&padded).unwrap()).unwrap();
    obj([
        ("catalog_id", hex(&built.cat)),
        ("owner_x25519_secret", hex(&built.owner_x25519_secret)),
        ("owner_ed25519_seed", hex(&built.owner_ed25519_seed)),
        ("rows", rows_json(&built.rows)),
        (
            "blobs",
            Json::Array(vec![obj([("hash", hex(hash)), ("bytes", hex(blob))])]),
        ),
        ("genesis_hash", hex(&state.genesis_hash)),
        ("head_seq", n(state.head_seq())),
        ("head_hash", hex(&state.head_hash())),
        ("set", s(SET_NAME)),
        ("name", s(read.name.clone())),
        ("current", n(number)),
        ("value", hex(&read.value)),
    ])
}

fn refusal(why: &str, cat: &[u8; 16], rows: &[LogRow]) -> Json {
    let e = replay(cat, rows).expect_err(why);
    obj([
        ("why", s(why)),
        ("catalog_id", hex(cat)),
        ("rows", rows_json(rows)),
        ("error", s("replay")),
        ("at_seq", n(e.seq)),
        ("reason", s(e.reason)),
    ])
}

fn resigned(r: &LogRow, signer: &Identity, edit: impl FnOnce(&mut Vec<u8>)) -> LogRow {
    let mut entry = r.entry.clone();
    edit(&mut entry);
    LogRow {
        seq: r.seq,
        sig: signer.sign(&v5::entry_message(&entry)),
        entry,
    }
}

/// A genesis with the given Ed25519 key, its label varied until the signature passes the
/// cofactorless equation: only the key checks of section 4 can refuse it.
fn lenient_genesis(built: &Built, ed25519: [u8; 32], sign: impl Fn(&[u8]) -> [u8; 64]) -> LogRow {
    let x25519 = identity("owner").identity.x25519_public();
    (0u32..256)
        .map(|i| {
            let entry = encode_entry(&genesis(&built.cat, x25519, ed25519, &format!("owner {i}")));
            let sig = sign(&v5::entry_message(&entry));
            LogRow { seq: 1, entry, sig }
        })
        .find(|r| {
            crate::ed25519::lenient_cofactorless(&ed25519, &v5::entry_message(&r.entry), &r.sig)
        })
        .unwrap()
}

/// A valid key plus a point of order 8, signed with the owner's seed over that encoding.
fn mixed_order_genesis(built: &Built) -> LogRow {
    let owner = identity("owner");
    let point = CompressedEdwardsY(owner.identity.ed25519_public())
        .decompress()
        .unwrap();
    let mixed = (point + crate::ed25519::order_eight())
        .compress()
        .to_bytes();
    lenient_genesis(built, mixed, |msg| {
        crate::ed25519::sign_with_seed(&owner.ed25519_seed, &mixed, msg)
    })
}

fn keyless_genesis(built: &Built, ed25519: [u8; 32]) -> LogRow {
    lenient_genesis(built, ed25519, |msg| {
        crate::ed25519::sign_without_key(&ed25519, msg)
    })
}

/// The genesis with a recovery root wrap taken from a refused password-wrap case, so replay
/// meets a cost outside the bounds; the wrap opens under that cost, which replay never tries.
fn low_cost_genesis(built: &Built, refused: &Json) -> LogRow {
    let mut entry = decode_entry(&built.rows[0].entry).unwrap();
    let Op::Genesis { root_wraps, .. } = &mut entry.ops[0] else {
        panic!("seq 1 is a genesis");
    };
    root_wraps.push(Wrap::Password(PasswordWrap {
        wrap_id: uuid("wrap/root/recovery"),
        target: root_target(1),
        kind: PasswordKind::Recovery,
        salt: array_of(refused.get("salt")),
        m: refused.get("m").num(),
        t: refused.get("t").num(),
        p: refused.get("p").num(),
        wrapped: bytes_of(refused.get("wrapped")),
    }));
    row(&entry, &built.owner)
}

pub fn catalog_generate(password_wrap: &Json) -> Json {
    let built = build();
    let valid = replay_and_read(&built);
    let [row1, row2] = [built.rows[0].clone(), built.rows[1].clone()];
    let owner = &built.owner;
    let seq_byte = 1 + 1 + 16;
    assert_eq!(row1.entry[seq_byte], 0x01);
    let long_seq = resigned(&row1, owner, |e| {
        e.splice(seq_byte..=seq_byte, [0x18, 0x01]);
    });
    let mut bad_time = decode_entry(&row2.entry).unwrap();
    "2026-02-29T21:00:00.000Z".clone_into(&mut bad_time.time);
    let bad_time = row(&bad_time, owner);
    let mut high_s = row2.clone();
    high_s.sig = crate::ed25519::plus_l(&row2.sig);
    let mut trailing = row2.clone();
    trailing.entry.push(0x00);
    let trailing = resigned(&trailing, owner, |_| {});
    let low_memory = password_wrap
        .get("invalid")
        .list()
        .iter()
        .find(|c| c.get("m").num() == 65_535)
        .unwrap();
    let order_eight = crate::ed25519::order_eight().compress().to_bytes();
    let invalid = vec![
        refusal(
            "genesis seq 1 encoded in two bytes",
            &built.cat,
            &[long_seq, row2.clone()],
        ),
        refusal(
            "entry 2 time is 29 February of a common year",
            &built.cat,
            &[row1.clone(), bad_time],
        ),
        refusal(
            "entry 2 signature has S + L",
            &built.cat,
            &[row1.clone(), high_s],
        ),
        refusal(
            "entry 2 has a trailing byte",
            &built.cat,
            &[row1.clone(), trailing],
        ),
        refusal(
            "genesis key is mixed order, signature passes the cofactorless equation",
            &built.cat,
            &[mixed_order_genesis(&built)],
        ),
        refusal(
            "genesis key is a point of order 8, signature passes the cofactorless equation",
            &built.cat,
            &[keyless_genesis(&built, order_eight)],
        ),
        refusal(
            "genesis key is the identity encoded as y = p + 1, non-canonical and small order",
            &built.cat,
            &[keyless_genesis(
                &built,
                crate::ed25519::identity_as_p_plus_one(),
            )],
        ),
        refusal(
            "genesis recovery wrap has m = 65535 KiB, below the section 7.2 bound",
            &built.cat,
            &[low_cost_genesis(&built, low_memory)],
        ),
    ];
    obj([("valid", valid), ("invalid", Json::Array(invalid))])
}

pub fn catalog_check(section: &Json) {
    let valid = section.get("valid");
    let blobs = valid
        .get("blobs")
        .list()
        .iter()
        .map(|b| (array_of(b.get("hash")), bytes_of(b.get("bytes"))))
        .collect();
    let x25519_secret = array_of(valid.get("owner_x25519_secret"));
    let ed25519_seed = array_of(valid.get("owner_ed25519_seed"));
    let owner = Identity::from_secrets(
        Key32::from_bytes(x25519_secret),
        &Key32::from_bytes(ed25519_seed),
    )
    .unwrap();
    let built = Built {
        cat: array_of(valid.get("catalog_id")),
        owner,
        owner_x25519_secret: x25519_secret,
        owner_ed25519_seed: ed25519_seed,
        rows: rows_of(valid.get("rows")),
        blobs,
    };
    assert_eq!(replay_and_read(&built), *valid);
    for c in section.get("invalid").list() {
        let got = refusal(
            c.get("why").str(),
            &array_of(c.get("catalog_id")),
            &rows_of(c.get("rows")),
        );
        assert_eq!(got, *c);
    }
}
