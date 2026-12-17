//! Sealing vectors: the envelope, HPKE recipient wraps with a fixed ephemeral IKM, and
//! password wraps at the smallest Argon2id cost section 7.2 allows (the writer default).

use envs_crypto::fixed;
use envs_crypto::kdf::{Argon2Cost, argon2id};
use envs_crypto::recovery::{self, Method};
use envs_crypto::v5::{self, SetEpoch};
use envs_crypto::{Key32, envelope, hpke_wrap};
use envs_store::replay::{root_target, set_target};
use hpke::kem::X25519HkdfSha256;
use hpke::{Kem, Serializable};

use crate::fixture::{array_of, bytes_of, hex, identity, key, key_of, take, u32_of, uuid};
use crate::json::{Json, n, obj, s};
use crate::primitives::crypto_class;

fn envelope_case(key: &Key32, key_epoch: u32, nonce: &[u8; 24], plain: &[u8], ctx: &[u8]) -> Json {
    let sealed = fixed::envelope_with_nonce(key, key_epoch, nonce, plain, ctx).unwrap();
    let (epoch, opened) = envelope::open(key, &sealed, ctx).unwrap();
    assert_eq!((epoch, opened.as_slice()), (key_epoch, plain));
    obj([
        ("key", hex(key.expose())),
        ("key_epoch", n(key_epoch)),
        ("nonce", hex(nonce)),
        ("plaintext", hex(plain)),
        ("context", hex(ctx)),
        ("envelope", hex(&sealed)),
    ])
}

fn open_refusal(why: &str, key: &Key32, sealed: &[u8], ctx: &[u8]) -> Json {
    let e = envelope::open(key, sealed, ctx).expect_err(why);
    obj([
        ("why", s(why)),
        ("key", hex(key.expose())),
        ("context", hex(ctx)),
        ("envelope", hex(sealed)),
        ("error", s(crypto_class(&e))),
    ])
}

pub fn envelope_generate() -> Json {
    let cat = uuid("catalog");
    let set = uuid("set/app");
    let at = SetEpoch {
        catalog_id: &cat,
        set_id: &set,
        epoch: 1,
    };
    let rk = key("root key/1");
    let dek_ctx = v5::set_dek_context(at, 1);
    let padded = v5::pad(b"fixed test payload, not a secret").unwrap();
    let version_key = v5::use_key(&key("dek/app/1"), at, v5::Use::Version);
    let version_ctx = v5::version_context(at, &uuid("secret/DATABASE_URL"), 1);
    let valid = vec![
        envelope_case(
            &rk,
            1,
            &take("nonce/set-dek"),
            key("dek/app/1").expose(),
            &dek_ctx,
        ),
        envelope_case(&key("envelope/empty"), 0, &take("nonce/empty"), b"", b""),
        envelope_case(
            &version_key,
            1,
            &take("nonce/version"),
            &padded,
            &version_ctx,
        ),
    ];
    let base = fixed::envelope_with_nonce(
        &rk,
        1,
        &take("nonce/set-dek"),
        key("dek/app/1").expose(),
        &dek_ctx,
    )
    .unwrap();
    let edit = |at: usize, value: u8| {
        let mut out = base.clone();
        out[at] = value;
        out
    };
    let flip = |at: usize| edit(at, base[at] ^ 1);
    let mut short_nonce = base[..9].to_vec();
    short_nonce.push(12);
    short_nonce.extend_from_slice(&base[10..22]);
    short_nonce.extend_from_slice(&base[34..]);
    let mut other_ctx = dek_ctx.clone();
    *other_ctx.last_mut().unwrap() ^= 1;
    let invalid = vec![
        open_refusal("tag altered", &rk, &flip(base.len() - 1), &dek_ctx),
        open_refusal("ciphertext altered", &rk, &flip(40), &dek_ctx),
        open_refusal("key_epoch in the header altered", &rk, &flip(8), &dek_ctx),
        open_refusal("nonce altered", &rk, &flip(20), &dek_ctx),
        open_refusal("format byte 1", &rk, &edit(4, 1), &dek_ctx),
        open_refusal("format byte 3", &rk, &edit(4, 3), &dek_ctx),
        open_refusal("nonce length 12", &rk, &short_nonce, &dek_ctx),
        open_refusal("magic is not ENVC", &rk, &edit(3, b'D'), &dek_ctx),
        open_refusal("other context", &rk, &base, &other_ctx),
        open_refusal("other key", &key("root key/2"), &base, &dek_ctx),
        open_refusal(
            "truncated inside the tag",
            &rk,
            &base[..base.len() - 1],
            &dek_ctx,
        ),
        open_refusal("header only", &rk, &base[..34], &dek_ctx),
    ];
    obj([
        ("valid", Json::Array(valid)),
        ("invalid", Json::Array(invalid)),
    ])
}

pub fn envelope_check(section: &Json) {
    for c in section.get("valid").list() {
        let got = envelope_case(
            &key_of(c.get("key")),
            u32_of(c.get("key_epoch")),
            &array_of(c.get("nonce")),
            &bytes_of(c.get("plaintext")),
            &bytes_of(c.get("context")),
        );
        assert_eq!(got, *c);
    }
    for c in section.get("invalid").list() {
        let got = open_refusal(
            c.get("why").str(),
            &key_of(c.get("key")),
            &bytes_of(c.get("envelope")),
            &bytes_of(c.get("context")),
        );
        assert_eq!(got, *c);
    }
}

struct RecipientInput {
    secret: [u8; 32],
    holder: String,
    catalog_id: [u8; 16],
    target: [u8; 20],
    wrap_id: [u8; 16],
    key: Key32,
    ikm_e: [u8; 32],
}

fn recipient_case(i: &RecipientInput) -> Json {
    let secret = Key32::from_bytes(i.secret);
    let public = hpke_wrap::public_of(&secret).unwrap();
    let info = v5::wrap_recipient_info(&i.catalog_id, &i.target, &i.wrap_id, &i.holder);
    let wrapped = fixed::recipient_wrap_with_ikm_e(&public, &info, &i.key, &i.ikm_e).unwrap();
    assert_eq!(wrapped.len(), 80);
    let opened = hpke_wrap::open(&secret, &info, &wrapped).unwrap();
    assert_eq!(opened.expose(), i.key.expose());
    let (sk_e, pk_e) = <X25519HkdfSha256 as Kem>::derive_keypair(&i.ikm_e);
    assert_eq!(pk_e.to_bytes().as_slice(), &wrapped[..32]);
    obj([
        ("recipient_x25519_secret", hex(&i.secret)),
        ("recipient_x25519_public", hex(&public)),
        ("holder", s(i.holder.clone())),
        ("catalog_id", hex(&i.catalog_id)),
        ("target", hex(&i.target)),
        ("wrap_id", hex(&i.wrap_id)),
        ("info", hex(&info)),
        ("key", hex(i.key.expose())),
        ("ikm_e", hex(&i.ikm_e)),
        ("sk_e", hex(&sk_e.to_bytes())),
        ("enc", hex(&wrapped[..32])),
        ("wrapped", hex(&wrapped)),
    ])
}

fn wrap_open_refusal(why: &str, secret: &[u8; 32], info: &[u8], wrapped: &[u8]) -> Json {
    let e = hpke_wrap::open(&Key32::from_bytes(*secret), info, wrapped).expect_err(why);
    obj([
        ("why", s(why)),
        ("recipient_x25519_secret", hex(secret)),
        ("info", hex(info)),
        ("wrapped", hex(wrapped)),
        ("error", s(crypto_class(&e))),
    ])
}

fn wrap_seal_refusal(why: &str, public: &[u8; 32]) -> Json {
    let e = hpke_wrap::seal(public, b"info", &key("dek/app/1")).expect_err(why);
    obj([
        ("why", s(why)),
        ("recipient_x25519_public", hex(public)),
        ("error", s(crypto_class(&e))),
    ])
}

pub fn recipient_generate() -> Json {
    let owner = identity("owner");
    let writer = identity("writer");
    let root = RecipientInput {
        secret: owner.x25519_secret,
        holder: owner.identity.fingerprint(),
        catalog_id: uuid("catalog"),
        target: root_target(1),
        wrap_id: uuid("wrap/root/owner"),
        key: key("root key/1"),
        ikm_e: take("ikm_e/root/owner"),
    };
    let set = RecipientInput {
        secret: writer.x25519_secret,
        holder: writer.identity.fingerprint(),
        catalog_id: uuid("catalog"),
        target: set_target(&uuid("set/app"), 1),
        wrap_id: uuid("wrap/set/writer"),
        key: key("dek/app/1"),
        ikm_e: take("ikm_e/set/writer"),
    };
    let valid = vec![recipient_case(&root), recipient_case(&set)];
    let info = v5::wrap_recipient_info(&root.catalog_id, &root.target, &root.wrap_id, &root.holder);
    let public = hpke_wrap::public_of(&Key32::from_bytes(root.secret)).unwrap();
    let wrapped = fixed::recipient_wrap_with_ikm_e(&public, &info, &root.key, &root.ikm_e).unwrap();
    let flip = |at: usize| {
        let mut out = wrapped.clone();
        out[at] ^= 1;
        out
    };
    let mut longer = wrapped.clone();
    longer.push(0);
    let other_info =
        v5::wrap_recipient_info(&root.catalog_id, &root.target, &root.wrap_id, &set.holder);
    let open_refused = vec![
        wrap_open_refusal("enc altered", &root.secret, &info, &flip(3)),
        wrap_open_refusal("ciphertext altered", &root.secret, &info, &flip(40)),
        wrap_open_refusal("tag altered", &root.secret, &info, &flip(79)),
        wrap_open_refusal("79 bytes", &root.secret, &info, &wrapped[..79]),
        wrap_open_refusal("81 bytes", &root.secret, &info, &longer),
        wrap_open_refusal(
            "info names another holder",
            &root.secret,
            &other_info,
            &wrapped,
        ),
        wrap_open_refusal("another recipient secret", &set.secret, &info, &wrapped),
    ];
    let mut high_bit = public;
    high_bit[31] |= 0x80;
    let mut p = [0xff; 32];
    p[0] = 0xed;
    p[31] = 0x7f;
    let mut one = [0u8; 32];
    one[0] = 1;
    let order_eight: [u8; 32] =
        crate::fixture::unhex("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800")
            .try_into()
            .unwrap();
    let seal_refused = vec![
        wrap_seal_refusal("u = 0, small order", &[0; 32]),
        wrap_seal_refusal("u = 1, small order", &one),
        wrap_seal_refusal("a point of order 8", &order_eight),
        wrap_seal_refusal("u = p, not canonical", &p),
        wrap_seal_refusal("bit 255 set", &high_bit),
    ];
    obj([
        ("valid", Json::Array(valid)),
        ("open_refused", Json::Array(open_refused)),
        ("seal_refused", Json::Array(seal_refused)),
    ])
}

pub fn recipient_check(section: &Json) {
    for c in section.get("valid").list() {
        let input = RecipientInput {
            secret: array_of(c.get("recipient_x25519_secret")),
            holder: c.get("holder").str().to_owned(),
            catalog_id: array_of(c.get("catalog_id")),
            target: array_of(c.get("target")),
            wrap_id: array_of(c.get("wrap_id")),
            key: key_of(c.get("key")),
            ikm_e: array_of(c.get("ikm_e")),
        };
        assert_eq!(recipient_case(&input), *c);
    }
    for c in section.get("open_refused").list() {
        let got = wrap_open_refusal(
            c.get("why").str(),
            &array_of(c.get("recipient_x25519_secret")),
            &bytes_of(c.get("info")),
            &bytes_of(c.get("wrapped")),
        );
        assert_eq!(got, *c);
    }
    for c in section.get("seal_refused").list() {
        let got = wrap_seal_refusal(
            c.get("why").str(),
            &array_of(c.get("recipient_x25519_public")),
        );
        assert_eq!(got, *c);
    }
}

struct PasswordInput {
    method: Method,
    typed: String,
    salt: [u8; 16],
    cost: Argon2Cost,
    catalog_id: [u8; 16],
    target: [u8; 20],
    wrap_id: [u8; 16],
    key: Key32,
    nonce: [u8; 24],
}

fn pwkdf_input(method: Method, typed: &str) -> Vec<u8> {
    match method {
        Method::Recovery => recovery::normalise(typed).unwrap().to_vec(),
        Method::Passphrase => {
            let input = recovery::passphrase_for_writer(typed).unwrap();
            assert_eq!(*input, *recovery::passphrase_input(typed));
            input.to_vec()
        }
    }
}

fn password_case(i: &PasswordInput) -> Json {
    let input = pwkdf_input(i.method, &i.typed);
    let ctx = recovery::wrap_context(
        &i.catalog_id,
        &i.target,
        &i.wrap_id,
        i.method,
        &i.salt,
        i.cost,
    );
    let wrap_key = argon2id(&input, &i.salt, i.cost).unwrap();
    let wrapped = fixed::envelope_with_nonce(&wrap_key, 0, &i.nonce, i.key.expose(), &ctx).unwrap();
    obj([
        ("method", s(i.method.name())),
        ("typed", hex(i.typed.as_bytes())),
        ("pwkdf_input", hex(&input)),
        ("salt", hex(&i.salt)),
        ("m", n(i.cost.m_kib)),
        ("t", n(i.cost.t)),
        ("p", n(i.cost.p)),
        ("catalog_id", hex(&i.catalog_id)),
        ("target", hex(&i.target)),
        ("wrap_id", hex(&i.wrap_id)),
        ("context", hex(&ctx)),
        ("wrap_key", hex(wrap_key.expose())),
        ("key", hex(i.key.expose())),
        ("nonce", hex(&i.nonce)),
        ("wrapped", hex(&wrapped)),
    ])
}

fn password_refusal(
    why: &str,
    method: Method,
    input: &[u8],
    salt: &[u8; 16],
    cost: Argon2Cost,
    wrapped: &[u8],
    ctx: &[u8],
) -> Json {
    let e = recovery::open(input, salt, cost, wrapped, ctx).expect_err(why);
    obj([
        ("why", s(why)),
        ("method", s(method.name())),
        ("pwkdf_input", hex(input)),
        ("salt", hex(salt)),
        ("m", n(cost.m_kib)),
        ("t", n(cost.t)),
        ("p", n(cost.p)),
        ("context", hex(ctx)),
        ("wrapped", hex(wrapped)),
        ("error", s(crypto_class(&e))),
    ])
}

fn method_named(name: &str) -> Method {
    match name {
        "recovery" => Method::Recovery,
        "passphrase" => Method::Passphrase,
        other => panic!("unknown method {other}"),
    }
}

fn cost_of(c: &Json) -> Argon2Cost {
    Argon2Cost {
        m_kib: u32_of(c.get("m")),
        t: u32_of(c.get("t")),
        p: u32_of(c.get("p")),
    }
}

pub fn password_generate() -> Json {
    let recovery_in = PasswordInput {
        method: Method::Recovery,
        typed: "8ma1n-xk4ro-qzt7v-h2c9w-d5e6f-y".to_owned(),
        salt: take("salt/recovery"),
        cost: Argon2Cost::WRITE,
        catalog_id: uuid("catalog"),
        target: root_target(1),
        wrap_id: uuid("wrap/root/recovery"),
        key: key("root key/1"),
        nonce: take("nonce/recovery"),
    };
    let passphrase_in = PasswordInput {
        method: Method::Passphrase,
        typed: "fixed test passphrase, cafe\u{301} au lait".to_owned(),
        salt: take("salt/passphrase"),
        cost: Argon2Cost::WRITE,
        catalog_id: uuid("catalog"),
        target: root_target(1),
        wrap_id: uuid("wrap/root/passphrase"),
        key: key("root key/1"),
        nonce: take("nonce/passphrase"),
    };
    let valid = vec![password_case(&recovery_in), password_case(&passphrase_in)];
    let r = &recovery_in;
    let input = pwkdf_input(r.method, &r.typed);
    let ctx = recovery::wrap_context(
        &r.catalog_id,
        &r.target,
        &r.wrap_id,
        r.method,
        &r.salt,
        r.cost,
    );
    let wrapped = bytes_of(valid[0].get("wrapped"));
    let with = |m_kib: u32, t: u32, p: u32| Argon2Cost { m_kib, t, p };
    let refuse = |why: &str, input: &[u8], cost: Argon2Cost| {
        password_refusal(why, r.method, input, &r.salt, cost, &wrapped, &ctx)
    };
    let mut wrong = input.clone();
    assert_eq!(wrong[0], b'8');
    wrong[0] = b'9';
    let invalid = vec![
        refuse("m below 65536 KiB", &input, with(65_535, 3, 1)),
        refuse("m above 1048576 KiB", &input, with(1_048_577, 3, 1)),
        refuse("t below 3", &input, with(65_536, 2, 1)),
        refuse("t above 16", &input, with(65_536, 17, 1)),
        refuse("p of 0", &input, with(65_536, 3, 0)),
        refuse("p above 4", &input, with(65_536, 3, 5)),
        refuse("another recovery code", &wrong, r.cost),
    ];
    obj([
        ("valid", Json::Array(valid)),
        ("invalid", Json::Array(invalid)),
    ])
}

pub fn password_check(section: &Json) {
    for c in section.get("valid").list() {
        let input = PasswordInput {
            method: method_named(c.get("method").str()),
            typed: String::from_utf8(bytes_of(c.get("typed"))).unwrap(),
            salt: array_of(c.get("salt")),
            cost: cost_of(c),
            catalog_id: array_of(c.get("catalog_id")),
            target: array_of(c.get("target")),
            wrap_id: array_of(c.get("wrap_id")),
            key: key_of(c.get("key")),
            nonce: array_of(c.get("nonce")),
        };
        assert_eq!(password_case(&input), *c);
        let opened = recovery::open(
            &bytes_of(c.get("pwkdf_input")),
            &input.salt,
            input.cost,
            &bytes_of(c.get("wrapped")),
            &bytes_of(c.get("context")),
        )
        .unwrap();
        assert_eq!(opened.expose(), input.key.expose());
    }
    for c in section.get("invalid").list() {
        let got = password_refusal(
            c.get("why").str(),
            method_named(c.get("method").str()),
            &bytes_of(c.get("pwkdf_input")),
            &array_of(c.get("salt")),
            cost_of(c),
            &bytes_of(c.get("wrapped")),
            &bytes_of(c.get("context")),
        );
        assert_eq!(got, *c);
    }
}
