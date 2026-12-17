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
    let flip = |at: usize| {
        let mut out = base.clone();
        out[at] ^= 1;
        out
    };
    let nonce = take("nonce/set-dek");
    let sealed_under = |magic: &[u8; 4], format: u8, nonce_len: u8| {
        let mut header = magic.to_vec();
        header.push(format);
        header.extend_from_slice(&1u32.to_be_bytes());
        header.push(nonce_len);
        header.extend_from_slice(&nonce);
        fixed::envelope_with_header(&rk, &header, &nonce, key("dek/app/1").expose(), &dek_ctx)
            .unwrap()
    };
    let mut other_ctx = dek_ctx.clone();
    *other_ctx.last_mut().unwrap() ^= 1;
    let invalid = vec![
        open_refusal("tag altered", &rk, &flip(base.len() - 1), &dek_ctx),
        open_refusal("ciphertext altered", &rk, &flip(40), &dek_ctx),
        open_refusal("key_epoch in the header altered", &rk, &flip(8), &dek_ctx),
        open_refusal("nonce altered", &rk, &flip(20), &dek_ctx),
        open_refusal(
            "format byte 1, tag valid over that header",
            &rk,
            &sealed_under(b"ENVC", 1, 24),
            &dek_ctx,
        ),
        open_refusal(
            "format byte 3, tag valid over that header",
            &rk,
            &sealed_under(b"ENVC", 3, 24),
            &dek_ctx,
        ),
        open_refusal(
            "nonce length byte 12 before the 24 nonce bytes, tag valid over that header",
            &rk,
            &sealed_under(b"ENVC", 2, 12),
            &dek_ctx,
        ),
        open_refusal(
            "magic ENVD, tag valid over that header",
            &rk,
            &sealed_under(b"ENVD", 2, 24),
            &dek_ctx,
        ),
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
        ("sk_e_clamped", hex(&sk_e.to_bytes())),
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

const RECIPIENT_NOTE: &str = concat!(
    "sk_e_clamped is SerializePrivateKey(skE) of RFC 9180 section 7.1.2, the clamped scalar, ",
    "unlike the skEm listings of RFC 9180 Appendix A; enc is its public key.",
);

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
    let p_plus = |k: u8| {
        let mut out = [0xff; 32];
        out[0] = 0xed + k;
        out[31] = 0x7f;
        out
    };
    let mut p_minus_one = p_plus(0);
    p_minus_one[0] = 0xec;
    let mut one = [0u8; 32];
    one[0] = 1;
    let u = |text: &str| -> [u8; 32] { crate::fixture::unhex(text).try_into().unwrap() };
    let seal_refused = vec![
        wrap_seal_refusal("u = 0, small order", &[0; 32]),
        wrap_seal_refusal("u = 1, small order", &one),
        wrap_seal_refusal("u = p - 1, small order", &p_minus_one),
        wrap_seal_refusal(
            "a point of order 8, the first",
            &u("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"),
        ),
        wrap_seal_refusal(
            "a point of order 8, the second",
            &u("5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157"),
        ),
        wrap_seal_refusal("u = p, not canonical and 0 mod p", &p_plus(0)),
        wrap_seal_refusal("u = p + 1, not canonical and 1 mod p", &p_plus(1)),
        wrap_seal_refusal(
            "u = p + 9, not canonical, the base point mod p, not of small order",
            &p_plus(9),
        ),
        wrap_seal_refusal("bit 255 set on a valid key", &high_bit),
    ];
    obj([
        ("note", s(RECIPIENT_NOTE)),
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

struct PasswordRefusal<'a> {
    why: &'a str,
    method: Method,
    input: &'a [u8],
    salt: &'a [u8; 16],
    cost: Argon2Cost,
    wrapped: &'a [u8],
    ctx: &'a [u8],
}

/// A refused case; with an unbounded key it also proves a reader that skips the bound check
/// would open the wrap, so only that check refuses it.
fn password_refusal(c: &PasswordRefusal, unbounded_key: Option<&Key32>) -> Json {
    let e = recovery::open(c.input, c.salt, c.cost, c.wrapped, c.ctx).expect_err(c.why);
    let mut fields = vec![
        ("why".to_owned(), s(c.why)),
        ("method".to_owned(), s(c.method.name())),
        ("pwkdf_input".to_owned(), hex(c.input)),
        ("salt".to_owned(), hex(c.salt)),
        ("m".to_owned(), n(c.cost.m_kib)),
        ("t".to_owned(), n(c.cost.t)),
        ("p".to_owned(), n(c.cost.p)),
        ("context".to_owned(), hex(c.ctx)),
        ("wrapped".to_owned(), hex(c.wrapped)),
    ];
    if let Some(k) = unbounded_key {
        let (epoch, _) = envelope::open(k, c.wrapped, c.ctx).unwrap();
        assert_eq!(epoch, 0);
        fields.push(("wrap_key_without_bounds".to_owned(), hex(k.expose())));
    }
    fields.push(("error".to_owned(), s(crypto_class(&e))));
    Json::Object(fields)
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

/// Out of bounds yet cheap to compute: below the lower bounds of m or t, or p above 4. Such a
/// case MUST be sealed under its own cost, decided here and never from the file.
fn sealed_under_own_cost(cost: Argon2Cost) -> bool {
    cost.checked().is_err() && cost.p >= 1 && cost.m_kib <= 1_048_576 && cost.t <= 16
}

const PASSWORD_NOTE: &str = concat!(
    "Cases with wrap_key_without_bounds were sealed under their out-of-bounds cost, so a reader ",
    "that skips the section 7.2 bounds would open them; the others carry the valid wrap.",
);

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
    let ctx_at = |cost: Argon2Cost| {
        recovery::wrap_context(
            &r.catalog_id,
            &r.target,
            &r.wrap_id,
            r.method,
            &r.salt,
            cost,
        )
    };
    let valid_wrapped = bytes_of(valid[0].get("wrapped"));
    let with = |m_kib: u32, t: u32, p: u32| Argon2Cost { m_kib, t, p };
    let unsealed = |why: &str, input: &[u8], cost: Argon2Cost| {
        assert!(!sealed_under_own_cost(cost));
        let ctx = ctx_at(cost);
        let case = PasswordRefusal {
            why,
            method: r.method,
            input,
            salt: &r.salt,
            cost,
            wrapped: &valid_wrapped,
            ctx: &ctx,
        };
        password_refusal(&case, None)
    };
    let sealed = |why: &str, cost: Argon2Cost| {
        assert!(sealed_under_own_cost(cost));
        let ctx = ctx_at(cost);
        let k = fixed::argon2id_unbounded(&input, &r.salt, cost).unwrap();
        let wrapped = fixed::envelope_with_nonce(&k, 0, &r.nonce, r.key.expose(), &ctx).unwrap();
        let case = PasswordRefusal {
            why,
            method: r.method,
            input: &input,
            salt: &r.salt,
            cost,
            wrapped: &wrapped,
            ctx: &ctx,
        };
        password_refusal(&case, Some(&k))
    };
    let mut wrong = input.clone();
    assert_eq!(wrong[0], b'8');
    wrong[0] = b'9';
    let invalid = vec![
        sealed("m below 65536 KiB, sealed at m = 65535", with(65_535, 3, 1)),
        sealed("t below 3, sealed at t = 2", with(65_536, 2, 1)),
        sealed("p above 4, sealed at p = 5", with(65_536, 3, 5)),
        unsealed(
            "m above 1048576 KiB, not sealed at that cost",
            &input,
            with(1_048_577, 3, 1),
        ),
        unsealed(
            "t above 16, not sealed at that cost",
            &input,
            with(65_536, 17, 1),
        ),
        unsealed(
            "p of 0, which Argon2id cannot compute",
            &input,
            with(65_536, 3, 0),
        ),
        unsealed("another recovery code", &wrong, r.cost),
    ];
    obj([
        ("note", s(PASSWORD_NOTE)),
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
        let input = bytes_of(c.get("pwkdf_input"));
        let salt = array_of(c.get("salt"));
        let cost = cost_of(c);
        let unbounded = sealed_under_own_cost(cost)
            .then(|| fixed::argon2id_unbounded(&input, &salt, cost).unwrap());
        let case = PasswordRefusal {
            why: c.get("why").str(),
            method: method_named(c.get("method").str()),
            input: &input,
            salt: &salt,
            cost,
            wrapped: &bytes_of(c.get("wrapped")),
            ctx: &bytes_of(c.get("context")),
        };
        assert_eq!(password_refusal(&case, unbounded.as_ref()), *c);
    }
}
