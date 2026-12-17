//! Byte-level vectors: ctx, fingerprints, the set key schedule, padding, recovery code
//! normalisation and section 2 times.

use envs_core::rules::valid_time;
use envs_crypto::ctx::ctx;
use envs_crypto::identity::fingerprint;
use envs_crypto::kdf::Argon2Cost;
use envs_crypto::recovery::{self, Method};
use envs_crypto::v5::{self, SetEpoch, Use};
use envs_crypto::{CryptoError, Key32, hpke_wrap};
use envs_store::replay::{root_target, set_target};

use crate::fixture::{array_of, bytes_of, hex, identity, key, key_of, take, u32_of, uuid};
use crate::json::{Json, n, obj, s};

pub fn crypto_class(e: &CryptoError) -> &'static str {
    match e {
        CryptoError::Format(_) => "format",
        CryptoError::Auth => "auth",
        CryptoError::Params(_) => "params",
        CryptoError::Random => "random",
        CryptoError::Input(_) => "input",
        CryptoError::Unsupported(_) => "unsupported",
    }
}

fn uses() -> [(&'static str, Use); 5] {
    [
        ("version", Use::Version),
        ("aliases", Use::Aliases),
        ("prev", Use::Prev),
        ("name", Use::Name),
        ("commit", Use::Commit),
    ]
}

fn use_named(name: &str) -> Use {
    uses()
        .into_iter()
        .find(|(n, _)| *n == name)
        .map(|(_, u)| u)
        .unwrap()
}

fn at<'a>(catalog_id: &'a [u8; 16], set_id: &'a [u8; 16], epoch: u32) -> SetEpoch<'a> {
    SetEpoch {
        catalog_id,
        set_id,
        epoch,
    }
}

fn be_u32(bytes: &[u8]) -> u32 {
    u32::from_be_bytes(bytes.try_into().unwrap())
}

fn be_u64(bytes: &[u8]) -> u64 {
    u64::from_be_bytes(bytes.try_into().unwrap())
}

/// The typed builder for a kind that has one, from the same parts, to prove they agree.
fn typed_ctx(kind: &str, p: &[Vec<u8>]) -> Option<Vec<u8>> {
    let a16 = |i: usize| -> [u8; 16] { p[i].as_slice().try_into().unwrap() };
    let built = match kind {
        "set-dek" => v5::set_dek_context(at(&a16(0), &a16(1), be_u32(&p[2])), be_u32(&p[3])),
        "set-dek-prev" => v5::set_dek_prev_context(at(&a16(0), &a16(1), be_u32(&p[2]))),
        "version" => {
            v5::version_context(at(&a16(0), &a16(1), be_u32(&p[4])), &a16(2), be_u64(&p[3]))
        }
        "aliases" => {
            v5::aliases_context(at(&a16(0), &a16(1), be_u32(&p[3])), &a16(2), be_u64(&p[4]))
        }
        "wrap-recipient" => v5::wrap_recipient_info(
            &a16(0),
            &p[1].as_slice().try_into().unwrap(),
            &a16(2),
            std::str::from_utf8(&p[3]).unwrap(),
        ),
        "wrap-password" => {
            let method = match p[3].as_slice() {
                b"recovery" => Method::Recovery,
                _ => Method::Passphrase,
            };
            let cost = Argon2Cost {
                m_kib: be_u32(&p[5]),
                t: be_u32(&p[6]),
                p: be_u32(&p[7]),
            };
            recovery::wrap_context(
                &p[0],
                &p[1],
                &p[2],
                method,
                &p[4].as_slice().try_into().unwrap(),
                cost,
            )
        }
        "entry" => v5::entry_message(&p[0]),
        _ => return None,
    };
    Some(built)
}

fn ctx_case(kind: &str, parts: &[Vec<u8>]) -> Json {
    let refs: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
    let out = ctx(kind, &refs);
    if let Some(typed) = typed_ctx(kind, parts) {
        assert_eq!(
            typed, out,
            "the typed builder for {kind} disagrees with ctx"
        );
    }
    obj([
        ("kind", s(kind)),
        ("parts", Json::Array(parts.iter().map(|p| hex(p)).collect())),
        ("ctx", hex(&out)),
    ])
}

pub fn ctx_generate() -> Json {
    let cat = uuid("catalog").to_vec();
    let set = uuid("set/app").to_vec();
    let secret = uuid("secret/DATABASE_URL").to_vec();
    let wrap = uuid("wrap/recipient").to_vec();
    let owner = identity("owner").identity;
    let one = 1u32.to_be_bytes().to_vec();
    let two = 2u32.to_be_bytes().to_vec();
    let cases = [
        ctx_case(
            "identity",
            &[
                owner.x25519_public().to_vec(),
                owner.ed25519_public().to_vec(),
            ],
        ),
        ctx_case("entry", &[vec![0x80]]),
        ctx_case("entry-hash", &[vec![0x80], take::<32>("sig/a").repeat(2)]),
        ctx_case(
            "dek-use",
            &[cat.clone(), set.clone(), one.clone(), b"version".to_vec()],
        ),
        ctx_case("dek-commit", &[cat.clone(), set.clone(), one.clone()]),
        ctx_case("name", &[b"DATABASE_URL".to_vec()]),
        ctx_case(
            "set-dek",
            &[cat.clone(), set.clone(), two.clone(), one.clone()],
        ),
        ctx_case("set-dek-prev", &[cat.clone(), set.clone(), one.clone()]),
        ctx_case(
            "version",
            &[
                cat.clone(),
                set.clone(),
                secret.clone(),
                7u64.to_be_bytes().to_vec(),
                two.clone(),
            ],
        ),
        ctx_case(
            "aliases",
            &[
                cat.clone(),
                set.clone(),
                secret,
                two,
                9u64.to_be_bytes().to_vec(),
            ],
        ),
        ctx_case(
            "wrap-recipient",
            &[
                cat.clone(),
                set_target(&uuid("set/app"), 1).to_vec(),
                wrap.clone(),
                owner.fingerprint().into_bytes(),
            ],
        ),
        ctx_case(
            "wrap-password",
            &[
                cat,
                root_target(1).to_vec(),
                wrap,
                b"recovery".to_vec(),
                take::<16>("salt/recovery").to_vec(),
                65_536u32.to_be_bytes().to_vec(),
                3u32.to_be_bytes().to_vec(),
                one,
            ],
        ),
    ];
    Json::Array(cases.into())
}

pub fn ctx_check(section: &Json) {
    for case in section.list() {
        let parts: Vec<Vec<u8>> = case.get("parts").list().iter().map(bytes_of).collect();
        assert_eq!(ctx_case(case.get("kind").str(), &parts), *case);
    }
}

fn fingerprint_case(x25519_secret: [u8; 32], ed25519_seed: [u8; 32]) -> Json {
    let id = envs_crypto::identity::Identity::from_secrets(
        Key32::from_bytes(x25519_secret),
        &Key32::from_bytes(ed25519_seed),
    )
    .unwrap();
    let x = hpke_wrap::public_of(&Key32::from_bytes(x25519_secret)).unwrap();
    assert_eq!(x, id.x25519_public());
    obj([
        ("x25519_secret", hex(&x25519_secret)),
        ("ed25519_seed", hex(&ed25519_seed)),
        ("x25519_public", hex(&x)),
        ("ed25519_public", hex(&id.ed25519_public())),
        ("fingerprint", s(fingerprint(&x, &id.ed25519_public()))),
    ])
}

pub fn fingerprint_generate() -> Json {
    let cases = ["owner", "writer", "reader"].map(|label| {
        let f = identity(label);
        fingerprint_case(f.x25519_secret, f.ed25519_seed)
    });
    Json::Array(cases.into())
}

pub fn fingerprint_check(section: &Json) {
    for case in section.list() {
        let got = fingerprint_case(
            array_of(case.get("x25519_secret")),
            array_of(case.get("ed25519_seed")),
        );
        assert_eq!(got, *case);
    }
}

fn use_key_case(dek: &Key32, cat: &[u8; 16], set: &[u8; 16], epoch: u32, name: &str) -> Json {
    let key = v5::use_key(dek, at(cat, set, epoch), use_named(name));
    obj([
        ("dek", hex(dek.expose())),
        ("catalog_id", hex(cat)),
        ("set_id", hex(set)),
        ("epoch", n(epoch)),
        ("use", s(name)),
        ("key", hex(key.expose())),
    ])
}

fn commit_case(dek: &Key32, cat: &[u8; 16], set: &[u8; 16], epoch: u32) -> Json {
    obj([
        ("dek", hex(dek.expose())),
        ("catalog_id", hex(cat)),
        ("set_id", hex(set)),
        ("epoch", n(epoch)),
        ("dek_commit", hex(&v5::dek_commit(dek, at(cat, set, epoch)))),
    ])
}

fn name_case(dek: &Key32, cat: &[u8; 16], set: &[u8; 16], epoch: u32, name: &str) -> Json {
    obj([
        ("dek", hex(dek.expose())),
        ("catalog_id", hex(cat)),
        ("set_id", hex(set)),
        ("epoch", n(epoch)),
        ("name", s(name)),
        (
            "name_mac",
            hex(&v5::name_mac(dek, at(cat, set, epoch), name)),
        ),
    ])
}

pub fn key_schedule_generate() -> Json {
    let cat = uuid("catalog");
    let set = uuid("set/app");
    let dek1 = key("dek/app/1");
    let dek2 = key("dek/app/2");
    let mut use_keys: Vec<Json> = uses()
        .iter()
        .map(|(name, _)| use_key_case(&dek1, &cat, &set, 1, name))
        .collect();
    use_keys.push(use_key_case(&dek2, &cat, &set, 2, "version"));
    let commits = vec![
        commit_case(&dek1, &cat, &set, 1),
        commit_case(&dek2, &cat, &set, 2),
    ];
    let names = vec![
        name_case(&dek1, &cat, &set, 1, "DATABASE_URL"),
        name_case(&dek1, &cat, &set, 1, "API_TOKEN"),
        name_case(&dek2, &cat, &set, 2, "DATABASE_URL"),
    ];
    obj([
        ("use_key", Json::Array(use_keys)),
        ("dek_commit", Json::Array(commits)),
        ("name_mac", Json::Array(names)),
    ])
}

pub fn key_schedule_check(section: &Json) {
    let common = |c: &Json| {
        (
            key_of(c.get("dek")),
            array_of::<16>(c.get("catalog_id")),
            array_of::<16>(c.get("set_id")),
            u32_of(c.get("epoch")),
        )
    };
    for c in section.get("use_key").list() {
        let (dek, cat, set, epoch) = common(c);
        assert_eq!(
            use_key_case(&dek, &cat, &set, epoch, c.get("use").str()),
            *c
        );
    }
    for c in section.get("dek_commit").list() {
        let (dek, cat, set, epoch) = common(c);
        assert_eq!(commit_case(&dek, &cat, &set, epoch), *c);
    }
    for c in section.get("name_mac").list() {
        let (dek, cat, set, epoch) = common(c);
        assert_eq!(name_case(&dek, &cat, &set, epoch, c.get("name").str()), *c);
    }
}

fn pad_case(content: &[u8]) -> Json {
    let padded = v5::pad(content).unwrap();
    assert_eq!(v5::unpad(&padded).unwrap(), content);
    obj([("content", hex(content)), ("padded", hex(&padded))])
}

fn unpad_refusal(why: &str, padded: &[u8]) -> Json {
    let e = v5::unpad(padded).expect_err(why);
    obj([
        ("why", s(why)),
        ("padded", hex(padded)),
        ("error", s(crypto_class(&e))),
    ])
}

pub fn padding_generate() -> Json {
    let pattern =
        |len: usize| -> Vec<u8> { (0..len).map(|i| u8::try_from(i % 251).unwrap()).collect() };
    let valid: Vec<Json> = [0, 1, 252, 253, 300]
        .into_iter()
        .map(|len| pad_case(&pattern(len)))
        .collect();
    let base = v5::pad(b"abc").unwrap().to_vec();
    let mut dirty = base.clone();
    dirty[100] = 1;
    let mut long_len = base.clone();
    long_len[..4].copy_from_slice(&253u32.to_be_bytes());
    let mut extra = base.clone();
    extra.extend_from_slice(&[0; 256]);
    let invalid = vec![
        unpad_refusal("a padding byte is not zero", &dirty),
        unpad_refusal("len(c) does not fit in the block", &long_len),
        unpad_refusal("the total is not the smallest multiple of 256", &extra),
        unpad_refusal("the total is not a multiple of 256", &base[..255]),
        unpad_refusal("shorter than the length prefix", &base[..3]),
        unpad_refusal("empty", &[]),
    ];
    obj([
        ("valid", Json::Array(valid)),
        ("invalid", Json::Array(invalid)),
    ])
}

pub fn padding_check(section: &Json) {
    for c in section.get("valid").list() {
        assert_eq!(pad_case(&bytes_of(c.get("content"))), *c);
    }
    for c in section.get("invalid").list() {
        assert_eq!(
            unpad_refusal(c.get("why").str(), &bytes_of(c.get("padded"))),
            *c
        );
    }
}

fn normalise_case(typed: &str) -> Json {
    match recovery::normalise(typed) {
        Ok(code) => obj([
            ("input", hex(typed.as_bytes())),
            ("code", s(std::str::from_utf8(&code).unwrap())),
        ]),
        Err(e) => obj([
            ("input", hex(typed.as_bytes())),
            ("error", s(crypto_class(&e))),
        ]),
    }
}

pub fn normalise_generate() -> Json {
    let valid = [
        "0123456789ABCDEFGHJKMNPQRS",
        "abcde-fghjk-mnpqr-stvwx-yz012-3",
        "ILOil-oILOi-loILO-ilOIL-oilOI-L",
        " 01234\t56789\r\nABCDE-FGHJK MNPQR-S ",
    ];
    let invalid = [
        "0123456789ABCDEFGHJKMNPQR",
        "0123456789ABCDEFGHJKMNPQRST",
        "0123456789ABCDEFGHJKMNPQRU",
        "0123456789ABCDEFGHJKMNPQR_",
        "0123456789ABCDEFGHJKMNPQR\u{a0}S",
        "0123456789ABCDEFGHJKMNPQR\u{ff10}",
        "0123456789.ABCDEFGHJKMNPQRS",
        "",
    ];
    let valid: Vec<Json> = valid.into_iter().map(normalise_case).collect();
    let invalid: Vec<Json> = invalid.into_iter().map(normalise_case).collect();
    assert!(
        valid
            .iter()
            .all(|c| matches!(c, Json::Object(f) if f[1].0 == "code"))
    );
    assert!(
        invalid
            .iter()
            .all(|c| matches!(c, Json::Object(f) if f[1].0 == "error"))
    );
    obj([
        ("valid", Json::Array(valid)),
        ("invalid", Json::Array(invalid)),
    ])
}

pub fn normalise_check(section: &Json) {
    for c in section.get("valid").list() {
        let typed = String::from_utf8(bytes_of(c.get("input"))).unwrap();
        assert_eq!(normalise_case(&typed), *c);
        assert_eq!(c.get("code").str().len(), 26);
    }
    for c in section.get("invalid").list() {
        let typed = String::from_utf8(bytes_of(c.get("input"))).unwrap();
        assert_eq!(normalise_case(&typed), *c);
    }
}

pub fn time_generate() -> Json {
    let valid = [
        "2026-12-16T21:00:00.000Z",
        "0001-01-01T00:00:00.000Z",
        "9999-12-31T23:59:59.999Z",
        "2000-02-29T12:00:00.000Z",
        "2024-02-29T00:00:00.000Z",
    ];
    let invalid = [
        "0000-01-01T00:00:00.000Z",
        "2026-02-29T00:00:00.000Z",
        "2100-02-29T00:00:00.000Z",
        "2026-04-31T00:00:00.000Z",
        "2026-13-01T00:00:00.000Z",
        "2026-00-10T00:00:00.000Z",
        "2026-12-00T00:00:00.000Z",
        "2026-12-16T24:00:00.000Z",
        "2026-12-16T23:60:00.000Z",
        "2026-12-16T23:59:60.000Z",
        "2026-12-16T21:00:00Z",
        "2026-12-16T21:00:00.0000Z",
        "2026-12-16T21:00:00.000+00:00",
        "2026-12-16t21:00:00.000Z",
        "2026-12-16T21:00:00.000z",
        "2026-12-16 21:00:00.000Z",
        "+2026-12-16T21:00:00.000Z",
        "2026-12-16T21:00:00,000Z",
    ];
    for t in valid {
        assert!(valid_time(t), "{t}");
    }
    for t in invalid {
        assert!(!valid_time(t), "{t}");
    }
    obj([
        ("valid", Json::Array(valid.map(s).into())),
        ("invalid", Json::Array(invalid.map(s).into())),
    ])
}

pub fn time_check(section: &Json) {
    for t in section.get("valid").list() {
        assert!(valid_time(t.str()), "{}", t.str());
    }
    for t in section.get("invalid").list() {
        assert!(!valid_time(t.str()), "{}", t.str());
    }
}
