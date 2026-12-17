//! Strict Ed25519 vectors (section 2, SIG). Each refused signature is built so a lenient check
//! of the same bytes passes where it can; "equation" records what that lenient check says, so
//! each refusal is shown to come from the strict rule it names.

use curve25519_dalek::constants::EIGHT_TORSION;
use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::scalar::{Scalar, clamp_integer};
use curve25519_dalek::traits::IsIdentity;
use envs_crypto::identity::verify;
use sha2::{Digest, Sha512};

use crate::fixture::{array_of, bytes_of, hex, identity, seed};
use crate::json::{Json, obj, s};
use crate::primitives::crypto_class;

const L: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
];

fn challenge(r: &[u8], a: &[u8; 32], msg: &[u8]) -> Scalar {
    let mut h = Sha512::new();
    h.update(r);
    h.update(a);
    h.update(msg);
    Scalar::from_bytes_mod_order_wide(&h.finalize().into())
}

/// What a cofactorless and a cofactored check say when both encodings are decoded leniently
/// and S is reduced mod L.
fn equation(a: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> &'static str {
    let r_enc: [u8; 32] = sig[..32].try_into().unwrap();
    let s_enc: [u8; 32] = sig[32..].try_into().unwrap();
    let (Some(r), Some(point_a)) = (
        CompressedEdwardsY(r_enc).decompress(),
        CompressedEdwardsY(*a).decompress(),
    ) else {
        return "undecodable";
    };
    let k = challenge(&r_enc, a, msg);
    let diff = EdwardsPoint::mul_base(&Scalar::from_bytes_mod_order(s_enc)) - r - point_a * k;
    if diff.is_identity() {
        "cofactorless"
    } else if diff.mul_by_cofactor().is_identity() {
        "cofactored"
    } else {
        "none"
    }
}

/// Whether a lenient check would accept the bytes, so that only the strict rule refuses them.
fn discriminating(lenient: &str) -> &'static str {
    match lenient {
        "cofactorless" => "yes",
        "cofactored" => "only against a cofactored check",
        _ => "no: a lenient check refuses it too",
    }
}

fn sig_case(why: Option<&str>, a: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> Json {
    let mut fields = Vec::new();
    if let Some(why) = why {
        fields.push(("why".to_owned(), s(why)));
    }
    fields.push(("public_key".to_owned(), hex(a)));
    fields.push(("message".to_owned(), hex(msg)));
    fields.push(("signature".to_owned(), hex(sig)));
    let lenient = equation(a, msg, sig);
    fields.push(("equation".to_owned(), s(lenient)));
    if why.is_some() {
        fields.push(("discriminating".to_owned(), s(discriminating(lenient))));
    }
    match (why, verify(a, msg, sig)) {
        (None, Ok(())) => {}
        (None, Err(e)) => panic!("the valid signature was refused: {e}"),
        (Some(why), Ok(())) => panic!("BUG: strict verify accepted a signature with {why}"),
        (Some(_), Err(e)) => fields.push(("error".to_owned(), s(crypto_class(&e)))),
    }
    Json::Object(fields)
}

fn sign_raw(r: Scalar, r_enc: [u8; 32], a: Scalar, a_enc: &[u8; 32], msg: &[u8]) -> [u8; 64] {
    let k = challenge(&r_enc, a_enc, msg);
    let mut sig = [0u8; 64];
    sig[..32].copy_from_slice(&r_enc);
    sig[32..].copy_from_slice((r + k * a).as_bytes());
    sig
}

/// A message whose challenge is a multiple of 8, so a torsion part of A drops out of [k]A.
fn message_killing_torsion(tag: &str, r_enc: &[u8; 32], a_enc: &[u8; 32]) -> Vec<u8> {
    (0u32..256)
        .map(|i| format!("fixed test message, {tag}, {i}").into_bytes())
        .find(|msg| challenge(r_enc, a_enc, msg).as_bytes()[0].trailing_zeros() >= 3)
        .unwrap()
}

pub fn plus_l(sig: &[u8; 64]) -> [u8; 64] {
    let mut out = *sig;
    let mut carry = 0u16;
    for (i, l) in L.iter().enumerate() {
        let sum = u16::from(out[32 + i]) + u16::from(*l) + carry;
        out[32 + i] = u8::try_from(sum & 0xff).unwrap();
        carry = sum >> 8;
    }
    assert_eq!(carry, 0);
    out
}

/// RFC 8032 signing with the seed's scalar and nonce, over any encoding of A.
pub fn sign_with_seed(seed: &[u8; 32], a_enc: &[u8; 32], msg: &[u8]) -> [u8; 64] {
    let hashed: [u8; 64] = Sha512::digest(seed).into();
    let a = Scalar::from_bytes_mod_order(clamp_integer(hashed[..32].try_into().unwrap()));
    let mut h = Sha512::new();
    h.update(&hashed[32..]);
    h.update(msg);
    let r = Scalar::from_bytes_mod_order_wide(&h.finalize().into());
    sign_raw(
        r,
        EdwardsPoint::mul_base(&r).compress().to_bytes(),
        a,
        a_enc,
        msg,
    )
}

pub fn lenient_cofactorless(a: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> bool {
    equation(a, msg, sig) == "cofactorless"
}

/// `y + p` for a small `y`: a second, non-canonical encoding of the point with that `y`.
fn y_plus_p(y: u8) -> [u8; 32] {
    let mut out = [0xff; 32];
    out[0] = 0xed + y;
    out[31] = 0x7f;
    out
}

/// The smallest `y` whose point exists and is not of small order, so its `y + p` form
/// isolates the canonical-encoding rule.
fn plain_small_y() -> u8 {
    (2u8..=18)
        .find(|&y| {
            let mut enc = [0u8; 32];
            enc[0] = y;
            CompressedEdwardsY(enc)
                .decompress()
                .is_some_and(|p| !p.is_small_order())
        })
        .unwrap()
}

/// The signer, its scalar, a fixed nonce scalar and the valid signature every case varies.
struct Material {
    seed: [u8; 32],
    a: Scalar,
    a_enc: [u8; 32],
    r: Scalar,
    r_enc: [u8; 32],
    msg: Vec<u8>,
    good: [u8; 64],
}

fn material() -> Material {
    let signer = identity("ed25519/signer");
    let a_enc = signer.identity.ed25519_public();
    let hashed: [u8; 64] = Sha512::digest(signer.ed25519_seed).into();
    let a = Scalar::from_bytes_mod_order(clamp_integer(hashed[..32].try_into().unwrap()));
    assert_eq!(EdwardsPoint::mul_base(&a).compress().to_bytes(), a_enc);
    let r = Scalar::from_bytes_mod_order(seed("ed25519/r"));
    let msg = b"fixed test message".to_vec();
    Material {
        seed: signer.ed25519_seed,
        a,
        a_enc,
        r,
        r_enc: EdwardsPoint::mul_base(&r).compress().to_bytes(),
        good: signer.identity.sign(&msg),
        msg,
    }
}

fn identity_enc() -> [u8; 32] {
    let mut e = [0u8; 32];
    e[0] = 1;
    e
}

/// The identity encoded with x = 0 and the sign bit set.
fn negative_zero() -> [u8; 32] {
    let mut e = identity_enc();
    e[31] = 0x80;
    e
}

/// The seven torsion points other than the identity, with their orders (2, 4 or 8).
fn torsion() -> Vec<(usize, u32, [u8; 32])> {
    (1..8)
        .map(|i| {
            let t = EIGHT_TORSION[i];
            let order = [2u32, 4, 8]
                .into_iter()
                .find(|&n| (Scalar::from(n) * t).is_identity())
                .unwrap();
            (i, order, t.compress().to_bytes())
        })
        .collect()
}

/// The identity encoded as y = p + 1: non-canonical and small order at once.
pub fn identity_as_p_plus_one() -> [u8; 32] {
    y_plus_p(1)
}

/// Signs with S = r and R = [r]B for a fixed r and no secret key, so the cofactorless equation
/// holds exactly when [k]A is the identity.
pub fn sign_without_key(a_enc: &[u8; 32], msg: &[u8]) -> [u8; 64] {
    let r = Scalar::from_bytes_mod_order(seed("ed25519/r"));
    let r_enc = EdwardsPoint::mul_base(&r).compress().to_bytes();
    sign_raw(r, r_enc, Scalar::ZERO, a_enc, msg)
}

/// A torsion point of order 8, the one the mixed-order cases add.
pub fn order_eight() -> EdwardsPoint {
    EIGHT_TORSION[1]
}

fn s_cases(m: &Material) -> Vec<Json> {
    let mut s_is_l = m.good;
    s_is_l[32..].copy_from_slice(&L);
    vec![
        sig_case(Some("S = L"), &m.a_enc, &m.msg, &s_is_l),
        sig_case(
            Some("S + L, otherwise valid"),
            &m.a_enc,
            &m.msg,
            &plus_l(&m.good),
        ),
    ]
}

/// R cases sign with S = k * a, so a lenient check passes whenever R decodes to the identity.
fn r_cases(m: &Material) -> Vec<Json> {
    let k_only = |r_bytes: [u8; 32]| sign_raw(Scalar::ZERO, r_bytes, m.a, &m.a_enc, &m.msg);
    let case = |why: &str, sig: &[u8; 64]| sig_case(Some(why), &m.a_enc, &m.msg, sig);
    let mut odd_r = m.good;
    odd_r[..32].copy_from_slice(&y_plus_p(plain_small_y()));
    let mixed_r = (EdwardsPoint::mul_base(&m.r) + order_eight())
        .compress()
        .to_bytes();
    vec![
        case(
            "R encoded as y = p + 1 (the identity)",
            &k_only(y_plus_p(1)),
        ),
        case(
            "R encoded as x = 0 with the sign bit set",
            &k_only(negative_zero()),
        ),
        case("R encoded as y + p, a point not of small order", &odd_r),
        case("R the identity, small order", &k_only(identity_enc())),
        case(
            "R mixed order: [r]B plus a point of order 8",
            &sign_raw(m.r, mixed_r, m.a, &m.a_enc, &m.msg),
        ),
    ]
    .into_iter()
    .chain(torsion().into_iter().map(|(i, order, enc)| {
        case(
            &format!("R a point of order {order}, torsion point {i} of 8"),
            &k_only(enc),
        )
    }))
    .collect()
}

/// A cases sign with S = r, so a lenient check passes whenever [k]A is the identity.
fn a_cases(m: &Material) -> Vec<Json> {
    let r_only = |a_bytes: [u8; 32], msg: &[u8]| {
        let sig = sign_raw(m.r, m.r_enc, Scalar::ZERO, &a_bytes, msg);
        (a_bytes, msg.to_vec(), sig)
    };
    let point_a = EdwardsPoint::mul_base(&m.a);
    let mixed_a = (point_a + order_eight()).compress().to_bytes();
    let mixed_msg = message_killing_torsion("mixed-order A", &m.r_enc, &mixed_a);
    let mixed = (
        mixed_a,
        mixed_msg.clone(),
        sign_raw(m.r, m.r_enc, m.a, &mixed_a, &mixed_msg),
    );
    [
        (
            "A encoded as y = p + 1 (the identity)".to_owned(),
            r_only(y_plus_p(1), &m.msg),
        ),
        (
            "A encoded as x = 0 with the sign bit set".to_owned(),
            r_only(negative_zero(), &m.msg),
        ),
        (
            "A encoded as y + p, a point not of small order".to_owned(),
            r_only(y_plus_p(plain_small_y()), &m.msg),
        ),
        (
            "A the identity, small order".to_owned(),
            r_only(identity_enc(), &m.msg),
        ),
        (
            "A mixed order: a valid key plus a point of order 8".to_owned(),
            mixed,
        ),
    ]
    .into_iter()
    .chain(torsion().into_iter().map(|(i, order, enc)| {
        let msg = message_killing_torsion(&format!("torsion A {i}"), &m.r_enc, &enc);
        (
            format!("A a point of order {order}, torsion point {i} of 8"),
            r_only(enc, &msg),
        )
    }))
    .map(|(why, (a, msg, sig))| sig_case(Some(&why), &a, &msg, &sig))
    .collect()
}

const NOTE: &str = concat!(
    "equation is what a lenient check says of the same bytes: encodings decoded leniently, S ",
    "reduced mod L, no key checks. discriminating says whether that check would accept them, ",
    "so that only the rule in why refuses the case. Some rules cannot be isolated: no known ",
    "scalar reaches the point the equation would need.",
);

pub fn generate() -> Json {
    let m = material();
    let mut invalid = s_cases(&m);
    invalid.extend(r_cases(&m));
    invalid.extend(a_cases(&m));
    obj([
        ("note", s(NOTE)),
        ("signer_ed25519_seed", hex(&m.seed)),
        (
            "valid",
            Json::Array(vec![sig_case(None, &m.a_enc, &m.msg, &m.good)]),
        ),
        ("invalid", Json::Array(invalid)),
    ])
}

pub fn check(section: &Json) {
    let seed: [u8; 32] = array_of(section.get("signer_ed25519_seed"));
    let signer = envs_crypto::identity::Identity::from_secrets(
        envs_crypto::Key32::from_bytes([1; 32]),
        &envs_crypto::Key32::from_bytes(seed),
    )
    .unwrap();
    for c in section.get("valid").list() {
        let msg = bytes_of(c.get("message"));
        let sig = signer.sign(&msg);
        assert_eq!(hex(&sig), *c.get("signature"));
        assert_eq!(
            sig_case(None, &array_of(c.get("public_key")), &msg, &sig),
            *c
        );
    }
    for c in section.get("invalid").list() {
        let got = sig_case(
            Some(c.get("why").str()),
            &array_of(c.get("public_key")),
            &bytes_of(c.get("message")),
            &array_of(c.get("signature")),
        );
        assert_eq!(got, *c);
    }
}
