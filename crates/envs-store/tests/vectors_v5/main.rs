//! Known-answer vectors of catalog format version 5 (vectors/v5/v5-vectors.json): each test
//! recomputes one section from the inputs in the file and needs every output byte for byte,
//! and every refused case refused. `ENVS_WRITE_VECTORS=1` rewrites the file from fixed seeds,
//! and then every test checks the fresh output instead of reading the file being written.

mod catalog;
mod cbor;
mod ed25519;
mod fixture;
mod json;
mod primitives;
mod seal;

use std::path::PathBuf;
use std::sync::OnceLock;

use json::{Json, obj, s};

const NOTE: &str = concat!(
    "Every key, seed, nonce, salt, passphrase and recovery code in this file is fixed test ",
    "material, never a real secret: keys, ids, salts and nonces are SHA-256 of public labels. ",
    "Refusing each refused case is normative; the error, reason, at_seq, equation and ",
    "discriminating fields are informative, recording what the reference implementation reports.",
);

const MADE_BY: &str = concat!(
    "envs-store tests/vectors_v5: ",
    "ENVS_WRITE_VECTORS=1 cargo test -p envs-store --test vectors_v5",
);

fn path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../vectors/v5/v5-vectors.json")
}

fn generate() -> Json {
    let schedule = primitives::key_schedule_generate();
    let password_wrap = seal::password_generate();
    let catalog = catalog::catalog_generate(&password_wrap);
    obj([
        ("note", s(NOTE)),
        (
            "format",
            s("envs catalog format version 5, docs/format/catalog-v5.md"),
        ),
        ("made_by", s(MADE_BY)),
        ("ctx", primitives::ctx_generate()),
        ("fingerprint", primitives::fingerprint_generate()),
        ("use_key", schedule.get("use_key").clone()),
        ("dek_commit", schedule.get("dek_commit").clone()),
        ("name_mac", schedule.get("name_mac").clone()),
        ("padding", primitives::padding_generate()),
        ("normalise", primitives::normalise_generate()),
        ("time", primitives::time_generate()),
        ("cbor", cbor::generate()),
        ("envelope", seal::envelope_generate()),
        ("recipient_wrap", seal::recipient_generate()),
        ("password_wrap", password_wrap),
        ("signature", ed25519::generate()),
        ("entry", catalog::entries_generate()),
        ("catalog", catalog),
    ])
}

fn writing() -> bool {
    std::env::var("ENVS_WRITE_VECTORS").as_deref() == Ok("1")
}

/// Generated once per test process: the Argon2id cases dominate the run.
fn generated() -> &'static Json {
    static ONCE: OnceLock<Json> = OnceLock::new();
    ONCE.get_or_init(generate)
}

/// The stored file, or the fresh output while it is being rewritten, so no test reads a
/// half-written file.
fn file() -> Json {
    if writing() {
        return generated().clone();
    }
    let text = std::fs::read_to_string(path()).expect("vectors/v5/v5-vectors.json is readable");
    json::parse(&text)
}

#[test]
fn file_is_what_the_generator_writes() {
    let text = generated().render();
    if writing() {
        std::fs::create_dir_all(path().parent().unwrap()).unwrap();
        std::fs::write(path(), &text).unwrap();
        return;
    }
    let stored = std::fs::read_to_string(path()).expect("vectors/v5/v5-vectors.json is readable");
    assert!(
        stored == text,
        "vectors/v5 is stale: run with ENVS_WRITE_VECTORS=1"
    );
}

#[test]
fn note_marks_the_material_as_test_only() {
    assert_eq!(file().get("note").str(), NOTE);
}

#[test]
fn ctx_constructions() {
    primitives::ctx_check(file().get("ctx"));
}

#[test]
fn fingerprints() {
    primitives::fingerprint_check(file().get("fingerprint"));
}

#[test]
fn key_schedule() {
    let f = file();
    let section = obj([
        ("use_key", f.get("use_key").clone()),
        ("dek_commit", f.get("dek_commit").clone()),
        ("name_mac", f.get("name_mac").clone()),
    ]);
    primitives::key_schedule_check(&section);
}

#[test]
fn padding() {
    primitives::padding_check(file().get("padding"));
}

#[test]
fn normalise() {
    primitives::normalise_check(file().get("normalise"));
}

#[test]
fn times() {
    primitives::time_check(file().get("time"));
}

#[test]
fn deterministic_cbor() {
    cbor::check(file().get("cbor"));
}

#[test]
fn envelopes() {
    seal::envelope_check(file().get("envelope"));
}

#[test]
fn recipient_wraps() {
    seal::recipient_check(file().get("recipient_wrap"));
}

#[test]
fn password_wraps() {
    seal::password_check(file().get("password_wrap"));
}

#[test]
fn strict_signatures() {
    ed25519::check(file().get("signature"));
}

#[test]
fn entry_signatures_and_hashes() {
    catalog::entries_check(file().get("entry"));
}

#[test]
fn catalog_replay() {
    catalog::catalog_check(file().get("catalog"));
}
