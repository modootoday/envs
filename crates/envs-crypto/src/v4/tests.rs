use super::json::{Json as Value, parse};

use super::{Unlock, Wrap, item_context, name_mac, open, open_item, unlock_dek};
use crate::{CryptoError, Key32};

type WrapRow = (String, String, Vec<u8>, u64, u32, u32, Vec<u8>);

const VECTORS: &str = include_str!("../../../../vectors/v4/v4-vectors.json");

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn key(text: &str) -> Key32 {
    Key32::from_slice(&unhex(text)).unwrap()
}

fn str_of<'a>(v: &'a Value, field: &str) -> &'a str {
    v.get(field).str()
}

fn vectors() -> Value {
    parse(VECTORS)
}

#[test]
fn envelopes_open_to_the_recorded_plaintext() {
    let all = vectors();
    let list = all.get("envelopes").list();
    assert_eq!(list.len(), 3);
    for v in list {
        let plain = open(
            &key(str_of(v, "kek")),
            &unhex(str_of(v, "blob")),
            &unhex(str_of(v, "context")),
        )
        .unwrap();
        assert_eq!(plain.as_slice(), unhex(str_of(v, "plaintext")).as_slice());
        let other = open(
            &key(str_of(v, "kek")),
            &unhex(str_of(v, "blob")),
            b"not the context",
        );
        assert_eq!(other, Err(CryptoError::Auth));
    }
}

fn wrap_rows(all: &Value) -> Vec<WrapRow> {
    all.get("wraps")
        .list()
        .iter()
        .map(|w| {
            (
                str_of(w, "wrap_id").to_owned(),
                str_of(w, "method").to_owned(),
                unhex(str_of(w, "salt")),
                w.get("n").num(),
                u32::try_from(w.get("r").num()).unwrap(),
                u32::try_from(w.get("p").num()).unwrap(),
                unhex(str_of(w, "envelope")),
            )
        })
        .collect()
}

fn wraps_of(owned: &[WrapRow]) -> Vec<Wrap<'_>> {
    owned
        .iter()
        .map(|(wrap_id, method, salt, n, r, p, envelope)| Wrap {
            wrap_id,
            method,
            salt,
            n: *n,
            r: *r,
            p: *p,
            envelope,
            retired: false,
        })
        .collect()
}

#[test]
fn providers_answer_version_4_requests() {
    use crate::provider::{EnvsKek, KeyProvider, Passphrase, RecoveryCode, UnlockRequest};
    use zeroize::Zeroizing;
    let all = vectors();
    let owned = wrap_rows(&all);
    let wraps = wraps_of(&owned);
    let request = UnlockRequest::V4 { wraps: &wraps };
    let dek = unhex(str_of(&all, "dek"));
    let kek = EnvsKek::new(key(str_of(&all, "kek")));
    assert_eq!(kek.unlock(&request).unwrap().as_slice(), dek.as_slice());
    let code = RecoveryCode::new(Zeroizing::new(str_of(&all, "recovery_code").to_owned()));
    assert_eq!(code.unlock(&request).unwrap().as_slice(), dek.as_slice());
    let wrong = EnvsKek::new(Key32::from_bytes([9; 32]));
    assert_eq!(wrong.unlock(&request).err(), Some(CryptoError::Auth));
    let passphrase = Passphrase::new(Zeroizing::new("a passphrase of length".to_owned()));
    assert!(matches!(
        passphrase.unlock(&request),
        Err(CryptoError::Unsupported(_))
    ));
    let costly: Vec<Wrap<'_>> = wraps.iter().map(|w| Wrap { n: 1 << 16, ..*w }).collect();
    let costly = UnlockRequest::V4 { wraps: &costly };
    assert!(matches!(code.unlock(&costly), Err(CryptoError::Params(_))));
    assert_eq!(
        kek.unlock(&costly).unwrap().as_slice(),
        dek.as_slice(),
        "the kek wrap has no scrypt cost to refuse"
    );
    let bad = RecoveryCode::new(Zeroizing::new("not a code!".to_owned()));
    assert!(matches!(bad.unlock(&request), Err(CryptoError::Input(_))));
    assert_eq!(kek.describe(), "ENVS_KEK (version 4 only)");
    assert_eq!(
        format!("{kek:?} {code:?}"),
        "EnvsKek([redacted]) RecoveryCode([redacted])"
    );
}

#[test]
fn wraps_open_with_the_kek_and_the_recovery_code() {
    let all = vectors();
    let owned = wrap_rows(&all);
    let wraps = wraps_of(&owned);
    let dek = unhex(str_of(&all, "dek"));
    let kek = key(str_of(&all, "kek"));
    assert_eq!(
        unlock_dek(&wraps, &Unlock::Kek(&kek))
            .unwrap()
            .expose()
            .as_slice(),
        dek.as_slice()
    );
    let code = str_of(&all, "recovery_code").to_lowercase();
    assert_eq!(
        unlock_dek(&wraps, &Unlock::Recovery(&code))
            .unwrap()
            .expose()
            .as_slice(),
        dek.as_slice()
    );
    for variant in all.get("recovery_code_variants").list() {
        let opened = unlock_dek(&wraps, &Unlock::Recovery(variant.str())).unwrap();
        assert_eq!(opened.expose().as_slice(), dek.as_slice());
    }
    assert_eq!(
        unlock_dek(&wraps, &Unlock::Kek(&Key32::from_bytes([9; 32]))).err(),
        Some(CryptoError::Auth)
    );
    let retired: Vec<Wrap<'_>> = wraps
        .iter()
        .map(|w| Wrap {
            retired: true,
            ..*w
        })
        .collect();
    assert_eq!(
        unlock_dek(&retired, &Unlock::Kek(&kek)).err(),
        Some(CryptoError::Auth)
    );
    let costly: Vec<Wrap<'_>> = wraps.iter().map(|w| Wrap { n: 1 << 16, ..*w }).collect();
    assert_eq!(
        unlock_dek(&costly, &Unlock::Recovery(&code)).err(),
        Some(CryptoError::Auth)
    );
    let mut skipped = vec![Wrap {
        n: 1 << 16,
        ..*wraps.iter().find(|w| w.method == "recovery").unwrap()
    }];
    skipped.extend(wraps.iter().copied());
    assert!(unlock_dek(&skipped, &Unlock::Recovery(&code)).is_ok());
    let recovery = wraps.iter().find(|w| w.method == "recovery").unwrap();
    let decoy = Wrap {
        method: "kek",
        ..*recovery
    };
    let mut fifteen = vec![decoy; 15];
    fifteen.extend(wraps.iter().copied());
    assert!(unlock_dek(&fifteen, &Unlock::Kek(&kek)).is_ok());
    let mut sixteen = vec![decoy; 16];
    sixteen.extend(wraps.iter().copied());
    assert_eq!(
        unlock_dek(&sixteen, &Unlock::Kek(&kek)).err(),
        Some(CryptoError::Auth)
    );
}

#[test]
fn items_open_split_and_match_their_key_hash() {
    let all = vectors();
    let dek = key(str_of(&all, "dek"));
    let items = all.get("items").list();
    assert_eq!(items.len(), 2);
    for item in items {
        let hash: [u8; 32] = unhex(str_of(item, "key_hash")).try_into().unwrap();
        let (name, value) = open_item(
            &dek,
            str_of(item, "source_id"),
            &hash,
            str_of(item, "revision_id"),
            &unhex(str_of(item, "blob")),
        )
        .unwrap();
        assert_eq!(name.as_str(), str_of(item, "name"));
        assert_eq!(value.as_slice(), unhex(str_of(item, "value")).as_slice());
    }
}

#[test]
fn name_macs_and_item_contexts_match() {
    let all = vectors();
    let dek = key(str_of(&all, "dek"));
    for n in all.get("names").list() {
        assert_eq!(
            name_mac(&dek, str_of(n, "name")).to_vec(),
            unhex(str_of(n, "mac"))
        );
    }
    for c in all.get("contexts").list() {
        let hash: [u8; 32] = unhex(str_of(c, "key_hash")).try_into().unwrap();
        let got = item_context(str_of(c, "source_id"), &hash, str_of(c, "revision_id"));
        assert_eq!(got, unhex(str_of(c, "context")));
    }
}

#[test]
fn an_item_with_a_mismatched_key_hash_is_refused() {
    let all = vectors();
    let dek = key(str_of(&all, "dek"));
    let hash = name_mac(&dek, "API_TOKEN");
    let other = name_mac(&dek, "DATABASE_URL");
    let iv = [0x11u8; 12];
    let blob = seal_v4_for_test(&dek, &iv, b"API_TOKEN=x", &item_context("s", &hash, "r"));
    let (name, value) = open_item(&dek, "s", &hash, "r", &blob).unwrap();
    assert_eq!(
        (name.as_str(), value.as_slice()),
        ("API_TOKEN", b"x".as_slice())
    );
    let forged = seal_v4_for_test(&dek, &iv, b"API_TOKEN=x", &item_context("s", &other, "r"));
    assert!(matches!(
        open_item(&dek, "s", &other, "r", &forged),
        Err(CryptoError::Format(_))
    ));
}

#[test]
fn the_kek_decodes_from_standard_padded_base64_only() {
    let all = vectors();
    let kek = super::decode_kek("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=").unwrap();
    assert_eq!(kek.expose().to_vec(), unhex(str_of(&all, "kek")));
    for bad in [
        "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8",
        "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8= ",
        "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh-=",
        "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh9=",
        "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHg==",
        "",
    ] {
        assert!(matches!(super::decode_kek(bad), Err(CryptoError::Input(_))));
    }
}

fn seal_v4_for_test(key: &Key32, iv: &[u8; 12], plaintext: &[u8], context: &[u8]) -> Vec<u8> {
    use aes_gcm::aead::{Aead, KeyInit, Payload};
    use aes_gcm::{Aes256Gcm, Nonce};
    let mut header = b"ENVC".to_vec();
    header.push(1);
    header.extend_from_slice(&1u32.to_be_bytes());
    header.push(12);
    header.extend_from_slice(iv);
    let mut aad = header.clone();
    aad.extend_from_slice(context);
    let cipher = Aes256Gcm::new_from_slice(key.expose()).unwrap();
    let body = cipher
        .encrypt(
            &Nonce::try_from(&iv[..]).unwrap(),
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .unwrap();
    header.extend_from_slice(&body);
    header
}
