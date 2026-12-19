//! Deterministic known-answer and negative protocol test vectors for `docs/protocol/hub-v2.md`.

use std::collections::BTreeMap;
use std::net::IpAddr;

use envs_crypto::identity::fingerprint;
use envs_crypto::kdf::sha256;
use envs_server::protocol::{
    LastSeenReceipt, ProtocolError, ReceiptData, ReceiptExpectation, RequestSignParams,
    canonicalize_query, decode_lower_hex_fixed, is_forbidden_ssrf_ip, normalize_authority,
    parse_timestamp_rfc3339_ms, receipt_signing_input, request_signing_input,
    verify_receipt_continuity, verify_receipt_signature, verify_request_signature,
    verify_webhook_signature, webhook_signing_input,
};

#[derive(Debug, Clone, PartialEq)]
enum Json {
    Object(BTreeMap<String, Json>),
    Array(Vec<Json>),
    Str(String),
    Num(u64),
    Bool(bool),
}

impl Json {
    fn get(&self, key: &str) -> &Self {
        match self {
            Self::Object(m) => m.get(key).unwrap_or_else(|| panic!("missing key {key}")),
            other => panic!("not an object: {other:?}"),
        }
    }

    fn str(&self) -> &str {
        match self {
            Self::Str(s) => s,
            other => panic!("not a string: {other:?}"),
        }
    }

    fn num(&self) -> u64 {
        match self {
            Self::Num(n) => *n,
            other => panic!("not a number: {other:?}"),
        }
    }

    fn bool(&self) -> bool {
        match self {
            Self::Bool(b) => *b,
            other => panic!("not a bool: {other:?}"),
        }
    }

    fn list(&self) -> &[Self] {
        match self {
            Self::Array(items) => items,
            other => panic!("not an array: {other:?}"),
        }
    }
}

struct Parser<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl Parser<'_> {
    fn parse_all(text: &str) -> Json {
        let mut p = Parser {
            bytes: text.as_bytes(),
            at: 0,
        };
        let v = p.value();
        p.space();
        assert_eq!(p.at, p.bytes.len(), "trailing bytes in JSON");
        v
    }

    fn space(&mut self) {
        while self.at < self.bytes.len() && self.bytes[self.at].is_ascii_whitespace() {
            self.at += 1;
        }
    }

    fn eat(&mut self, b: u8) {
        self.space();
        assert_eq!(
            self.bytes[self.at],
            b,
            "expected '{}' at {}",
            char::from(b),
            self.at
        );
        self.at += 1;
    }

    fn peek(&mut self) -> u8 {
        self.space();
        self.bytes[self.at]
    }

    fn value(&mut self) -> Json {
        match self.peek() {
            b'{' => self.object(),
            b'[' => self.array(),
            b'"' => Json::Str(self.string()),
            b'0'..=b'9' => self.number(),
            b't' => self.literal_bool(b"true", true),
            b'f' => self.literal_bool(b"false", false),
            other => panic!("unexpected byte {} at {}", char::from(other), self.at),
        }
    }

    fn literal_bool(&mut self, want: &[u8], val: bool) -> Json {
        assert!(self.bytes[self.at..].starts_with(want));
        self.at += want.len();
        Json::Bool(val)
    }

    fn object(&mut self) -> Json {
        self.eat(b'{');
        let mut map = BTreeMap::new();
        if self.peek() == b'}' {
            self.at += 1;
            return Json::Object(map);
        }
        loop {
            let k = self.string();
            self.eat(b':');
            let v = self.value();
            assert!(map.insert(k, v).is_none(), "duplicate JSON key");
            if self.peek() == b',' {
                self.at += 1;
            } else {
                break;
            }
        }
        self.eat(b'}');
        Json::Object(map)
    }

    fn array(&mut self) -> Json {
        self.eat(b'[');
        let mut items = Vec::new();
        if self.peek() == b']' {
            self.at += 1;
            return Json::Array(items);
        }
        loop {
            items.push(self.value());
            if self.peek() == b',' {
                self.at += 1;
            } else {
                break;
            }
        }
        self.eat(b']');
        Json::Array(items)
    }

    fn string(&mut self) -> String {
        self.eat(b'"');
        let mut out = String::new();
        while self.at < self.bytes.len() {
            let b = self.bytes[self.at];
            self.at += 1;
            match b {
                b'"' => return out,
                b'\\' => {
                    let esc = self.bytes[self.at];
                    self.at += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'n' => out.push('\n'),
                        other => panic!("unsupported JSON escape \\{}", char::from(other)),
                    }
                }
                other => out.push(char::from(other)),
            }
        }
        panic!("unterminated JSON string");
    }

    fn number(&mut self) -> Json {
        self.space();
        let start = self.at;
        while self.at < self.bytes.len() && self.bytes[self.at].is_ascii_digit() {
            self.at += 1;
        }
        let s = std::str::from_utf8(&self.bytes[start..self.at]).expect("ASCII digits");
        Json::Num(s.parse().expect("u64"))
    }
}

fn map_error(name: &str) -> ProtocolError {
    match name {
        "InvalidAuthority" => ProtocolError::InvalidAuthority,
        "InvalidPath" => ProtocolError::InvalidPath,
        "InvalidQuery" => ProtocolError::InvalidQuery,
        "InvalidTimestamp" => ProtocolError::InvalidTimestamp,
        "InvalidNonce" => ProtocolError::InvalidNonce,
        "InvalidUuidV7" => ProtocolError::InvalidUuidV7,
        "InvalidHex" => ProtocolError::InvalidHex,
        "InvalidSignature" => ProtocolError::InvalidSignature,
        "InvalidHeader" => ProtocolError::InvalidHeader,
        "StaleReceipt" => ProtocolError::StaleReceipt,
        "RollbackDetected" => ProtocolError::RollbackDetected,
        "EquivocationDetected" => ProtocolError::EquivocationDetected,
        "GenesisMismatch" => ProtocolError::GenesisMismatch,
        "OriginMismatch" => ProtocolError::OriginMismatch,
        "KeyIdMismatch" => ProtocolError::KeyIdMismatch,
        other => panic!("unknown ProtocolError variant in vectors: {other}"),
    }
}

fn load_vectors() -> Json {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../vectors/hub-v2/hub-v2-vectors.json"
    );
    let text = std::fs::read_to_string(path).expect("read vectors/hub-v2/hub-v2-vectors.json");
    Parser::parse_all(&text)
}

#[test]
fn request_signing_positive_and_negative_vectors() {
    let root = load_vectors();
    let rs = root.get("request_signing");
    let pk: [u8; 32] = decode_lower_hex_fixed(rs.get("signer_ed25519_pubkey").str()).expect("pk");
    let x_pk: [u8; 32] =
        decode_lower_hex_fixed(rs.get("signer_x25519_pubkey").str()).expect("x_pk");
    assert_eq!(fingerprint(&x_pk, &pk), rs.get("signer_fingerprint").str());
    for case in rs.get("positive").list() {
        let cat = case.get("catalog_id").str();
        let body_sha: [u8; 32] =
            decode_lower_hex_fixed(case.get("body_sha256").str()).expect("sha");
        assert_eq!(body_sha, sha256(case.get("body").str().as_bytes()));
        let norm_auth = normalize_authority(case.get("host_authority").str()).expect("auth");
        assert_eq!(norm_auth, case.get("expected_authority").str());
        let norm_query = canonicalize_query(case.get("query").str()).expect("query");
        assert_eq!(norm_query, case.get("expected_query").str());
        let params = RequestSignParams {
            host_authority: case.get("host_authority").str(),
            method: case.get("method").str(),
            path: case.get("path").str(),
            query: case.get("query").str(),
            body_sha256: &body_sha,
            timestamp: case.get("timestamp").str(),
            nonce: case.get("nonce").str(),
            catalog_id: if cat.is_empty() { None } else { Some(cat) },
        };
        let input = request_signing_input(&params).expect("input");
        assert_eq!(
            envs_crypto::hex::lower(&input),
            case.get("signing_input_hex").str()
        );
        verify_request_signature(&pk, &params, case.get("signature_hex").str()).expect("sig");
    }
    for case in rs.get("negative").list() {
        let cat = case.get("catalog_id").str();
        let body_sha: [u8; 32] =
            decode_lower_hex_fixed(case.get("body_sha256").str()).expect("sha");
        let params = RequestSignParams {
            host_authority: case.get("host_authority").str(),
            method: case.get("method").str(),
            path: case.get("path").str(),
            query: case.get("query").str(),
            body_sha256: &body_sha,
            timestamp: case.get("timestamp").str(),
            nonce: case.get("nonce").str(),
            catalog_id: if cat.is_empty() { None } else { Some(cat) },
        };
        let err = verify_request_signature(&pk, &params, case.get("signature_hex").str())
            .expect_err(case.get("name").str());
        assert_eq!(
            err,
            map_error(case.get("expected_error").str()),
            "{}",
            case.get("name").str()
        );
    }
}

#[test]
fn receipt_positive_and_negative_vectors() {
    let root = load_vectors();
    let rec_sec = root.get("receipts");
    let pk: [u8; 32] = decode_lower_hex_fixed(rec_sec.get("hub_ed25519_pubkey").str()).expect("pk");
    for case in rec_sec.get("positive").list() {
        let genesis: [u8; 32] =
            decode_lower_hex_fixed(case.get("genesis_hash").str()).expect("genesis");
        let head: [u8; 32] = decode_lower_hex_fixed(case.get("head_hash").str()).expect("head");
        let last_head: [u8; 32] =
            decode_lower_hex_fixed(case.get("last_seen_head_hash").str()).expect("last_head");
        let rec = ReceiptData {
            hub_id: case.get("hub_id").str(),
            hub_origin: case.get("hub_origin").str(),
            hub_key_id: case.get("hub_key_id").str(),
            catalog_id: case.get("catalog_id").str(),
            genesis_hash: &genesis,
            head_seq: case.get("head_seq").num(),
            head_hash: &head,
            issued_at: case.get("issued_at").str(),
        };
        let input = receipt_signing_input(&rec).expect("rec input");
        assert_eq!(
            envs_crypto::hex::lower(&input),
            case.get("signing_input_hex").str()
        );
        verify_receipt_signature(&pk, &rec, case.get("signature_hex").str()).expect("rec sig");
        let last = LastSeenReceipt {
            head_seq: case.get("last_seen_head_seq").num(),
            head_hash: last_head,
            issued_at_ms: parse_timestamp_rfc3339_ms(case.get("last_seen_issued_at").str())
                .expect("last_ts"),
        };
        let now_ms = parse_timestamp_rfc3339_ms(case.get("now").str()).expect("now");
        let max_age_ms = i64::try_from(case.get("max_age_ms").num()).expect("max_age");
        let expected = ReceiptExpectation {
            origin: case.get("expected_origin").str(),
            key_id: case.get("expected_key_id").str(),
            catalog_id: case.get("expected_catalog_id").str(),
            genesis_hash: &genesis,
            now_ms,
            max_age_ms,
        };
        verify_receipt_continuity(&rec, &expected, Some(&last), Some(&head)).expect("continuity");
    }
    for case in rec_sec.get("negative").list() {
        let genesis: [u8; 32] =
            decode_lower_hex_fixed(case.get("genesis_hash").str()).expect("genesis");
        let exp_genesis: [u8; 32] =
            decode_lower_hex_fixed(case.get("expected_genesis_hash").str()).expect("exp_genesis");
        let head: [u8; 32] = decode_lower_hex_fixed(case.get("head_hash").str()).expect("head");
        let last_head: [u8; 32] =
            decode_lower_hex_fixed(case.get("last_seen_head_hash").str()).expect("last_head");
        let local_hex = case.get("local_entry_at_seq").str();
        let local_entry = if local_hex.is_empty() {
            None
        } else {
            Some(decode_lower_hex_fixed::<32>(local_hex).expect("local"))
        };
        let rec = ReceiptData {
            hub_id: case.get("hub_id").str(),
            hub_origin: case.get("hub_origin").str(),
            hub_key_id: case.get("hub_key_id").str(),
            catalog_id: case.get("catalog_id").str(),
            genesis_hash: &genesis,
            head_seq: case.get("head_seq").num(),
            head_hash: &head,
            issued_at: case.get("issued_at").str(),
        };
        let sig_res = verify_receipt_signature(&pk, &rec, case.get("signature_hex").str());
        let cont_res = if sig_res.is_ok() {
            let last = LastSeenReceipt {
                head_seq: case.get("last_seen_head_seq").num(),
                head_hash: last_head,
                issued_at_ms: parse_timestamp_rfc3339_ms(case.get("last_seen_issued_at").str())
                    .expect("last_ts"),
            };
            let now_ms = parse_timestamp_rfc3339_ms(case.get("now").str()).expect("now");
            let max_age_ms = i64::try_from(case.get("max_age_ms").num()).expect("max_age");
            let expected = ReceiptExpectation {
                origin: case.get("expected_origin").str(),
                key_id: case.get("expected_key_id").str(),
                catalog_id: case.get("expected_catalog_id").str(),
                genesis_hash: &exp_genesis,
                now_ms,
                max_age_ms,
            };
            verify_receipt_continuity(&rec, &expected, Some(&last), local_entry.as_ref())
                .map(|_| ())
        } else {
            sig_res
        };
        let err = cont_res.expect_err(case.get("name").str());
        assert_eq!(
            err,
            map_error(case.get("expected_error").str()),
            "{}",
            case.get("name").str()
        );
    }
}

#[test]
fn webhook_and_ssrf_vectors() {
    let root = load_vectors();
    let wh = root.get("webhooks");
    for case in wh.get("positive").list() {
        let secret: [u8; 32] = decode_lower_hex_fixed(case.get("secret_hex").str()).expect("sec");
        let input = webhook_signing_input(
            case.get("timestamp").str(),
            case.get("body").str().as_bytes(),
        )
        .expect("wh input");
        assert_eq!(
            envs_crypto::hex::lower(&input),
            case.get("signing_input_hex").str()
        );
        verify_webhook_signature(
            &secret,
            case.get("timestamp").str(),
            case.get("body").str().as_bytes(),
            case.get("signature_header").str(),
        )
        .expect("wh verify");
    }
    for case in wh.get("negative").list() {
        let secret: [u8; 32] = decode_lower_hex_fixed(case.get("secret_hex").str()).expect("sec");
        let err = verify_webhook_signature(
            &secret,
            case.get("timestamp").str(),
            case.get("body").str().as_bytes(),
            case.get("signature_header").str(),
        )
        .expect_err(case.get("name").str());
        assert_eq!(
            err,
            map_error(case.get("expected_error").str()),
            "{}",
            case.get("name").str()
        );
    }
    for case in root.get("ssrf_ips").list() {
        let ip: IpAddr = case.get("ip").str().parse().expect("ip");
        assert_eq!(
            is_forbidden_ssrf_ip(ip),
            case.get("forbidden").bool(),
            "ip={ip}"
        );
    }
}
