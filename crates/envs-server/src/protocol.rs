//! Hub v2 wire canonicalization, signature verification, continuity checks, and SSRF policy
//! (`docs/protocol/hub-v2.md`).

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use subtle::ConstantTimeEq;

use envs_core::rules::{valid_time, valid_uuid_v7};
use envs_crypto::ctx::ctx;
use envs_crypto::hex::lower as hex_lower;
use envs_crypto::identity::verify as verify_ed25519;
use envs_crypto::kdf::hmac_sha256;

/// Errors raised when validating or verifying Hub v2 protocol inputs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtocolError {
    InvalidAuthority,
    InvalidPath,
    InvalidQuery,
    InvalidTimestamp,
    InvalidNonce,
    InvalidUuidV7,
    InvalidHex,
    InvalidSignature,
    InvalidHeader,
    StaleReceipt,
    RollbackDetected,
    EquivocationDetected,
    GenesisMismatch,
    OriginMismatch,
    KeyIdMismatch,
}

impl fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Self::InvalidAuthority => "invalid host authority",
            Self::InvalidPath => "invalid or non-normalized request path",
            Self::InvalidQuery => "invalid query string",
            Self::InvalidTimestamp => "invalid UTC RFC 3339 millisecond timestamp",
            Self::InvalidNonce => "invalid request nonce",
            Self::InvalidUuidV7 => "invalid canonical UUIDv7",
            Self::InvalidHex => "invalid lowercase hex field",
            Self::InvalidSignature => "cryptographic signature or MAC verification failed",
            Self::InvalidHeader => "invalid protocol header value or HTTP method",
            Self::StaleReceipt => "receipt is outside allowed freshness or monotonicity window",
            Self::RollbackDetected => "hub receipt head_seq rolled back below last seen sequence",
            Self::EquivocationDetected => "hub receipt hash disagrees with observed state",
            Self::GenesisMismatch => {
                "receipt genesis_hash or catalog_id does not match local catalog"
            }
            Self::OriginMismatch => "receipt hub_origin does not match pinned hub origin",
            Self::KeyIdMismatch => "receipt hub_key_id does not match pinned key",
        };
        f.write_str(msg)
    }
}

impl std::error::Error for ProtocolError {}

/// Inputs for `ctx("hub-v2-req", ...)` request canonicalization and signing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RequestSignParams<'a> {
    pub host_authority: &'a str,
    pub method: &'a str,
    pub path: &'a str,
    pub query: &'a str,
    pub body_sha256: &'a [u8; 32],
    pub timestamp: &'a str,
    pub nonce: &'a str,
    pub catalog_id: Option<&'a str>,
}

/// Signed freshness receipt returned by Hub v2 read and append endpoints.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReceiptData<'a> {
    pub hub_id: &'a str,
    pub hub_origin: &'a str,
    pub hub_key_id: &'a str,
    pub catalog_id: &'a str,
    pub genesis_hash: &'a [u8; 32],
    pub head_seq: u64,
    pub head_hash: &'a [u8; 32],
    pub issued_at: &'a str,
}

/// Previously verified receipt checkpoint persisted by a client for continuity checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LastSeenReceipt {
    pub head_seq: u64,
    pub head_hash: [u8; 32],
    pub issued_at_ms: i64,
}

/// Decodes a fixed-length lowercase hexadecimal ASCII string into raw bytes.
///
/// # Errors
/// Returns `ProtocolError::InvalidHex` when the length differs from `2 * N` or any byte is not
/// lowercase ASCII hex (`0-9a-f`).
pub fn decode_lower_hex_fixed<const N: usize>(s: &str) -> Result<[u8; N], ProtocolError> {
    let bytes = s.as_bytes();
    if bytes.len() != N * 2 {
        return Err(ProtocolError::InvalidHex);
    }
    let out = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|chunk| {
            let hi = lower_hex_nibble(chunk[0]).ok_or(ProtocolError::InvalidHex)?;
            let lo = lower_hex_nibble(chunk[1]).ok_or(ProtocolError::InvalidHex)?;
            Ok((hi << 4) | lo)
        })
        .collect::<Result<Vec<u8>, ProtocolError>>()?;
    out.try_into().map_err(|_| ProtocolError::InvalidHex)
}

const fn lower_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

const fn upper_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Parses a canonical lowercase hyphenated RFC 9562 `UUIDv7` string into 16 raw bytes.
///
/// # Errors
/// Returns `ProtocolError::InvalidUuidV7` when syntax, case, version (`7`), or variant (`10`) fails.
pub fn parse_uuidv7_strict(s: &str) -> Result<[u8; 16], ProtocolError> {
    let b = s.as_bytes();
    if b.len() != 36 || b[8] != b'-' || b[13] != b'-' || b[18] != b'-' || b[23] != b'-' {
        return Err(ProtocolError::InvalidUuidV7);
    }
    let mut hex_buf = [0u8; 32];
    let mut pos = 0usize;
    for (idx, &ch) in b.iter().enumerate() {
        if matches!(idx, 8 | 13 | 18 | 23) {
            continue;
        }
        if lower_hex_nibble(ch).is_none() {
            return Err(ProtocolError::InvalidUuidV7);
        }
        hex_buf[pos] = ch;
        pos += 1;
    }
    let mut raw = [0u8; 16];
    for (idx, pair) in hex_buf.as_chunks::<2>().0.iter().enumerate() {
        let hi = lower_hex_nibble(pair[0]).ok_or(ProtocolError::InvalidUuidV7)?;
        let lo = lower_hex_nibble(pair[1]).ok_or(ProtocolError::InvalidUuidV7)?;
        raw[idx] = (hi << 4) | lo;
    }
    if !valid_uuid_v7(&raw) {
        return Err(ProtocolError::InvalidUuidV7);
    }
    Ok(raw)
}

/// Normalizes a Hub v2 host authority (`host` or `host:port`, plus bracketed IPv6).
///
/// Lowercases the ASCII host, validates non-default port `1..=65535` (no leading zeros), and strips
/// default `:443`.
///
/// # Errors
/// Returns `ProtocolError::InvalidAuthority` for malformed hosts, ports, userinfo, or non-ASCII bytes.
pub fn normalize_authority(raw: &str) -> Result<String, ProtocolError> {
    if raw.is_empty()
        || raw.len() > 259
        || !raw.is_ascii()
        || raw
            .bytes()
            .any(|b| b <= 0x20 || b >= 0x7f || matches!(b, b'/' | b'?' | b'#' | b'@' | b'\\'))
    {
        return Err(ProtocolError::InvalidAuthority);
    }
    if let Some(rest) = raw.strip_prefix('[') {
        let (addr_str, tail) = rest
            .split_once(']')
            .ok_or(ProtocolError::InvalidAuthority)?;
        let addr = addr_str
            .parse::<Ipv6Addr>()
            .map_err(|_| ProtocolError::InvalidAuthority)?;
        let port = if tail.is_empty() {
            None
        } else {
            let p_str = tail
                .strip_prefix(':')
                .ok_or(ProtocolError::InvalidAuthority)?;
            Some(parse_port(p_str)?)
        };
        let host = addr.to_string();
        return Ok(match port {
            Some(p) if p != 443 => format!("[{host}]:{p}"),
            _ => format!("[{host}]"),
        });
    }
    if raw.contains('[') || raw.contains(']') {
        return Err(ProtocolError::InvalidAuthority);
    }
    let (host_part, port) = match raw.split_once(':') {
        Some((h, p_str)) => {
            if p_str.contains(':') {
                return Err(ProtocolError::InvalidAuthority);
            }
            (h, Some(parse_port(p_str)?))
        }
        None => (raw, None),
    };
    if host_part.is_empty()
        || host_part.len() > 253
        || host_part.split('.').any(|label| {
            label.is_empty()
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return Err(ProtocolError::InvalidAuthority);
    }
    let host = host_part.to_ascii_lowercase();
    Ok(match port {
        Some(p) if p != 443 => format!("{host}:{p}"),
        _ => host,
    })
}

fn parse_port(s: &str) -> Result<u16, ProtocolError> {
    if s.is_empty() || s.starts_with('0') || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ProtocolError::InvalidAuthority);
    }
    let port: u16 = s.parse().map_err(|_| ProtocolError::InvalidAuthority)?;
    if port == 0 {
        return Err(ProtocolError::InvalidAuthority);
    }
    Ok(port)
}

/// Validates that an HTTP path is already normalized and safe before request signing/verification.
///
/// Rejects relative paths, dot segments, `//`, `\`, non-ASCII/control bytes, `#`/`?`, `%00`,
/// `%2F`, `%5C`, lowercase hex percent-escapes, and unnecessarily encoded unreserved characters.
///
/// # Errors
/// Returns `ProtocolError::InvalidPath` when any normalization or encoding rule fails.
pub fn validate_normalized_path(path: &str) -> Result<&str, ProtocolError> {
    let b = path.as_bytes();
    if b.first() != Some(&b'/')
        || b.iter()
            .any(|&c| c <= 0x20 || c >= 0x7f || matches!(c, b'\\' | b'?' | b'#'))
        || path.contains("//")
    {
        return Err(ProtocolError::InvalidPath);
    }
    for seg in path.split('/').skip(1) {
        if seg == "." || seg == ".." {
            return Err(ProtocolError::InvalidPath);
        }
    }
    validate_percent_escapes(b, true).map_err(|()| ProtocolError::InvalidPath)?;
    Ok(path)
}

/// Validates percent-escapes in a path or query byte slice.
fn validate_percent_escapes(bytes: &[u8], strict_unreserved_and_slash: bool) -> Result<(), ()> {
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(());
            }
            let hi = upper_hex_nibble(bytes[i + 1]).ok_or(())?;
            let lo = upper_hex_nibble(bytes[i + 2]).ok_or(())?;
            let decoded = (hi << 4) | lo;
            if decoded == 0 {
                return Err(());
            }
            if strict_unreserved_and_slash
                && (matches!(decoded, b'/' | b'\\')
                    || decoded.is_ascii_alphanumeric()
                    || matches!(decoded, b'-' | b'.' | b'_' | b'~'))
            {
                return Err(());
            }
            i += 3;
        } else {
            i += 1;
        }
    }
    Ok(())
}

/// Canonicalizes a raw HTTP query string (without leading `?`).
///
/// Sorts `key=value` pairs lexicographically by raw byte order `(key, value)`.
///
/// # Errors
/// Returns `ProtocolError::InvalidQuery` for empty segments, empty keys, non-ASCII bytes, or
/// invalid/lowercase percent-encoding.
pub fn canonicalize_query(raw: &str) -> Result<String, ProtocolError> {
    if raw.is_empty() {
        return Ok(String::new());
    }
    if raw.bytes().any(|b| b <= 0x20 || b >= 0x7f || b == b'#') {
        return Err(ProtocolError::InvalidQuery);
    }
    let mut pairs: Vec<(&str, &str)> = Vec::new();
    for seg in raw.split('&') {
        if seg.is_empty() {
            return Err(ProtocolError::InvalidQuery);
        }
        validate_percent_escapes(seg.as_bytes(), false)
            .map_err(|()| ProtocolError::InvalidQuery)?;
        let (k, v) = seg.split_once('=').unwrap_or((seg, ""));
        if k.is_empty() {
            return Err(ProtocolError::InvalidQuery);
        }
        pairs.push((k, v));
    }
    pairs.sort_by(|a, b| {
        a.0.as_bytes()
            .cmp(b.0.as_bytes())
            .then(a.1.as_bytes().cmp(b.1.as_bytes()))
    });
    let mut out = String::with_capacity(raw.len() + pairs.len());
    for (idx, (k, v)) in pairs.into_iter().enumerate() {
        if idx > 0 {
            out.push('&');
        }
        out.push_str(k);
        out.push('=');
        out.push_str(v);
    }
    Ok(out)
}

/// Parses an exact UTC RFC 3339 millisecond timestamp (`YYYY-MM-DDTHH:MM:SS.sssZ`) into Unix
/// epoch milliseconds.
///
/// # Errors
/// Returns `ProtocolError::InvalidTimestamp` if format, calendar date, or time range is invalid.
pub fn parse_timestamp_rfc3339_ms(s: &str) -> Result<i64, ProtocolError> {
    if !valid_time(s) {
        return Err(ProtocolError::InvalidTimestamp);
    }
    let b = s.as_bytes();
    let digit = |from: usize, to: usize| -> i64 {
        b[from..to]
            .iter()
            .fold(0i64, |acc, &c| acc * 10 + i64::from(c - b'0'))
    };
    let year = digit(0, 4);
    let month = digit(5, 7);
    let day = digit(8, 10);
    let hour = digit(11, 13);
    let minute = digit(14, 16);
    let second = digit(17, 19);
    let millis = digit(20, 23);

    let y = year - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Ok(days * 86_400_000 + (hour * 3600 + minute * 60 + second) * 1000 + millis)
}

/// Validates a Hub v2 request nonce (`16..=64` chars in `[A-Za-z0-9_-]`).
///
/// # Errors
/// Returns `ProtocolError::InvalidNonce` if length or character class is violated.
pub fn validate_nonce(nonce: &str) -> Result<&str, ProtocolError> {
    let valid_len = (16..=64).contains(&nonce.len());
    let valid_chars = nonce
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'));
    if valid_len && valid_chars {
        Ok(nonce)
    } else {
        Err(ProtocolError::InvalidNonce)
    }
}

/// Builds the canonical `ctx("hub-v2-req", ...)` signing input bytes.
///
/// # Errors
/// Propagates validation errors on method, authority, path, query, timestamp, nonce, or `catalog_id`.
pub fn request_signing_input(params: &RequestSignParams<'_>) -> Result<Vec<u8>, ProtocolError> {
    if !matches!(params.method, "GET" | "POST" | "PUT" | "DELETE") {
        return Err(ProtocolError::InvalidHeader);
    }
    let authority = normalize_authority(params.host_authority)?;
    let path = validate_normalized_path(params.path)?;
    let query = canonicalize_query(params.query)?;
    let _ts_ms = parse_timestamp_rfc3339_ms(params.timestamp)?;
    let nonce = validate_nonce(params.nonce)?;
    let cat_bytes: Vec<u8> = match params.catalog_id {
        Some(id) => parse_uuidv7_strict(id)?.to_vec(),
        None => Vec::new(),
    };
    Ok(ctx(
        "hub-v2-req",
        &[
            authority.as_bytes(),
            params.method.as_bytes(),
            path.as_bytes(),
            query.as_bytes(),
            params.body_sha256,
            params.timestamp.as_bytes(),
            nonce.as_bytes(),
            &cat_bytes,
        ],
    ))
}

/// Verifies a request's lowercase hex Ed25519 signature strictly per RFC 8032.
///
/// # Errors
/// Returns validation errors for malformed request inputs or `ProtocolError::InvalidHex` /
/// `ProtocolError::InvalidSignature` on verification failure.
pub fn verify_request_signature(
    ed25519_public: &[u8; 32],
    params: &RequestSignParams<'_>,
    signature_hex: &str,
) -> Result<(), ProtocolError> {
    let sig: [u8; 64] = decode_lower_hex_fixed(signature_hex)?;
    let input = request_signing_input(params)?;
    verify_ed25519(ed25519_public, &input, &sig).map_err(|_| ProtocolError::InvalidSignature)
}

/// Builds the canonical `ctx("hub-v2-receipt", ...)` signing input bytes.
///
/// # Errors
/// Returns `ProtocolError::InvalidHeader`, `InvalidUuidV7`, or `InvalidTimestamp` when required
/// receipt fields are empty or malformed.
pub fn receipt_signing_input(receipt: &ReceiptData<'_>) -> Result<Vec<u8>, ProtocolError> {
    if receipt.hub_id.is_empty() || receipt.hub_origin.is_empty() || receipt.hub_key_id.is_empty() {
        return Err(ProtocolError::InvalidHeader);
    }
    let catalog_raw = parse_uuidv7_strict(receipt.catalog_id)?;
    let _issued_ms = parse_timestamp_rfc3339_ms(receipt.issued_at)?;
    let seq_be = receipt.head_seq.to_be_bytes();
    Ok(ctx(
        "hub-v2-receipt",
        &[
            receipt.hub_id.as_bytes(),
            receipt.hub_origin.as_bytes(),
            receipt.hub_key_id.as_bytes(),
            &catalog_raw,
            receipt.genesis_hash,
            &seq_be,
            receipt.head_hash,
            receipt.issued_at.as_bytes(),
        ],
    ))
}

/// Verifies a Hub v2 freshness receipt signature strictly per RFC 8032.
///
/// # Errors
/// Returns `ProtocolError::InvalidHex` or `ProtocolError::InvalidSignature` if verification fails.
pub fn verify_receipt_signature(
    hub_ed25519_public: &[u8; 32],
    receipt: &ReceiptData<'_>,
    signature_hex: &str,
) -> Result<(), ProtocolError> {
    let sig: [u8; 64] = decode_lower_hex_fixed(signature_hex)?;
    let input = receipt_signing_input(receipt)?;
    verify_ed25519(hub_ed25519_public, &input, &sig).map_err(|_| ProtocolError::InvalidSignature)
}

/// Client-pinned expectations and freshness policy for receipt continuity verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReceiptExpectation<'a> {
    pub origin: &'a str,
    pub key_id: &'a str,
    pub catalog_id: &'a str,
    pub genesis_hash: &'a [u8; 32],
    pub now_ms: i64,
    pub max_age_ms: i64,
}

/// Checks client-side pinning, freshness, anti-rollback, and anti-equivocation invariants for a
/// verified Hub v2 receipt (`docs/protocol/hub-v2.md` section 4.2).
///
/// # Errors
/// Returns the specific security or validation `ProtocolError` if any continuity invariant fails.
pub fn verify_receipt_continuity(
    receipt: &ReceiptData<'_>,
    expected: &ReceiptExpectation<'_>,
    last_seen: Option<&LastSeenReceipt>,
    local_entry_at_seq: Option<&[u8; 32]>,
) -> Result<LastSeenReceipt, ProtocolError> {
    if receipt.hub_origin != expected.origin {
        return Err(ProtocolError::OriginMismatch);
    }
    if receipt.hub_key_id != expected.key_id {
        return Err(ProtocolError::KeyIdMismatch);
    }
    let _ = parse_uuidv7_strict(receipt.catalog_id)?;
    if receipt.catalog_id != expected.catalog_id || receipt.genesis_hash != expected.genesis_hash {
        return Err(ProtocolError::GenesisMismatch);
    }
    if let Some(prev) = last_seen {
        if receipt.head_seq < prev.head_seq {
            return Err(ProtocolError::RollbackDetected);
        }
        if receipt.head_seq == prev.head_seq && receipt.head_hash != &prev.head_hash {
            return Err(ProtocolError::EquivocationDetected);
        }
    }
    if let Some(local_hash) = local_entry_at_seq
        && local_hash != receipt.head_hash
    {
        return Err(ProtocolError::EquivocationDetected);
    }
    let issued_ms = parse_timestamp_rfc3339_ms(receipt.issued_at)?;
    if expected.max_age_ms < 0
        || expected.now_ms.abs_diff(issued_ms) > expected.max_age_ms.unsigned_abs()
    {
        return Err(ProtocolError::StaleReceipt);
    }
    if let Some(prev) = last_seen
        && issued_ms < prev.issued_at_ms
    {
        return Err(ProtocolError::StaleReceipt);
    }
    Ok(LastSeenReceipt {
        head_seq: receipt.head_seq,
        head_hash: *receipt.head_hash,
        issued_at_ms: issued_ms,
    })
}

/// Builds the canonical `ctx("hub-v2-webhook", ...)` HMAC signing input bytes.
///
/// # Errors
/// Returns `ProtocolError::InvalidTimestamp` if `timestamp` is not valid UTC RFC 3339 ms.
pub fn webhook_signing_input(timestamp: &str, body: &[u8]) -> Result<Vec<u8>, ProtocolError> {
    let _ts_ms = parse_timestamp_rfc3339_ms(timestamp)?;
    Ok(ctx("hub-v2-webhook", &[timestamp.as_bytes(), body]))
}

/// Produces a `X-Envs-Webhook-Signature` header value (`v1=<64 lowercase hex>`).
///
/// # Errors
/// Returns `ProtocolError::InvalidTimestamp` if `timestamp` is malformed.
pub fn sign_webhook(
    secret: &[u8; 32],
    timestamp: &str,
    body: &[u8],
) -> Result<String, ProtocolError> {
    let input = webhook_signing_input(timestamp, body)?;
    let mac = hmac_sha256(secret, &input);
    Ok(format!("v1={}", hex_lower(&mac)))
}

/// Verifies a `X-Envs-Webhook-Signature` header in constant time.
///
/// # Errors
/// Returns `ProtocolError::InvalidTimestamp`, `InvalidHeader`, `InvalidHex`, or `InvalidSignature`.
pub fn verify_webhook_signature(
    secret: &[u8; 32],
    timestamp: &str,
    body: &[u8],
    header_value: &str,
) -> Result<(), ProtocolError> {
    let hex_mac = header_value
        .strip_prefix("v1=")
        .ok_or(ProtocolError::InvalidHeader)?;
    let got: [u8; 32] = decode_lower_hex_fixed(hex_mac)?;
    let input = webhook_signing_input(timestamp, body)?;
    let expected = hmac_sha256(secret, &input);
    if bool::from(expected.ct_eq(&got)) {
        Ok(())
    } else {
        Err(ProtocolError::InvalidSignature)
    }
}

/// Returns `true` if `ip` belongs to any forbidden SSRF CIDR (`docs/protocol/hub-v2.md` section 8).
#[must_use]
pub const fn is_forbidden_ssrf_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_forbidden_ipv4(v4),
        IpAddr::V6(v6) => is_forbidden_ipv6(v6),
    }
}

const fn is_forbidden_ipv4(v4: Ipv4Addr) -> bool {
    let ip = u32::from_be_bytes(v4.octets());
    let top_octet = ip >> 24;
    let top_16 = ip >> 16;
    let prefix_24 = ip >> 8;
    let nibble_hi = ip >> 28;
    top_octet == 0 // 0.0.0.0/8
        || top_octet == 10 // 10.0.0.0/8
        || (ip & 0xffc0_0000) == 0x6440_0000 // 100.64.0.0/10 CGNAT
        || top_octet == 127 // 127.0.0.0/8 loopback
        || top_16 == 0xa9fe // 169.254.0.0/16 link-local & metadata
        || (ip & 0xfff0_0000) == 0xac10_0000 // 172.16.0.0/12
        || prefix_24 == 0x00c0_0000 // 192.0.0.0/24
        || prefix_24 == 0x00c0_0002 // 192.0.2.0/24 TEST-NET-1
        || prefix_24 == 0x00c0_5863 // 192.88.99.0/24 deprecated 6to4 relay anycast
        || top_16 == 0xc0a8 // 192.168.0.0/16
        || (ip & 0xfffe_0000) == 0xc612_0000 // 198.18.0.0/15
        || prefix_24 == 0x00c6_3364 // 198.51.100.0/24 TEST-NET-2
        || prefix_24 == 0x00cb_0071 // 203.0.113.0/24 TEST-NET-3
        || nibble_hi >= 14 // 224.0.0.0/4 multicast and 240.0.0.0/4 reserved/broadcast
}

const fn is_forbidden_ipv6(v6: Ipv6Addr) -> bool {
    let seg = v6.segments();
    let all_zero_head = seg[0] == 0 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0 && seg[4] == 0;
    let is_v4_compat = all_zero_head && seg[5] == 0; // ::/96 (includes ::/128 and ::1/128)
    let is_v4_mapped = all_zero_head && seg[5] == 0xffff; // ::ffff:0:0/96
    let is_siit_v4 =
        seg[0] == 0 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0 && seg[4] == 0xffff && seg[5] == 0;
    let is_nat64_wk = seg[0] == 0x0064
        && seg[1] == 0xff9b
        && seg[2] == 0
        && seg[3] == 0
        && seg[4] == 0
        && seg[5] == 0;
    let is_nat64_local = seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2] == 0x0001;
    let is_discard = seg[0] == 0x0100 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0;
    let is_teredo = seg[0] == 0x2001 && seg[1] == 0;
    let is_benchmark = seg[0] == 0x2001 && seg[1] == 0x0002 && seg[2] == 0;
    let is_doc =
        (seg[0] == 0x2001 && seg[1] == 0x0db8) || (seg[0] == 0x3fff && (seg[1] & 0xf000) == 0);
    let is_sixtofour = seg[0] == 0x2002;
    let is_ula = (seg[0] & 0xfe00) == 0xfc00;
    let is_link_local = (seg[0] & 0xffc0) == 0xfe80;
    let is_site_local = (seg[0] & 0xffc0) == 0xfec0;
    let is_multicast = (seg[0] & 0xff00) == 0xff00;
    is_v4_compat
        || is_v4_mapped
        || is_siit_v4
        || is_nat64_wk
        || is_nat64_local
        || is_discard
        || is_teredo
        || is_benchmark
        || is_doc
        || is_sixtofour
        || is_ula
        || is_link_local
        || is_site_local
        || is_multicast
}
