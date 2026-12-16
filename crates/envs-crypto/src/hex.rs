use std::fmt::Write;

/// Lowercase hex, as version 4 contexts and the vectors write it.
#[must_use]
pub fn lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}
