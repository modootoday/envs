//! Domain-separated byte strings: every context, derivation input and signed message.

/// `lp(x) = u32(len(x)) || x`.
///
/// # Panics
/// When a part is 4 GiB or longer, which no catalog structure reaches.
pub fn lp(out: &mut Vec<u8>, part: &[u8]) {
    let len = u32::try_from(part.len()).expect("context part shorter than 4 GiB");
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(part);
}

/// `ctx(kind, p1..pn) = lp("envs:v5") || lp(kind) || lp(p1) || ... || lp(pn)`.
#[must_use]
pub fn ctx(kind: &str, parts: &[&[u8]]) -> Vec<u8> {
    let mut out =
        Vec::with_capacity(16 + kind.len() + parts.iter().map(|p| p.len() + 4).sum::<usize>());
    lp(&mut out, b"envs:v5");
    lp(&mut out, kind.as_bytes());
    for part in parts {
        lp(&mut out, part);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::ctx;

    #[test]
    fn parts_cannot_slide_into_each_other() {
        assert_ne!(ctx("k", &[b"ab", b"c"]), ctx("k", &[b"a", b"bc"]));
        assert_ne!(ctx("ka", &[b"b"]), ctx("k", &[b"ab"]));
    }

    #[test]
    fn layout_is_length_prefixed() {
        let got = ctx("x", &[b"yz"]);
        let mut want = Vec::new();
        want.extend_from_slice(&7u32.to_be_bytes());
        want.extend_from_slice(b"envs:v5");
        want.extend_from_slice(&1u32.to_be_bytes());
        want.extend_from_slice(b"x");
        want.extend_from_slice(&2u32.to_be_bytes());
        want.extend_from_slice(b"yz");
        assert_eq!(got, want);
    }
}
