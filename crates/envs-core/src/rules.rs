//! Text and id rules of catalog-v5 section 2. Public fields that break them are replay
//! failures; decrypted names that break them are read failures.

/// Exclusive bound of sequences and version numbers.
pub const SEQ_LIMIT: u64 = 1 << 53;

/// Exclusive bound of epochs and the Argon2 costs `m`, `t` and `p`.
pub const U32_LIMIT: u64 = 1 << 32;

#[must_use]
pub const fn valid_seq(n: u64) -> bool {
    n < SEQ_LIMIT
}

#[must_use]
pub const fn valid_u32(n: u64) -> bool {
    n < U32_LIMIT
}

/// `YYYY-MM-DDTHH:MM:SS.sssZ`, UTC, a real Gregorian date from year 0001, seconds 00 to 59.
#[must_use]
pub fn valid_time(text: &str) -> bool {
    let b = text.as_bytes();
    if b.len() != 24 {
        return false;
    }
    let shape = b"0000-00-00T00:00:00.000Z";
    for (got, want) in b.iter().zip(shape) {
        let ok = if *want == b'0' {
            got.is_ascii_digit()
        } else {
            got == want
        };
        if !ok {
            return false;
        }
    }
    let num = |from: usize, to: usize| -> u32 {
        b[from..to]
            .iter()
            .fold(0, |acc, d| acc * 10 + u32::from(d - b'0'))
    };
    let (year, month, day) = (num(0, 4), num(5, 7), num(8, 10));
    let (hour, minute, second) = (num(11, 13), num(14, 16), num(17, 19));
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return false,
    };
    year >= 1 && (1..=days).contains(&day) && hour < 24 && minute < 60 && second < 60
}

/// Version 7 UUID: version nibble 7 and the RFC 9562 variant bits `10`.
#[must_use]
pub const fn valid_uuid_v7(id: &[u8; 16]) -> bool {
    id[6] >> 4 == 7 && id[8] >> 6 == 0b10
}

fn ascii_match(text: &str, first: fn(u8) -> bool, rest: fn(u8) -> bool, max: usize) -> bool {
    let b = text.as_bytes();
    match b.split_first() {
        Some((head, tail)) => b.len() <= max && first(*head) && tail.iter().all(|c| rest(*c)),
        None => false,
    }
}

/// `[A-Za-z_][A-Za-z0-9_.-]*`, 1 to 255 bytes.
#[must_use]
pub fn valid_secret_name(name: &str) -> bool {
    ascii_match(
        name,
        |c| c.is_ascii_alphabetic() || c == b'_',
        |c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'-'),
        255,
    )
}

/// `[a-z][a-z0-9_-]{0,62}`.
#[must_use]
pub fn valid_alias_name(name: &str) -> bool {
    ascii_match(
        name,
        |c| c.is_ascii_lowercase(),
        |c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'_' | b'-'),
        63,
    )
}

/// `[a-z0-9][a-z0-9._-]{0,62}`.
#[must_use]
pub fn valid_set_name(name: &str) -> bool {
    ascii_match(
        name,
        |c| c.is_ascii_lowercase() || c.is_ascii_digit(),
        |c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'_' | b'-'),
        63,
    )
}

/// `payload_len` and `sealed_aliases` lengths: `50 + 256k` for some `k >= 1`.
#[must_use]
pub const fn valid_sealed_len(len: u64) -> bool {
    len >= 50 + 256 && (len - 50).is_multiple_of(256)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times() {
        assert!(valid_time("2026-12-16T21:00:00.000Z"));
        assert!(valid_time("2024-02-29T23:59:59.999Z"));
        assert!(!valid_time("2026-02-29T00:00:00.000Z"));
        assert!(!valid_time("1900-02-29T00:00:00.000Z"));
        assert!(valid_time("2000-02-29T00:00:00.000Z"));
        assert!(!valid_time("2026-12-16T21:00:60.000Z"));
        assert!(!valid_time("2026-13-01T00:00:00.000Z"));
        assert!(!valid_time("2026-12-16T24:00:00.000Z"));
        assert!(!valid_time("2026-12-16 21:00:00.000Z"));
        assert!(!valid_time("2026-12-16T21:00:00.000+"));
        assert!(!valid_time("2026-12-16T21:00:00Z"));
        assert!(!valid_time("2026-12-00T21:00:00.000Z"));
        assert!(!valid_time("0000-02-29T00:00:00.000Z"));
        assert!(valid_time("0001-01-01T00:00:00.000Z"));
    }

    #[test]
    fn ids_and_names() {
        let mut id = [0u8; 16];
        id[6] = 0x70;
        id[8] = 0x80;
        assert!(valid_uuid_v7(&id));
        id[6] = 0x40;
        assert!(!valid_uuid_v7(&id));
        id[6] = 0x70;
        id[8] = 0xC0;
        assert!(!valid_uuid_v7(&id));
        assert!(valid_secret_name("DATABASE_URL"));
        assert!(valid_secret_name("_a.b-c"));
        assert!(!valid_secret_name("9LIVES"));
        assert!(!valid_secret_name(""));
        assert!(!valid_secret_name(&"A".repeat(256)));
        assert!(valid_alias_name("current"));
        assert!(!valid_alias_name("Current"));
        assert!(!valid_alias_name(&"a".repeat(64)));
        assert!(valid_set_name("prod.api"));
        assert!(!valid_set_name(".prod"));
        assert!(valid_seq(SEQ_LIMIT - 1) && !valid_seq(SEQ_LIMIT));
        assert!(valid_u32(U32_LIMIT - 1) && !valid_u32(U32_LIMIT));
        assert!(valid_sealed_len(306));
        assert!(!valid_sealed_len(50));
        assert!(!valid_sealed_len(307));
    }
}
