//! Fresh `UUIDv7` ids and section 2 time strings from the system clock.

use std::time::{SystemTime, UNIX_EPOCH};

use envs_core::op::Uuid;
use envs_crypto::{CryptoError, random};

fn unix_millis() -> u64 {
    let since = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    u64::try_from(since.as_millis()).unwrap_or(u64::MAX)
}

/// A `UUIDv7`: a 48-bit millisecond timestamp, then 74 random bits (RFC 9562).
///
/// # Errors
/// When the random source fails.
pub fn uuid_v7() -> Result<Uuid, CryptoError> {
    let mut id: Uuid = random::bytes()?;
    let ms = unix_millis().to_be_bytes();
    id[..6].copy_from_slice(&ms[2..]);
    id[6] = 0x70 | (id[6] & 0x0F);
    id[8] = 0x80 | (id[8] & 0x3F);
    Ok(id)
}

/// The current time as `YYYY-MM-DDTHH:MM:SS.sssZ`.
#[must_use]
pub fn now() -> String {
    format_millis(unix_millis())
}

/// Formats milliseconds since the Unix epoch as a section 2 time.
#[must_use]
pub fn format_millis(ms: u64) -> String {
    let days = ms / 86_400_000;
    let in_day = ms % 86_400_000;
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:03}Z",
        in_day / 3_600_000,
        in_day / 60_000 % 60,
        in_day / 1000 % 60,
        in_day % 1000
    )
}

/// Days since 1970-01-01 to a Gregorian date (H. Hinnant's algorithm, non-negative days only).
fn civil_from_days(days: u64) -> (u64, u64, u64) {
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + u64::from(month <= 2);
    (year, month, day)
}

#[cfg(test)]
mod tests {
    use super::{format_millis, now, uuid_v7};
    use envs_core::rules::{valid_time, valid_uuid_v7};

    #[test]
    fn times_and_ids_follow_section_2() {
        assert_eq!(format_millis(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(format_millis(951_782_400_123), "2000-02-29T00:00:00.123Z");
        assert_eq!(format_millis(1_797_454_800_000), "2026-12-16T21:00:00.000Z");
        assert!(valid_time(&now()));
        let a = uuid_v7().unwrap();
        let b = uuid_v7().unwrap();
        assert!(valid_uuid_v7(&a) && valid_uuid_v7(&b));
        assert_ne!(a, b);
    }
}
