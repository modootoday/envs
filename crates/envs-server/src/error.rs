//! Structured error types and HTTP UTC timestamp formatting for Hub v2.

use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::protocol::ProtocolError;
use crate::receipt::SignedReceipt;

/// Application and protocol errors mapped to canonical Hub v2 HTTP status codes and JSON error
/// envelopes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerError {
    BadRequest {
        code: &'static str,
        message: String,
    },
    SsrfBlocked(String),
    Unauthorized {
        code: &'static str,
        message: String,
    },
    InvalidOidcToken(String),
    PaymentRequired {
        message: String,
    },
    Forbidden {
        code: &'static str,
        message: String,
    },
    NotFound,
    Conflict {
        code: &'static str,
        message: String,
        receipt: Option<Box<SignedReceipt>>,
    },
    PayloadTooLarge,
    ServiceUnavailable {
        code: &'static str,
        message: String,
        retry_after_secs: Option<u64>,
    },
    Internal(String),
}

impl ServerError {
    #[must_use]
    pub const fn status_code(&self) -> u16 {
        match self {
            Self::BadRequest { .. } | Self::SsrfBlocked(_) => 400,
            Self::Unauthorized { .. } | Self::InvalidOidcToken(_) => 401,
            Self::PaymentRequired { .. } => 402,
            Self::Forbidden { .. } => 403,
            Self::NotFound => 404,
            Self::Conflict { .. } => 409,
            Self::PayloadTooLarge => 413,
            Self::ServiceUnavailable { .. } => 503,
            Self::Internal(_) => 500,
        }
    }

    #[must_use]
    pub const fn error_code(&self) -> &'static str {
        match self {
            Self::BadRequest { code, .. }
            | Self::Unauthorized { code, .. }
            | Self::Forbidden { code, .. }
            | Self::Conflict { code, .. }
            | Self::ServiceUnavailable { code, .. } => code,
            Self::SsrfBlocked(_) => "ssrf_blocked",
            Self::InvalidOidcToken(_) => "invalid_oidc_token",
            Self::PaymentRequired { .. } => "sync_paused",
            Self::NotFound => "not_found",
            Self::PayloadTooLarge => "payload_too_large",
            Self::Internal(_) => "internal_error",
        }
    }

    #[must_use]
    pub fn client_message(&self) -> &str {
        match self {
            Self::BadRequest { message, .. }
            | Self::SsrfBlocked(message)
            | Self::Unauthorized { message, .. }
            | Self::InvalidOidcToken(message)
            | Self::PaymentRequired { message }
            | Self::Forbidden { message, .. }
            | Self::Conflict { message, .. }
            | Self::ServiceUnavailable { message, .. } => message,
            Self::NotFound => "resource not found",
            Self::PayloadTooLarge => "request body exceeds maximum allowed size",
            Self::Internal(_) => "internal server error",
        }
    }
}

impl fmt::Display for ServerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} ({}): {}",
            self.status_code(),
            self.error_code(),
            self.client_message()
        )
    }
}

impl std::error::Error for ServerError {}

impl From<ProtocolError> for ServerError {
    fn from(err: ProtocolError) -> Self {
        match err {
            ProtocolError::InvalidSignature => Self::Unauthorized {
                code: "invalid_signature",
                message: err.to_string(),
            },
            ProtocolError::InvalidPath => Self::BadRequest {
                code: "invalid_path",
                message: err.to_string(),
            },
            ProtocolError::InvalidUuidV7 => Self::BadRequest {
                code: "invalid_uuid",
                message: err.to_string(),
            },
            _ => Self::BadRequest {
                code: "invalid_request",
                message: err.to_string(),
            },
        }
    }
}

/// Returns current Unix epoch time in milliseconds.
///
/// # Errors
/// Returns `ServerError::Internal` if the system clock precedes the Unix epoch.
pub fn now_utc_ms() -> Result<i64, ServerError> {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| ServerError::Internal("system clock precedes Unix epoch".into()))?;
    i64::try_from(dur.as_millis())
        .map_err(|_| ServerError::Internal("system clock overflow".into()))
}

/// Formats a Unix epoch millisecond timestamp into exact UTC `YYYY-MM-DDTHH:MM:SS.sssZ`.
///
/// # Errors
/// Returns `ServerError::Internal` when the formatted year falls outside `0001..=9999`.
pub fn format_utc_rfc3339_ms(unix_ms: i64) -> Result<String, ServerError> {
    let days = unix_ms.div_euclid(86_400_000);
    let rem_ms = unix_ms.rem_euclid(86_400_000);
    let total_secs = rem_ms / 1000;
    let millis = rem_ms % 1000;
    let hour = total_secs / 3600;
    let minute = (total_secs % 3600) / 60;
    let second = total_secs % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(month <= 2);
    if !(1..=9999).contains(&year) {
        return Err(ServerError::Internal("timestamp year out of range".into()));
    }
    Ok(format!(
        "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z"
    ))
}

#[cfg(test)]
mod tests {
    use super::format_utc_rfc3339_ms;
    use crate::protocol::parse_timestamp_rfc3339_ms;

    #[test]
    fn rfc3339_round_trips_key_dates() {
        for ts in [
            "1970-01-01T00:00:00.000Z",
            "2000-02-29T23:59:59.999Z",
            "2026-12-19T22:45:00.123Z",
        ] {
            let ms = parse_timestamp_rfc3339_ms(ts).unwrap();
            assert_eq!(format_utc_rfc3339_ms(ms).unwrap(), ts);
        }
    }
}
