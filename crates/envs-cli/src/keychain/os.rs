//! The platform store through the keyring crate: Keychain Services on macOS, the Credential
//! Manager on Windows, a Secret Service provider over D-Bus elsewhere on Unix.

use keyring::{Entry, Error};
use zeroize::{Zeroize, Zeroizing};

use super::{Keychain, KeychainError, SERVICE};

#[derive(Debug)]
pub struct OsKeychain;

// Variants that carry the stored bytes get a fixed text; Debug output is never used.
fn describe(e: &Error) -> String {
    match e {
        Error::PlatformFailure(p) | Error::NoStorageAccess(p) => p.to_string(),
        Error::BadEncoding(_) | Error::BadDataFormat(..) => {
            "the stored value is malformed".to_owned()
        }
        Error::Ambiguous(_) => "more than one entry matches".to_owned(),
        Error::NoDefaultStore => "no platform store could be opened".to_owned(),
        other => other.to_string(),
    }
}

fn status() -> Result<(), KeychainError> {
    Entry::store_status()
        .as_ref()
        .map_err(|e| KeychainError::Unavailable(describe(e)))
        .copied()
}

fn failure(mut e: Error) -> KeychainError {
    let text = describe(&e);
    if let Error::BadEncoding(bytes) | Error::BadDataFormat(bytes, _) = &mut e {
        bytes.zeroize();
    }
    match e {
        Error::NoDefaultStore => status().err().unwrap_or(KeychainError::Unavailable(text)),
        Error::NoStorageAccess(_) => KeychainError::Unavailable(text),
        _ => KeychainError::Failed(text),
    }
}

impl Keychain for OsKeychain {
    fn check(&self) -> Result<(), KeychainError> {
        status()
    }

    fn get(&self, account: &str) -> Result<Option<Zeroizing<Vec<u8>>>, KeychainError> {
        let entry = Entry::new(SERVICE, account).map_err(failure)?;
        match entry.get_secret() {
            Ok(secret) => Ok(Some(Zeroizing::new(secret))),
            Err(Error::NoEntry) => Ok(None),
            Err(e) => Err(failure(e)),
        }
    }

    fn set(&self, account: &str, secret: &[u8]) -> Result<(), KeychainError> {
        let entry = Entry::new(SERVICE, account).map_err(failure)?;
        entry.set_secret(secret).map_err(failure)
    }

    fn delete(&self, account: &str) -> Result<bool, KeychainError> {
        let entry = Entry::new(SERVICE, account).map_err(failure)?;
        match entry.delete_credential() {
            Ok(()) => Ok(true),
            Err(Error::NoEntry) => Ok(false),
            Err(e) => Err(failure(e)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Error, KeychainError, failure};

    fn platform(text: &str) -> Box<dyn std::error::Error + Send + Sync> {
        Box::new(std::io::Error::other(text.to_owned()))
    }

    #[test]
    fn errors_with_stored_bytes_never_show_them() {
        let stored = b"FAKE-STORED-SECRET".to_vec();
        for e in [
            Error::BadEncoding(stored.clone()),
            Error::BadDataFormat(stored.clone(), platform("bad")),
        ] {
            let mapped = failure(e);
            assert!(matches!(mapped, KeychainError::Failed(_)));
            let shown = format!("{mapped} {mapped:?}");
            assert!(!shown.contains("FAKE-STORED-SECRET"), "{shown}");
        }
    }

    #[test]
    fn a_missing_session_is_reported_as_unavailable() {
        let mapped = failure(Error::NoStorageAccess(platform("no session bus")));
        assert!(matches!(&mapped, KeychainError::Unavailable(why) if why == "no session bus"));
        assert!(matches!(
            failure(Error::PlatformFailure(platform("x"))),
            KeychainError::Failed(_)
        ));
    }
}
