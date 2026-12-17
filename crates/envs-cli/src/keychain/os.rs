//! The platform store through the keyring crate: Keychain Services on macOS, the Credential
//! Manager on Windows, a Secret Service provider over D-Bus elsewhere on Unix. Every call runs
//! on its own thread with a bounded wait, so a silent store cannot hang the command.

use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread;
use std::time::Duration;

use keyring_core::Error;
use zeroize::{Zeroize, Zeroizing};

use super::{Keychain, KeychainError, SERVICE};

/// Long enough for an unlock or access prompt that the user answers promptly.
const WAIT: Duration = Duration::from_secs(20);

// macOS OSStatus values for a locked keychain or a declined prompt: errSecInteractionNotAllowed,
// userCanceledErr and errSecAuthFailed. They mean the store is unusable now, not broken.
const DECLINED: [i32; 3] = [-25308, -128, -25293];

#[derive(Debug)]
pub struct OsKeychain;

fn declined(code: i32) -> bool {
    DECLINED.contains(&code)
}

#[cfg(target_os = "macos")]
fn platform_code(p: &(dyn std::error::Error + Send + Sync + 'static)) -> Option<i32> {
    p.downcast_ref::<security_framework::base::Error>()
        .map(|e| e.code())
}

#[cfg(not(target_os = "macos"))]
fn platform_code(_: &(dyn std::error::Error + Send + Sync + 'static)) -> Option<i32> {
    None
}

// Variants that carry the stored bytes get a fixed text; Debug output is never used.
fn describe(e: &Error, account: &str) -> String {
    match e {
        Error::PlatformFailure(p) | Error::NoStorageAccess(p) => p.to_string(),
        Error::BadEncoding(_) | Error::BadDataFormat(..) => {
            "the stored value is malformed".to_owned()
        }
        Error::Ambiguous(_) => format!(
            "more than one entry matches service {SERVICE}, account {account}; remove the \
             duplicates with the store's own tool (on Linux: secret-tool clear service \
             {SERVICE} username {account}) and add the identity again"
        ),
        Error::NoDefaultStore => "no platform store could be opened".to_owned(),
        other => other.to_string(),
    }
}

fn status() -> Result<(), KeychainError> {
    keyring::Entry::store_status()
        .as_ref()
        .map_err(|e| KeychainError::Unavailable(describe(e, "")))
        .copied()
}

fn failure(mut e: Error, account: &str) -> KeychainError {
    let text = describe(&e, account);
    if let Error::BadEncoding(bytes) | Error::BadDataFormat(bytes, _) = &mut e {
        bytes.zeroize();
    }
    match &e {
        Error::NoDefaultStore => status().err().unwrap_or(KeychainError::Unavailable(text)),
        Error::NoStorageAccess(_) => KeychainError::Unavailable(text),
        Error::PlatformFailure(p) if platform_code(p.as_ref()).is_some_and(declined) => {
            KeychainError::Unavailable(text)
        }
        _ => KeychainError::Failed(text),
    }
}

#[cfg(windows)]
fn entry(account: &str) -> Result<keyring_core::Entry, Error> {
    keyring::Entry::store_status()
        .as_ref()
        .map_err(|_| Error::NoDefaultStore)?;
    // The store's default, Enterprise, roams to other computers with a domain profile.
    let local = std::collections::HashMap::from([("persistence", "Local")]);
    keyring_core::Entry::new_with_modifiers(SERVICE, account, &local)
}

#[cfg(not(windows))]
fn entry(account: &str) -> Result<keyring_core::Entry, Error> {
    keyring::Entry::new(SERVICE, account).map(|e| e.inner)
}

fn bounded_for<T: Send + 'static>(
    wait: Duration,
    work: impl FnOnce() -> Result<T, KeychainError> + Send + 'static,
) -> Result<T, KeychainError> {
    // A slot of one lets a late answer be dropped without blocking the abandoned thread.
    let (sender, receiver) = mpsc::sync_channel(1);
    thread::Builder::new()
        .name("envs-keychain".to_owned())
        .spawn(move || {
            let _ = sender.send(work());
        })
        .map_err(|e| KeychainError::Failed(format!("no thread for the keychain call: {e}")))?;
    match receiver.recv_timeout(wait) {
        Ok(result) => result,
        Err(RecvTimeoutError::Timeout) => Err(KeychainError::Unavailable(format!(
            "the keychain did not answer within {} seconds",
            wait.as_secs()
        ))),
        Err(RecvTimeoutError::Disconnected) => Err(KeychainError::Failed(
            "the keychain call stopped without an answer".to_owned(),
        )),
    }
}

fn bounded<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, KeychainError> + Send + 'static,
) -> Result<T, KeychainError> {
    bounded_for(WAIT, work)
}

impl Keychain for OsKeychain {
    fn check(&self) -> Result<(), KeychainError> {
        bounded(status)
    }

    fn get(&self, account: &str) -> Result<Option<Zeroizing<Vec<u8>>>, KeychainError> {
        let account = account.to_owned();
        bounded(move || {
            let entry = entry(&account).map_err(|e| failure(e, &account))?;
            match entry.get_secret() {
                Ok(secret) => Ok(Some(Zeroizing::new(secret))),
                Err(Error::NoEntry) => Ok(None),
                Err(e) => Err(failure(e, &account)),
            }
        })
    }

    fn set(&self, account: &str, secret: &[u8]) -> Result<(), KeychainError> {
        let account = account.to_owned();
        let secret = Zeroizing::new(secret.to_vec());
        bounded(move || {
            let entry = entry(&account).map_err(|e| failure(e, &account))?;
            entry.set_secret(&secret).map_err(|e| failure(e, &account))
        })
    }

    fn delete(&self, account: &str) -> Result<bool, KeychainError> {
        let account = account.to_owned();
        bounded(move || {
            let entry = entry(&account).map_err(|e| failure(e, &account))?;
            match entry.delete_credential() {
                Ok(()) => Ok(true),
                Err(Error::NoEntry) => Ok(false),
                Err(e) => Err(failure(e, &account)),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{DECLINED, Error, KeychainError, bounded_for, declined, failure};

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
            let mapped = failure(e, "identity-v1:x");
            assert!(matches!(mapped, KeychainError::Failed(_)));
            let shown = format!("{mapped} {mapped:?}");
            assert!(!shown.contains("FAKE-STORED-SECRET"), "{shown}");
        }
    }

    #[test]
    fn a_missing_session_or_a_declined_prompt_is_unavailable() {
        let mapped = failure(Error::NoStorageAccess(platform("no session bus")), "a");
        assert!(matches!(&mapped, KeychainError::Unavailable(why) if why == "no session bus"));
        assert!(matches!(
            failure(Error::PlatformFailure(platform("x")), "a"),
            KeychainError::Failed(_)
        ));
        assert!(DECLINED.iter().all(|code| declined(*code)));
        assert!(!declined(-25300) && !declined(0));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_locked_or_cancelled_is_unavailable() {
        for code in [-25308, -128, -25293] {
            let e = security_framework::base::Error::from_code(code);
            let mapped = failure(Error::PlatformFailure(Box::new(e)), "a");
            assert!(matches!(mapped, KeychainError::Unavailable(_)), "{code}");
        }
    }

    #[test]
    fn duplicates_name_the_cleanup() {
        let mapped = failure(Error::Ambiguous(Vec::new()), "identity-v1:abc");
        let shown = mapped.to_string();
        assert!(shown.contains("secret-tool clear service envs username identity-v1:abc"));
    }

    #[test]
    fn a_store_that_never_answers_is_unavailable_after_the_wait() {
        let got = bounded_for(Duration::from_millis(50), || {
            std::thread::sleep(Duration::from_secs(2));
            Ok(())
        });
        let Err(KeychainError::Unavailable(why)) = got else {
            panic!("expected Unavailable");
        };
        assert!(why.contains("did not answer"));
        assert_eq!(bounded_for(Duration::from_secs(5), || Ok(7)).ok(), Some(7));
    }
}
