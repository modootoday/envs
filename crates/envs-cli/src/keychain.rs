//! The OS keychain copy of an identity (docs/format/identity-v1.md section 8): entry naming,
//! the reader and writer checks, and `envs identity keychain add | remove`. The store sits
//! behind the Keychain trait, so tests run on an in-memory one and never touch the platform.

#[cfg(feature = "os-keychain")]
mod os;
#[cfg(test)]
mod tests;

use std::fmt;
use std::io::{BufRead, Write};
use std::process::ExitCode;

use envs_crypto::identity_file::{IdentityFile, Protection, encode_plain};
use envs_crypto::provider::IdentityKey;
use zeroize::Zeroizing;

use crate::args::Env;

#[cfg(feature = "os-keychain")]
pub const SERVICE: &str = "envs";
/// How the command line names an entry in place of an identity file path.
pub const PREFIX: &str = "keychain:";

pub const USAGE: &str = "Usage: envs identity keychain add [--force-plain] <identity file>\n       \
envs identity keychain remove <fingerprint>\n\n\
add copies the identity's private keys from the file into the OS keychain, after asking for \
the passphrase when the file is sealed; --identity keychain:<fingerprint> then uses them \
without a passphrase. The file stays the copy to back up. remove deletes the keychain copy \
only.\n";

const OTHER_WAYS: &str = "envs: use the identity file instead (--identity <file>, with its \
passphrase when it is sealed); a version 4 catalog also opens with ENVS_KEK or a recovery code";

#[derive(Debug)]
pub enum KeychainError {
    /// No usable store: not built in, no session, a locked store, or an unsupported platform.
    Unavailable(String),
    /// The store answered with an error. The text never holds stored bytes.
    #[cfg_attr(not(feature = "os-keychain"), allow(dead_code))]
    Failed(String),
}

impl fmt::Display for KeychainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable(why) => {
                write!(
                    f,
                    "the OS keychain is not available: {}",
                    why.escape_debug()
                )
            }
            Self::Failed(why) => write!(f, "the OS keychain failed: {}", why.escape_debug()),
        }
    }
}

/// A credential store holding binary secrets under service `envs`.
pub trait Keychain: fmt::Debug {
    /// Refuses before any secret is asked for when there is no usable store.
    ///
    /// # Errors
    /// `Unavailable` when the platform store cannot be reached.
    fn check(&self) -> Result<(), KeychainError>;

    /// # Errors
    /// When the store cannot be read; a missing entry is `Ok(None)`.
    fn get(&self, account: &str) -> Result<Option<Zeroizing<Vec<u8>>>, KeychainError>;

    /// # Errors
    /// When the store cannot be written.
    fn set(&self, account: &str, secret: &[u8]) -> Result<(), KeychainError>;

    /// Deletes the entry; `false` when there was none.
    ///
    /// # Errors
    /// When the store cannot be written.
    fn delete(&self, account: &str) -> Result<bool, KeychainError>;
}

/// The platform store, when this build has one.
#[cfg(feature = "os-keychain")]
#[must_use]
// The Option is the build without the feature, which returns None.
#[allow(clippy::unnecessary_wraps)]
pub fn os_keychain() -> Option<Box<dyn Keychain>> {
    Some(Box::new(os::OsKeychain))
}

/// The platform store, when this build has one.
#[cfg(not(feature = "os-keychain"))]
#[must_use]
pub fn os_keychain() -> Option<Box<dyn Keychain>> {
    None
}

#[must_use]
pub fn account(fingerprint: &str) -> String {
    format!("identity-v1:{fingerprint}")
}

pub(crate) fn is_fingerprint(text: &str) -> bool {
    text.len() == 52
        && text
            .bytes()
            .all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b))
}

fn report(err: &mut impl Write, e: &KeychainError) -> ExitCode {
    let _ = writeln!(err, "envs: {e}\n{OTHER_WAYS}");
    ExitCode::FAILURE
}

fn usage(err: &mut impl Write, message: &str) -> ExitCode {
    let _ = writeln!(err, "envs: {message}\n{USAGE}");
    ExitCode::from(2)
}

fn store<'e>(env: &'e Env, err: &mut impl Write) -> Result<&'e dyn Keychain, ExitCode> {
    let Some(keychain) = env.keychain.as_deref() else {
        let why = "this envs was built without the os-keychain feature".to_owned();
        return Err(report(err, &KeychainError::Unavailable(why)));
    };
    keychain.check().map_err(|e| report(err, &e))?;
    Ok(keychain)
}

fn fingerprint_arg<'a>(text: &'a str, err: &mut impl Write) -> Result<&'a str, ExitCode> {
    if is_fingerprint(text) {
        return Ok(text);
    }
    let _ = writeln!(
        err,
        "envs: a keychain entry is named by an identity fingerprint, 52 lowercase base32 characters"
    );
    Err(ExitCode::from(2))
}

/// Opens `keychain:<fingerprint>` with the reader checks of section 8.3.
pub fn load(fingerprint: &str, env: &Env, err: &mut impl Write) -> Result<IdentityKey, ExitCode> {
    let fingerprint = fingerprint_arg(fingerprint, err).inspect_err(|_| {
        let _ = writeln!(
            err,
            "envs: an identity file whose name starts with {PREFIX} is named with a directory \
             part, for example ./{PREFIX}..."
        );
    })?;
    let keychain = store(env, err)?;
    let name = account(fingerprint);
    let bytes = match keychain.get(&name) {
        Ok(Some(bytes)) => bytes,
        Ok(None) => {
            let _ = writeln!(
                err,
                "envs: the OS keychain has no entry {name}; add it with envs identity keychain \
                 add <identity file>"
            );
            return Err(ExitCode::FAILURE);
        }
        Err(e) => return Err(report(err, &e)),
    };
    let opened = IdentityFile::decode(&bytes)
        .ok()
        .filter(|file| file.protection() == Protection::Plain)
        .and_then(|file| file.open(None).ok())
        .filter(|identity| identity.fingerprint() == fingerprint);
    let Some(identity) = opened else {
        let _ = writeln!(
            err,
            "envs: the OS keychain entry {name} does not hold that identity; remove it and add \
             it again from the identity file"
        );
        return Err(ExitCode::FAILURE);
    };
    Ok(IdentityKey::new(identity))
}

fn parse_add(args: impl Iterator<Item = String>) -> Result<(String, bool), String> {
    let mut path = None;
    let mut force_plain = false;
    for arg in args {
        match arg.as_str() {
            "--force-plain" => force_plain = true,
            flag if flag.starts_with("--") => {
                return Err(format!("unknown option {}", flag.escape_debug()));
            }
            _ if path.is_none() => path = Some(arg),
            _ => return Err("only one identity file path is taken".to_owned()),
        }
    }
    let path = path.ok_or("missing the identity file path")?;
    if path.starts_with(PREFIX) {
        return Err("add copies from an identity file, not from the keychain".to_owned());
    }
    Ok((path, force_plain))
}

fn add(
    args: impl Iterator<Item = String>,
    env: &Env,
    input: &mut impl BufRead,
    out: &mut impl Write,
    err: &mut impl Write,
) -> ExitCode {
    let (path, force_plain) = match parse_add(args) {
        Ok(parsed) => parsed,
        Err(message) => return usage(err, &message),
    };
    let keychain = match store(env, err) {
        Ok(keychain) => keychain,
        Err(code) => return code,
    };
    let (owner, protection) =
        match crate::identity::unlock_file(&path, force_plain, env.terminal, input, err) {
            Ok(opened) => opened,
            Err(code) => return code,
        };
    let fingerprint = owner.identity().fingerprint();
    let name = account(&fingerprint);
    let bytes = encode_plain(owner.identity());
    // Writing over an existing macOS item keeps that item's access list, which someone else
    // may have set; a fresh item gets the default one.
    if let Err(e) = keychain.delete(&name) {
        return report(err, &e);
    }
    if let Err(e) = keychain.set(&name, &bytes) {
        return report(err, &e);
    }
    match keychain.get(&name) {
        Ok(Some(back)) if back.as_slice() == bytes.as_slice() => {}
        Ok(_) => {
            let _ = writeln!(
                err,
                "envs: the OS keychain did not return what was stored as {name}; remove it and \
                 add it again"
            );
            return ExitCode::FAILURE;
        }
        Err(e) => return report(err, &e),
    }
    if protection == Protection::Passphrase {
        let _ = writeln!(
            err,
            "envs: note: the keychain copy opens without the passphrase, for any process the \
             OS keychain lets read it"
        );
    }
    if writeln!(
        out,
        "Added identity {fingerprint} to the OS keychain; use it as --identity \
         {PREFIX}{fingerprint}\nThe identity file stays the copy to back up."
    )
    .is_err()
    {
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

fn remove(
    mut args: impl Iterator<Item = String>,
    env: &Env,
    out: &mut impl Write,
    err: &mut impl Write,
) -> ExitCode {
    let (Some(given), None) = (args.next(), args.next()) else {
        return usage(err, "remove takes one fingerprint");
    };
    let fingerprint = match fingerprint_arg(&given, err) {
        Ok(fingerprint) => fingerprint,
        Err(code) => return code,
    };
    let keychain = match store(env, err) {
        Ok(keychain) => keychain,
        Err(code) => return code,
    };
    let name = account(fingerprint);
    match keychain.delete(&name) {
        Ok(true) => {
            if writeln!(out, "Removed {name} from the OS keychain").is_err() {
                return ExitCode::FAILURE;
            }
            ExitCode::SUCCESS
        }
        Ok(false) => {
            let _ = writeln!(err, "envs: the OS keychain has no entry {name}");
            ExitCode::FAILURE
        }
        Err(e) => report(err, &e),
    }
}

/// `envs identity keychain ...`, after the word `keychain`.
pub fn run(
    mut args: impl Iterator<Item = String>,
    env: &Env,
    input: &mut impl BufRead,
    out: &mut impl Write,
    err: &mut impl Write,
) -> ExitCode {
    match args.next().as_deref() {
        Some("add") => add(args, env, input, out, err),
        Some("remove") => remove(args, env, out, err),
        Some(other) => usage(
            err,
            &format!("unknown keychain command {}", other.escape_debug()),
        ),
        None => usage(err, "missing the keychain command"),
    }
}
