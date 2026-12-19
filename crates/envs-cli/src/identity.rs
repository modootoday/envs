//! `envs identity new`: creates an identity file (docs/format/identity-v1.md), and the loader
//! other commands use to unlock one from a file or from the OS keychain.

use std::io::{BufRead, Write};
use std::path::Path;
use std::process::ExitCode;

use envs_crypto::CryptoError;
use envs_crypto::hex;
use envs_crypto::identity::Identity;
use envs_crypto::identity_file::{
    FileError, IdentityFile, Protection, encode_plain, encode_sealed, load, save,
};
use envs_crypto::provider::IdentityKey;
use zeroize::Zeroizing;

use crate::args::Env;
use crate::keychain;
use crate::secret::{self, TerminalPrompt};

pub const USAGE: &str = "Usage: envs identity new [--plain | --force-plain] <path>\n       \
envs identity pubkey [--force-plain] <identity file | keychain:fingerprint>\n       \
envs identity keychain add [--force-plain] <identity file>\n       \
envs identity keychain remove <fingerprint>\n\n\
The private keys are sealed under a passphrase you type twice. --plain keeps them unsealed,\n\
protected by the file mode only, and is refused where group or other can reach the file;\n\
--force-plain writes it there anyway.\n";

const NOT_PRIVATE_HINT: &str = "envs: seal the identity file under a passphrase, move it to a \
directory only you can use (mode 0700), or pass --force-plain";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Command {
    New,
    Pubkey,
}

#[derive(Debug, PartialEq, Eq)]
struct Args {
    command: Command,
    path: Option<String>,
    plain: bool,
    force_plain: bool,
}

fn parse(mut args: impl Iterator<Item = String>) -> Result<Args, String> {
    let command = match args.next().as_deref() {
        Some("new") => Command::New,
        Some("pubkey") => Command::Pubkey,
        Some(other) => return Err(format!("unknown identity command {}", other.escape_debug())),
        None => return Err("missing the identity command".to_owned()),
    };
    let mut parsed = Args {
        command,
        path: None,
        plain: false,
        force_plain: false,
    };
    for arg in args {
        match arg.as_str() {
            "--plain" if parsed.command == Command::New => parsed.plain = true,
            "--plain" => return Err("--plain applies only to identity new".to_owned()),
            "--force-plain" => {
                if parsed.command == Command::New {
                    parsed.plain = true;
                }
                parsed.force_plain = true;
            }
            flag if flag.starts_with("--") => {
                return Err(format!("unknown option {}", flag.escape_debug()));
            }
            _ if parsed.path.is_none() => parsed.path = Some(arg),
            _ => return Err("only one identity file path is taken".to_owned()),
        }
    }
    if parsed.path.is_none() {
        let what = match parsed.command {
            Command::New => "the identity file path",
            Command::Pubkey => "the identity source",
        };
        return Err(format!("missing {what}"));
    }
    Ok(parsed)
}

/// Prints a file error, with the way out when the location is not private.
pub fn report(err: &mut impl Write, e: &FileError) -> ExitCode {
    let _ = writeln!(err, "envs: {e}");
    if matches!(e, FileError::NotPrivate(_)) {
        let _ = writeln!(err, "{NOT_PRIVATE_HINT}");
    }
    ExitCode::FAILURE
}

/// Prompts twice (without echo when `terminal` is set) for a new passphrase and rejects mismatches.
pub(crate) fn read_confirmed_passphrase(
    prompt: &str,
    terminal: Option<TerminalPrompt>,
    input: &mut impl BufRead,
    err: &mut impl Write,
) -> Result<Zeroizing<String>, ExitCode> {
    let Some(first) = secret::read(prompt, terminal, input, err).filter(|p| !p.is_empty()) else {
        let _ = writeln!(err, "envs: no passphrase was given");
        return Err(ExitCode::from(2));
    };
    let again = secret::read("Repeat the passphrase: ", terminal, input, err);
    if again.as_deref().map(String::as_str) != Some(first.as_str()) {
        let _ = writeln!(err, "envs: the passphrases differ; nothing was written");
        return Err(ExitCode::from(2));
    }
    Ok(first)
}

fn sealed_bytes(
    identity: &Identity,
    terminal: Option<TerminalPrompt>,
    input: &mut impl BufRead,
    err: &mut impl Write,
) -> Result<Zeroizing<Vec<u8>>, ExitCode> {
    let prompt = "Passphrase for the new identity file (at least 16 characters): ";
    let first = read_confirmed_passphrase(prompt, terminal, input, err)?;
    encode_sealed(identity, &first)
        .map(Zeroizing::new)
        .map_err(|e| {
            let _ = writeln!(err, "envs: {e}");
            match e {
                CryptoError::Input(_) => ExitCode::from(2),
                _ => ExitCode::FAILURE,
            }
        })
}

pub fn run(
    args: impl Iterator<Item = String>,
    env: &Env,
    input: &mut impl BufRead,
    out: &mut impl Write,
    err: &mut impl Write,
) -> ExitCode {
    let mut args = args.peekable();
    if args.next_if(|first| first == "keychain").is_some() {
        return keychain::run(args, env, input, out, err);
    }
    let parsed = match parse(args) {
        Ok(parsed) => parsed,
        Err(message) => {
            let _ = writeln!(err, "envs: {message}\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    let path = parsed.path.as_deref().unwrap_or_default();
    match parsed.command {
        Command::New => run_new(path, &parsed, env, input, out, err),
        Command::Pubkey => run_pubkey(path, parsed.force_plain, env, input, out, err),
    }
}

fn run_new(
    path: &str,
    parsed: &Args,
    env: &Env,
    input: &mut impl BufRead,
    out: &mut impl Write,
    err: &mut impl Write,
) -> ExitCode {
    let terminal = env.terminal;
    let identity = match Identity::generate() {
        Ok(identity) => identity,
        Err(e) => {
            let _ = writeln!(err, "envs: {e}");
            return ExitCode::FAILURE;
        }
    };
    let bytes = if parsed.plain {
        encode_plain(&identity)
    } else {
        match sealed_bytes(&identity, terminal, input, err) {
            Ok(bytes) => bytes,
            Err(code) => return code,
        }
    };
    if let Err(e) = save(Path::new(path), &bytes, parsed.force_plain) {
        return report(err, &e);
    }
    if parsed.force_plain {
        let _ = writeln!(
            err,
            "envs: warning: the plain identity file was written without the private-location check"
        );
    }
    let kind = if parsed.plain { "plain" } else { "sealed" };
    if writeln!(
        out,
        "Created a {kind} identity file at \"{}\"\nfingerprint {}",
        path.escape_debug(),
        identity.fingerprint()
    )
    .is_err()
    {
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

fn run_pubkey(
    source: &str,
    force_plain: bool,
    env: &Env,
    input: &mut impl BufRead,
    out: &mut impl Write,
    err: &mut impl Write,
) -> ExitCode {
    let key = match unlock(source, force_plain, env, input, err) {
        Ok(k) => k,
        Err(code) => return code,
    };
    let id = key.identity();
    if writeln!(
        out,
        "fingerprint {}\nx25519 {}\ned25519 {}",
        id.fingerprint(),
        hex::lower(&id.x25519_public()),
        hex::lower(&id.ed25519_public()),
    )
    .is_err()
    {
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

/// Opens the identity named on the command line: `keychain:<fingerprint>` for the OS keychain
/// copy, anything else as an identity file path.
pub fn unlock(
    source: &str,
    force_plain: bool,
    env: &Env,
    input: &mut impl BufRead,
    err: &mut impl Write,
) -> Result<IdentityKey, ExitCode> {
    match source.strip_prefix(keychain::PREFIX) {
        Some(_) if force_plain => {
            let _ = writeln!(
                err,
                "envs: --force-plain applies to identity files, not to a {}<fingerprint> entry",
                keychain::PREFIX
            );
            Err(ExitCode::from(2))
        }
        Some(fingerprint) => keychain::load(fingerprint, env, err),
        None => unlock_file(source, force_plain, env.terminal, input, err).map(|(key, _)| key),
    }
}

/// Opens the identity file at `path`, asking for its passphrase when it is sealed. Also says
/// how the file kept the keys.
pub fn unlock_file(
    path: &str,
    force_plain: bool,
    terminal: Option<TerminalPrompt>,
    input: &mut impl BufRead,
    err: &mut impl Write,
) -> Result<(IdentityKey, Protection), ExitCode> {
    let file: IdentityFile = load(Path::new(path), force_plain).map_err(|e| report(err, &e))?;
    if force_plain && file.protection() == Protection::Plain {
        let _ = writeln!(
            err,
            "envs: warning: the plain identity file was read without the private-location check"
        );
    }
    let passphrase = match file.protection() {
        Protection::Plain => None,
        Protection::Passphrase => {
            let prompt = "Passphrase of the identity file: ";
            let Some(text) = secret::read(prompt, terminal, input, err).filter(|p| !p.is_empty())
            else {
                let _ = writeln!(err, "envs: no passphrase was given");
                return Err(ExitCode::from(2));
            };
            Some(text)
        }
    };
    match file.open(passphrase.as_deref().map(String::as_str)) {
        Ok(identity) => Ok((IdentityKey::new(identity), file.protection())),
        Err(CryptoError::Auth) => {
            let _ = writeln!(
                err,
                "envs: the identity file did not open: wrong passphrase or altered file"
            );
            Err(ExitCode::FAILURE)
        }
        Err(e) => {
            let _ = writeln!(err, "envs: identity file: {e}");
            Err(ExitCode::FAILURE)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Args, Command, parse};

    fn args(list: &[&str]) -> Result<Args, String> {
        parse(list.iter().map(ToString::to_string))
    }

    #[test]
    fn arguments_parse_and_refuse() {
        assert_eq!(
            args(&["new", "id"]).unwrap(),
            Args {
                command: Command::New,
                path: Some("id".to_owned()),
                plain: false,
                force_plain: false
            }
        );
        let forced = args(&["new", "--force-plain", "id"]).unwrap();
        assert!(forced.plain && forced.force_plain);
        assert_eq!(
            args(&["pubkey", "--force-plain", "keychain:abc"]).unwrap(),
            Args {
                command: Command::Pubkey,
                path: Some("keychain:abc".to_owned()),
                plain: false,
                force_plain: true
            }
        );
        for bad in [
            &[][..],
            &["show", "id"][..],
            &["new"][..],
            &["pubkey"][..],
            &["pubkey", "--plain", "id"][..],
            &["new", "a", "b"][..],
            &["new", "id", "--passphrase"][..],
        ] {
            assert!(args(bad).is_err(), "{bad:?}");
        }
    }
}
