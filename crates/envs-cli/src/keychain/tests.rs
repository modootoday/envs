use std::cell::RefCell;
use std::collections::HashMap;
use std::path::PathBuf;
use std::process::ExitCode;
use std::rc::Rc;

use envs_crypto::identity::Identity;
use envs_crypto::identity_file::{encode_plain, save};
use zeroize::Zeroizing;

use super::{Keychain, KeychainError, account};
use crate::args::{Env, run};

#[derive(Debug, Default)]
struct Shared {
    entries: HashMap<String, Vec<u8>>,
    unavailable: bool,
    mangle_writes: bool,
    refuse_delete: bool,
    calls: usize,
    log: Vec<&'static str>,
}

#[derive(Debug, Default, Clone)]
struct Memory(Rc<RefCell<Shared>>);

impl Memory {
    fn gate(&self, op: &'static str) -> Result<(), KeychainError> {
        let mut shared = self.0.borrow_mut();
        shared.calls += 1;
        shared.log.push(op);
        if op == "delete" && shared.refuse_delete {
            return Err(KeychainError::Failed("delete refused (test)".to_owned()));
        }
        if shared.unavailable {
            return Err(KeychainError::Unavailable(
                "no D-Bus session bus (test)".to_owned(),
            ));
        }
        Ok(())
    }
}

impl Keychain for Memory {
    fn check(&self) -> Result<(), KeychainError> {
        self.gate("check")
    }

    fn get(&self, account: &str) -> Result<Option<Zeroizing<Vec<u8>>>, KeychainError> {
        self.gate("get")?;
        Ok(self
            .0
            .borrow()
            .entries
            .get(account)
            .cloned()
            .map(Zeroizing::new))
    }

    fn set(&self, account: &str, secret: &[u8]) -> Result<(), KeychainError> {
        self.gate("set")?;
        let mut shared = self.0.borrow_mut();
        let mut stored = secret.to_vec();
        if shared.mangle_writes {
            stored[100] ^= 1;
        }
        shared.entries.insert(account.to_owned(), stored);
        Ok(())
    }

    fn delete(&self, account: &str) -> Result<bool, KeychainError> {
        self.gate("delete")?;
        Ok(self.0.borrow_mut().entries.remove(account).is_some())
    }
}

fn env_with(memory: &Memory) -> Env {
    Env {
        keychain: Some(Box::new(memory.clone())),
        ..Env::default()
    }
}

fn call(args: &[&str], env: &Env, input: &str) -> (ExitCode, String, String) {
    let mut out = Vec::new();
    let mut err = Vec::new();
    let mut input = input.as_bytes();
    let code = run(
        args.iter().map(ToString::to_string),
        env,
        &mut input,
        &mut out,
        &mut err,
    );
    (
        code,
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap(),
    )
}

struct Temp(PathBuf);

impl Temp {
    fn new(tag: &str) -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "envs-keychain-{tag}-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A plain identity file, written past the location check so the test runs anywhere.
fn plain_file(temp: &Temp) -> (Identity, String) {
    let identity = Identity::generate().unwrap();
    let path = temp.0.join("id");
    save(&path, &encode_plain(&identity), true).unwrap();
    (identity, path.to_string_lossy().into_owned())
}

fn unlock(source: &str, env: &Env) -> (Result<String, ExitCode>, String) {
    let mut err = Vec::new();
    let got = crate::identity::unlock(source, false, env, &mut "".as_bytes(), &mut err)
        .map(|key| key.identity().fingerprint());
    (got, String::from_utf8(err).unwrap())
}

#[test]
fn add_then_unlock_then_remove() {
    let temp = Temp::new("roundtrip");
    let (identity, path) = plain_file(&temp);
    let fingerprint = identity.fingerprint();
    let memory = Memory::default();
    let env = env_with(&memory);

    let (code, out, _) = call(
        &["identity", "keychain", "add", "--force-plain", &path],
        &env,
        "",
    );
    assert_eq!(code, ExitCode::SUCCESS);
    assert!(out.contains(&format!("--identity keychain:{fingerprint}")));
    let stored = memory
        .0
        .borrow()
        .entries
        .get(&account(&fingerprint))
        .cloned();
    assert_eq!(stored.as_deref(), Some(encode_plain(&identity).as_slice()));
    assert_eq!(account(&fingerprint), format!("identity-v1:{fingerprint}"));

    let (got, _) = unlock(&format!("keychain:{fingerprint}"), &env);
    assert_eq!(got.unwrap(), fingerprint);

    let (code, out, _) = call(&["identity", "keychain", "remove", &fingerprint], &env, "");
    assert_eq!(code, ExitCode::SUCCESS);
    assert!(out.contains("Removed identity-v1:"));
    assert!(memory.0.borrow().entries.is_empty());
    assert!(std::path::Path::new(&path).exists());

    let (code, _, err) = call(&["identity", "keychain", "remove", &fingerprint], &env, "");
    assert_eq!(code, ExitCode::FAILURE);
    assert!(err.contains("has no entry"));
    let (got, err) = unlock(&format!("keychain:{fingerprint}"), &env);
    assert_eq!(got.unwrap_err(), ExitCode::FAILURE);
    assert!(err.contains("envs identity keychain add"));
}

#[test]
fn no_keychain_is_a_clear_refusal_that_names_the_other_ways() {
    let temp = Temp::new("headless");
    let (identity, path) = plain_file(&temp);
    let fingerprint = identity.fingerprint();
    let headless = Memory::default();
    headless.0.borrow_mut().unavailable = true;
    let headless_env = env_with(&headless);
    let not_built = Env::default();
    for (env, why) in [
        (&headless_env, "no D-Bus session bus (test)"),
        (&not_built, "built without the os-keychain feature"),
    ] {
        let source = format!("keychain:{fingerprint}");
        let runs = [
            call(
                &["identity", "keychain", "add", "--force-plain", &path],
                env,
                "",
            ),
            call(&["identity", "keychain", "remove", &fingerprint], env, ""),
            call(
                &["import", "v4", "c.db", "--identity", &source, "--dry-run"],
                env,
                "",
            ),
        ];
        for (code, out, err) in runs {
            assert_eq!(code, ExitCode::FAILURE, "{err}");
            assert_eq!(out, "");
            assert!(err.contains("the OS keychain is not available"), "{err}");
            assert!(err.contains(why), "{err}");
            assert!(err.contains("--identity <file>") && err.contains("ENVS_KEK"));
            assert!(!err.contains("Recovery code"), "no fallback: {err}");
        }
    }
    assert!(headless.0.borrow().entries.is_empty());
}

#[test]
fn an_entry_that_is_not_that_identity_is_refused_without_showing_it() {
    let memory = Memory::default();
    let env = env_with(&memory);
    let wanted = Identity::generate().unwrap();
    let other = Identity::generate().unwrap();
    let name = account(&wanted.fingerprint());
    let mut sealed = encode_plain(&wanted).to_vec();
    sealed[7] = 1;
    for bytes in [
        encode_plain(&other).to_vec(),
        b"FAKE-NOT-AN-IDENTITY".to_vec(),
        sealed,
        Vec::new(),
    ] {
        memory.0.borrow_mut().entries.insert(name.clone(), bytes);
        let (got, err) = unlock(&format!("keychain:{}", wanted.fingerprint()), &env);
        assert_eq!(got.unwrap_err(), ExitCode::FAILURE);
        assert!(err.contains("does not hold that identity"), "{err}");
        assert!(!err.contains("FAKE"));
    }
}

#[test]
fn a_bad_fingerprint_never_reaches_the_store() {
    let memory = Memory::default();
    let env = env_with(&memory);
    for bad in [
        "",
        "short",
        &"A".repeat(52),
        &"a1".repeat(26),
        &"a".repeat(53),
    ] {
        let (got, err) = unlock(&format!("keychain:{bad}"), &env);
        assert_eq!(got.unwrap_err(), ExitCode::from(2));
        assert!(err.contains("52 lowercase base32"));
        let (code, _, _) = call(&["identity", "keychain", "remove", bad], &env, "");
        assert_eq!(code, ExitCode::from(2));
    }
    assert_eq!(memory.0.borrow().calls, 0);
}

#[test]
fn a_store_that_returns_other_bytes_fails_the_add() {
    let temp = Temp::new("mangle");
    let (_, path) = plain_file(&temp);
    let memory = Memory::default();
    memory.0.borrow_mut().mangle_writes = true;
    let (code, out, err) = call(
        &["identity", "keychain", "add", "--force-plain", &path],
        &env_with(&memory),
        "",
    );
    assert_eq!(code, ExitCode::FAILURE);
    assert_eq!(out, "");
    assert!(err.contains("did not return what was stored"));
}

#[test]
fn keychain_arguments_are_checked() {
    let env = env_with(&Memory::default());
    for bad in [
        &["identity", "keychain"][..],
        &["identity", "keychain", "list"][..],
        &["identity", "keychain", "add"][..],
        &["identity", "keychain", "add", "a", "b"][..],
        &["identity", "keychain", "add", "--plain", "a"][..],
        &["identity", "keychain", "add", "keychain:x"][..],
        &["identity", "keychain", "remove"][..],
    ] {
        let (code, _, err) = call(bad, &env, "");
        assert_eq!(code, ExitCode::from(2), "{bad:?}");
        assert!(err.contains("Usage: envs identity keychain"), "{bad:?}");
    }
}

#[test]
fn add_deletes_an_existing_entry_before_it_writes() {
    let temp = Temp::new("replace");
    let (identity, path) = plain_file(&temp);
    let name = account(&identity.fingerprint());
    let memory = Memory::default();
    memory
        .0
        .borrow_mut()
        .entries
        .insert(name.clone(), b"FAKE-PLANTED".to_vec());
    let env = env_with(&memory);
    let add = ["identity", "keychain", "add", "--force-plain", &path];
    let (code, _, _) = call(&add, &env, "");
    assert_eq!(code, ExitCode::SUCCESS);
    assert_eq!(memory.0.borrow().log, ["check", "delete", "set", "get"]);
    let stored = memory.0.borrow().entries.get(&name).cloned();
    assert_eq!(stored.as_deref(), Some(encode_plain(&identity).as_slice()));

    memory.0.borrow_mut().refuse_delete = true;
    memory.0.borrow_mut().log.clear();
    let (code, out, err) = call(&add, &env, "");
    assert_eq!(code, ExitCode::FAILURE);
    assert_eq!(out, "");
    assert!(err.contains("delete refused (test)"), "{err}");
    assert_eq!(memory.0.borrow().log, ["check", "delete"]);
}

#[test]
fn adding_from_a_sealed_file_says_the_copy_needs_no_passphrase() {
    let temp = Temp::new("sealed");
    let identity = Identity::generate().unwrap();
    let passphrase = "a passphrase for the keychain test";
    let path = temp.0.join("id");
    let sealed = envs_crypto::identity_file::encode_sealed(&identity, passphrase).unwrap();
    save(&path, &sealed, false).unwrap();
    let memory = Memory::default();
    let path = path.to_string_lossy().into_owned();
    let (code, _, err) = call(
        &["identity", "keychain", "add", &path],
        &env_with(&memory),
        &format!("{passphrase}\n"),
    );
    assert_eq!(code, ExitCode::SUCCESS, "{err}");
    assert!(err.contains("opens without the passphrase"));
    assert!(!err.contains(passphrase));

    let temp = Temp::new("plain-note");
    let (_, plain) = plain_file(&temp);
    let add = ["identity", "keychain", "add", "--force-plain", &plain];
    let (_, _, err) = call(&add, &env_with(&Memory::default()), "");
    assert!(!err.contains("opens without the passphrase"));
}

#[test]
fn force_plain_with_a_keychain_entry_is_refused() {
    let memory = Memory::default();
    let env = env_with(&memory);
    let source = format!("keychain:{}", "a".repeat(52));
    let mut err = Vec::new();
    let got = crate::identity::unlock(&source, true, &env, &mut "".as_bytes(), &mut err);
    assert_eq!(got.unwrap_err(), ExitCode::from(2));
    let err = String::from_utf8(err).unwrap();
    assert!(err.contains("--force-plain applies to identity files"));
    assert_eq!(memory.0.borrow().calls, 0);
}

#[test]
fn a_bad_keychain_name_hints_at_a_file_path() {
    let (got, err) = unlock("keychain:x", &env_with(&Memory::default()));
    assert_eq!(got.unwrap_err(), ExitCode::from(2));
    assert!(err.contains("./keychain:"), "{err}");
}
