//! Shared catalog opening, non-secret local profile persistence, and set secret enumeration.

use std::collections::BTreeMap;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{BufRead, Read as _, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use envs_core::op::State;
use envs_core::rules::valid_time;
use envs_crypto::identity::Identity;
use envs_crypto::kdf::{hkdf32, hmac_sha256};
use envs_crypto::provider::IdentityKey;
use envs_crypto::v5::{self, SetEpoch};
use envs_crypto::{hex, random};
use envs_store::ids::now;
use envs_store::read::{aliases, find, open_version};
use envs_store::{Keys, PushLedger, ReadError, Session, StoreError, TrustStore, Unlock};
use zeroize::Zeroizing;

use crate::args::Env;
use crate::identity;
use crate::state::StateDir;

const DEFAULT_CATALOG_REL: &str = ".envs/catalog.sqlite";
const DEFAULT_SET: &str = "default";
const PROFILE_FILE: &str = "profile";
const MAX_PROFILE_BYTES: usize = 64 * 1024;

/// Common flags shared across catalog CLI subcommands.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct CommonOpts {
    pub catalog: Option<String>,
    pub identity: Option<String>,
    pub set: Option<String>,
    pub force_plain: bool,
}

/// Non-secret user defaults saved at `$ENVS_STATE_DIR/profile`.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Profile {
    pub identity: Option<String>,
    pub catalog: Option<String>,
    pub set: Option<String>,
}

/// Consumes `--catalog`, `--identity`, `--set`, or `--force-plain` when matched.
///
/// # Errors
/// Returns a usage message when a flag requires an argument that is missing.
pub fn consume_common_flag(
    flag: &str,
    args: &mut impl Iterator<Item = String>,
    opts: &mut CommonOpts,
) -> Result<bool, String> {
    match flag {
        "--catalog" => {
            let val = args.next().ok_or("--catalog needs a file path")?;
            if val.is_empty() {
                return Err("--catalog path must not be empty".to_owned());
            }
            opts.catalog = Some(val);
            Ok(true)
        }
        "--identity" => {
            let val = args.next().ok_or("--identity needs a source")?;
            if val.is_empty() {
                return Err("--identity source must not be empty".to_owned());
            }
            opts.identity = Some(val);
            Ok(true)
        }
        "--set" => {
            let val = args.next().ok_or("--set needs a set name")?;
            if val.is_empty() {
                return Err("--set name must not be empty".to_owned());
            }
            opts.set = Some(val);
            Ok(true)
        }
        "--force-plain" => {
            opts.force_plain = true;
            Ok(true)
        }
        _ => Ok(false),
    }
}

/// Resolves the validated local state directory path from [`Env`].
pub fn state_dir_path<'e>(env: &'e Env, err: &mut impl Write) -> Result<&'e Path, ExitCode> {
    match &env.state_dir {
        StateDir::Found(dir) => Ok(dir),
        StateDir::Relative => {
            let _ = writeln!(err, "envs: ENVS_STATE_DIR must be an absolute path");
            Err(ExitCode::from(2))
        }
        StateDir::Unset => {
            let _ = writeln!(err, "envs: no local state directory; set ENVS_STATE_DIR");
            Err(ExitCode::FAILURE)
        }
    }
}

/// Loads `$ENVS_STATE_DIR/profile` safely when present.
///
/// # Errors
/// Returns a diagnostic message if the profile is a symlink, open to others, or malformed.
pub fn load_profile(state_dir: &Path) -> Result<Profile, String> {
    match fs::symlink_metadata(state_dir) {
        Ok(dir_meta) => {
            if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
                return Err("state directory must be a real directory".to_owned());
            }
            if open_to_others(&dir_meta) {
                return Err("state directory must not be open to group or other".to_owned());
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Profile::default()),
        Err(e) => return Err(format!("cannot stat state dir: {e}")),
    }
    let canon_dir =
        fs::canonicalize(state_dir).map_err(|e| format!("cannot resolve state dir: {e}"))?;
    let path = canon_dir.join(PROFILE_FILE);
    let lmeta = match fs::symlink_metadata(&path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Profile::default()),
        Err(e) => return Err(format!("cannot stat profile: {e}")),
    };
    if lmeta.file_type().is_symlink() || !lmeta.is_file() {
        return Err("profile path must be a regular file, not a symlink".to_owned());
    }
    if open_to_others(&lmeta) {
        return Err("profile file must not be accessible to group or other".to_owned());
    }
    let file = File::open(&path).map_err(|e| format!("cannot open profile: {e}"))?;
    let fmeta = file
        .metadata()
        .map_err(|e| format!("cannot stat opened profile: {e}"))?;
    if !same_regular_file(&lmeta, &fmeta) {
        return Err("profile file changed while opening".to_owned());
    }
    let post = fs::symlink_metadata(&path).map_err(|e| format!("cannot verify profile: {e}"))?;
    if post.file_type().is_symlink() || !same_regular_file(&post, &fmeta) {
        return Err("profile file was replaced with a symlink or another file".to_owned());
    }
    let mut buf = Vec::new();
    file.take(u64::try_from(MAX_PROFILE_BYTES).unwrap_or(u64::MAX) + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read profile: {e}"))?;
    if buf.len() > MAX_PROFILE_BYTES {
        return Err("profile file exceeds size limit".to_owned());
    }
    let text = String::from_utf8(buf).map_err(|_| "profile is not valid UTF-8".to_owned())?;
    parse_profile(&text)
}

fn parse_profile(text: &str) -> Result<Profile, String> {
    let mut profile = Profile::default();
    for line in text.split('\n') {
        let stripped = line.strip_suffix('\r').unwrap_or(line);
        if stripped.is_empty() {
            continue;
        }
        let Some((key, val)) = stripped.split_once('=') else {
            return Err("malformed line in profile".to_owned());
        };
        if key.is_empty() || key.chars().any(char::is_control) {
            return Err("invalid key in profile".to_owned());
        }
        if val.is_empty() || val.chars().any(char::is_control) {
            return Err(format!("invalid `{}` value in profile", key.escape_debug()));
        }
        let slot = match key {
            "identity" => &mut profile.identity,
            "catalog" => &mut profile.catalog,
            "set" => &mut profile.set,
            _ => return Err(format!("unknown key `{}` in profile", key.escape_debug())),
        };
        if slot.is_some() {
            return Err(format!("duplicate `{}` key in profile", key.escape_debug()));
        }
        *slot = Some(val.to_owned());
    }
    Ok(profile)
}

/// Atomically persists non-secret pointers into `$ENVS_STATE_DIR/profile` (`0600` on Unix).
///
/// # Errors
/// Returns a diagnostic message on invalid characters, unsafe directory modes, or I/O errors.
pub fn save_profile(state_dir: &Path, profile: &Profile) -> Result<PathBuf, String> {
    for (k, v) in [
        ("identity", profile.identity.as_deref()),
        ("catalog", profile.catalog.as_deref()),
        ("set", profile.set.as_deref()),
    ] {
        if let Some(s) = v
            && (s.is_empty() || s.chars().any(char::is_control))
        {
            return Err(format!("invalid `{k}` pointer for profile"));
        }
    }

    if fs::symlink_metadata(state_dir).is_err() {
        let mut db = DirBuilder::new();
        db.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            db.mode(0o700);
        }
        db.create(state_dir)
            .map_err(|e| format!("cannot create state directory: {e}"))?;
    }
    let dir_meta =
        fs::symlink_metadata(state_dir).map_err(|e| format!("cannot stat state dir: {e}"))?;
    if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
        return Err("state directory must be a real directory".to_owned());
    }
    if open_to_others(&dir_meta) {
        return Err("state directory must not be open to group or other".to_owned());
    }
    let canon_dir =
        fs::canonicalize(state_dir).map_err(|e| format!("cannot resolve state dir: {e}"))?;

    let mut content = String::new();
    if let Some(id) = &profile.identity {
        content.push_str("identity=");
        content.push_str(id);
        content.push('\n');
    }
    if let Some(cat) = &profile.catalog {
        content.push_str("catalog=");
        content.push_str(cat);
        content.push('\n');
    }
    if let Some(set) = &profile.set {
        content.push_str("set=");
        content.push_str(set);
        content.push('\n');
    }

    write_private_profile(&canon_dir, content.as_bytes())
}

fn write_private_profile(canon_dir: &Path, bytes: &[u8]) -> Result<PathBuf, String> {
    let nonce: [u8; 8] = random::bytes().map_err(|e| format!("cannot generate temp name: {e}"))?;
    let tmp_path = canon_dir.join(format!(".profile.tmp-{}", hex::lower(&nonce)));
    let dest = canon_dir.join(PROFILE_FILE);

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(&tmp_path)
        .map_err(|e| format!("cannot create profile temp file: {e}"))?;
    if let Err(e) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("cannot write profile: {e}"));
    }
    drop(file);

    match fs::symlink_metadata(&dest) {
        Ok(m) if m.file_type().is_symlink() || !m.is_file() => {
            let _ = fs::remove_file(&tmp_path);
            return Err("refusing to overwrite symlinked or non-regular profile".to_owned());
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("cannot inspect profile destination: {e}"));
        }
    }

    fs::rename(&tmp_path, &dest).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        format!("cannot replace profile: {e}")
    })?;
    #[cfg(unix)]
    if let Ok(dir) = File::open(canon_dir) {
        let _ = dir.sync_all();
    }
    Ok(dest)
}

/// Removes `$ENVS_STATE_DIR/profile` when present. Returns `true` if a file was removed.
///
/// # Errors
/// Returns a diagnostic message if the path is a symlink, directory, or cannot be removed.
pub fn remove_profile(state_dir: &Path) -> Result<bool, String> {
    let dir_meta = match fs::symlink_metadata(state_dir) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(format!("cannot stat state dir: {e}")),
    };
    if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() || open_to_others(&dir_meta) {
        return Err("state directory is not private or not a real directory".to_owned());
    }
    let path = state_dir.join(PROFILE_FILE);
    match fs::symlink_metadata(&path) {
        Ok(m) if m.file_type().is_symlink() || !m.is_file() => {
            Err("profile path is a symlink or non-regular file".to_owned())
        }
        Ok(_) => fs::remove_file(&path)
            .map(|()| true)
            .map_err(|e| format!("cannot remove profile: {e}")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!("cannot stat profile: {e}")),
    }
}

/// Reads `$ENVS_STATE_DIR/profile`, falling back cleanly when `ENVS_STATE_DIR` is unavailable.
pub fn load_optional_profile(env: &Env, err: &mut impl Write) -> Result<Profile, ExitCode> {
    let StateDir::Found(dir) = &env.state_dir else {
        return Ok(Profile::default());
    };
    load_profile(dir).map_err(|e| {
        let _ = writeln!(err, "envs: {e}");
        ExitCode::FAILURE
    })
}

/// `--catalog` > `ENVS_CATALOG` > `profile.catalog` > `.envs/catalog.sqlite`.
#[must_use]
pub fn resolve_catalog_path(flag: Option<&str>, env: &Env, profile: &Profile) -> PathBuf {
    if let Some(p) = flag.filter(|s| !s.is_empty()) {
        return PathBuf::from(p);
    }
    if let Some(p) = env.catalog.as_deref().filter(|s| !s.is_empty()) {
        return PathBuf::from(p);
    }
    if let Some(p) = profile.catalog.as_deref().filter(|s| !s.is_empty()) {
        return PathBuf::from(p);
    }
    PathBuf::from(DEFAULT_CATALOG_REL)
}

/// `--set` > `profile.set` > `"default"`.
#[must_use]
pub fn resolve_set_name(flag: Option<&str>, profile: &Profile) -> String {
    if let Some(s) = flag.filter(|s| !s.is_empty()) {
        return s.to_owned();
    }
    if let Some(s) = profile.set.as_deref().filter(|s| !s.is_empty()) {
        return s.to_owned();
    }
    DEFAULT_SET.to_owned()
}

/// `--identity` > `ENVS_IDENTITY` > `profile.identity`.
#[must_use]
pub fn resolve_identity_source(flag: Option<&str>, env: &Env, profile: &Profile) -> Option<String> {
    flag.filter(|s| !s.is_empty())
        .or_else(|| env.identity.as_deref().filter(|s| !s.is_empty()))
        .or_else(|| profile.identity.as_deref().filter(|s| !s.is_empty()))
        .map(str::to_owned)
}

/// Opens `$ENVS_STATE_DIR/trust`.
pub fn open_trust_store(env: &Env, err: &mut impl Write) -> Result<TrustStore, ExitCode> {
    let state = state_dir_path(env, err)?;
    TrustStore::new(&state.join("trust")).map_err(|e| {
        let _ = writeln!(err, "envs: {e}");
        ExitCode::FAILURE
    })
}

/// Opens `$ENVS_STATE_DIR/push-ledger.sqlite`.
pub fn open_push_ledger(env: &Env, err: &mut impl Write) -> Result<PushLedger, ExitCode> {
    let state = state_dir_path(env, err)?;
    PushLedger::open(&state.join("push-ledger.sqlite")).map_err(|e| report_store_error(err, &e))
}

/// Loads existing aliases for `name` inside `set_name`, returning an empty map when absent.
pub fn load_secret_aliases(
    session: &Session,
    id: &Identity,
    set_name: &str,
    name: &str,
    err: &mut impl Write,
) -> Result<BTreeMap<String, u64>, ExitCode> {
    match session.keys(Unlock::Identity(id)) {
        Ok(access) => match find(session.state(), &access, set_name, name) {
            Ok((_, sec)) => {
                aliases(session.state(), &access, sec).map_err(|e| report_read_error(err, &e))
            }
            Err(ReadError::NoSuchSecret) => Ok(BTreeMap::new()),
            Err(e) => Err(report_read_error(err, &e)),
        },
        Err(e) => Err(report_read_error(err, &e)),
    }
}

/// Opens and verifies an existing v5 catalog using the trust store.
pub fn open_session(path: &Path, env: &Env, err: &mut impl Write) -> Result<Session, ExitCode> {
    let trust = open_trust_store(env, err)?;
    Session::open(path, trust, None).map_err(|e| report_store_error(err, &e))
}

/// Unlocks the identity resolved from flag / `ENVS_IDENTITY` / saved profile.
pub fn unlock_resolved_identity(
    opts: &CommonOpts,
    env: &Env,
    profile: &Profile,
    input: &mut impl BufRead,
    err: &mut impl Write,
) -> Result<IdentityKey, ExitCode> {
    let Some(source) = resolve_identity_source(opts.identity.as_deref(), env, profile) else {
        let _ = writeln!(
            err,
            "envs: no identity configured; pass --identity <file|keychain:...> or run envs login"
        );
        return Err(ExitCode::from(2));
    };
    identity::unlock(&source, opts.force_plain, env, input, err)
}

/// One resolved active secret from a set: `(name, version_number, zeroized_value)`.
pub type ResolvedSecret = (String, u64, Zeroizing<Vec<u8>>);

/// One resolved active secret with its keyed push-ledger digest:
/// `(name, version_number, zeroized_value, keyed_digest)`.
pub type ResolvedSecretWithDigest = (String, u64, Zeroizing<Vec<u8>>, String);

/// Enumerates all enabled, non-expired `current` secrets in `set_name`, verifying `name_mac`.
///
/// # Errors
/// Returns [`ReadError`] if the set is missing, keys lack access, or decryption/MAC check fails.
pub fn resolve_set_secrets(
    session: &Session,
    keys: &Keys<'_>,
    set_name: &str,
    at_time: &str,
) -> Result<Vec<ResolvedSecret>, ReadError> {
    let with_digests = resolve_set_secrets_with_digests(session, keys, set_name, at_time)?;
    Ok(with_digests
        .into_iter()
        .map(|(name, ver, val, _)| (name, ver, val))
        .collect())
}

/// Enumerates active `current` secrets with immutable per-version keyed digests for `PushLedger`.
///
/// # Errors
/// Returns [`ReadError`] if the set is missing, keys lack access, or decryption/MAC check fails.
pub fn resolve_set_secrets_with_digests(
    session: &Session,
    keys: &Keys<'_>,
    set_name: &str,
    at_time: &str,
) -> Result<Vec<ResolvedSecretWithDigest>, ReadError> {
    if !valid_time(at_time) {
        return Err(ReadError::Clock);
    }
    let state = session.state();
    let set = state.set_by_name(set_name).ok_or(ReadError::NoSuchSet)?;
    let dek = keys.dek(&set.id, set.epoch())?;
    let at = SetEpoch {
        catalog_id: &state.catalog_id,
        set_id: &set.id,
        epoch: set.epoch(),
    };
    let mut entries = Vec::new();
    for secret in state.secrets.values() {
        if secret.set_id != set.id || !secret.is_live() {
            continue;
        }
        let secret_aliases = aliases(state, keys, secret)?;
        let Some(&number) = secret_aliases.get("current") else {
            continue;
        };
        let Some(ver) = secret.version(number) else {
            return Err(ReadError::NoSuchVersion);
        };
        if ver.state != State::Enabled {
            continue;
        }
        if ver.expires_at.as_deref().is_some_and(|t| t <= at_time) {
            continue;
        }
        let payload = open_version(state, session.catalog(), keys, secret, number)?;
        if v5::name_mac(&dek, at, &payload.name) != secret.name_mac {
            return Err(ReadError::NameMismatch);
        }
        let ver_dek = keys.dek(&set.id, ver.epoch)?;
        let digest = keyed_version_digest(
            ver_dek.expose(),
            &state.catalog_id,
            &set.id,
            number,
            &payload.name,
            &payload.value,
        );
        entries.push((payload.name, number, payload.value, digest));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(entries)
}

fn keyed_version_digest(
    ver_dek: &[u8],
    catalog_id: &[u8; 16],
    set_id: &[u8; 16],
    version: u64,
    name: &str,
    value: &[u8],
) -> String {
    let mac_key = hkdf32(ver_dek, b"envs:push-ledger-keyed-digest:v1");
    let mut mac_input = Zeroizing::new(Vec::with_capacity(
        16 + 16 + 8 + 8 + name.len() + 8 + value.len(),
    ));
    mac_input.extend_from_slice(catalog_id);
    mac_input.extend_from_slice(set_id);
    mac_input.extend_from_slice(&version.to_be_bytes());
    let name_len = u64::try_from(name.len()).unwrap_or(u64::MAX);
    mac_input.extend_from_slice(&name_len.to_be_bytes());
    mac_input.extend_from_slice(name.as_bytes());
    let val_len = u64::try_from(value.len()).unwrap_or(u64::MAX);
    mac_input.extend_from_slice(&val_len.to_be_bytes());
    mac_input.extend_from_slice(value);
    let mac = hmac_sha256(mac_key.expose(), &mac_input);
    format!("hmac-sha256:{}", hex::lower(&mac))
}

/// Prints a typed read error without ever leaking secret bytes.
pub fn report_read_error(err: &mut impl Write, e: &ReadError) -> ExitCode {
    let _ = writeln!(err, "envs: {e}");
    ExitCode::FAILURE
}

/// Prints a typed store error without ever leaking secret bytes.
pub fn report_store_error(err: &mut impl Write, e: &StoreError) -> ExitCode {
    let _ = writeln!(err, "envs: {e}");
    match e {
        StoreError::Input(_) => ExitCode::from(2),
        _ => ExitCode::FAILURE,
    }
}

/// Computes `now()` string cleanly from `envs-store`.
#[must_use]
pub fn current_timestamp() -> String {
    now()
}

pub(crate) fn open_to_others(meta: &fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o077 != 0
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        false
    }
}

pub(crate) fn same_regular_file(expected: &fs::Metadata, opened: &fs::Metadata) -> bool {
    if !opened.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        expected.dev() == opened.dev() && expected.ino() == opened.ino()
    }
    #[cfg(not(unix))]
    {
        expected.len() == opened.len() && expected.modified().ok() == opened.modified().ok()
    }
}
