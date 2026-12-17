//! Importing a version 4 catalog (envs 0.x), catalog-v5 section 12. The version 4 file is
//! untrusted input and is never written; the report carries names of sets, counts and
//! digests, never a value.

mod digest;
mod items;
mod plan;
mod source;
#[cfg(test)]
mod tests;
mod write;

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::path::Path;

use envs_core::op::{Hash, Uuid};
use envs_crypto::identity::Identity;
use envs_crypto::v4::Unlock as V4Unlock;
use envs_crypto::{CryptoError, Key32, hex};
use zeroize::Zeroizing;

pub use digest::{Digest, Digests};
pub use plan::{Confirm, Plan, Release, SetMapping, default_set_name};

use crate::error::StoreError;
use crate::keys::{Keys, Unlock};
use crate::platform;
use crate::replay;
use crate::replay::state::SecretRec;
use crate::session::Session;
use crate::trust::{TrustRecord, TrustStore};

/// Why an item was skipped. The import goes on without it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SkipReason {
    /// A column has the wrong type or length.
    Malformed,
    /// Its `source_id` names no source.
    UnknownSource,
    /// Its `revision_id` names no release.
    UnknownRelease,
    /// The envelope does not open with the data key and the item context.
    DoesNotOpen,
    /// The plaintext has no `=`.
    NoEquals,
    /// `key_hash` is not the version 4 name MAC of the name.
    KeyHashMismatch,
    /// The name is not a valid secret name.
    InvalidName,
    /// A second item with the same source, name and release.
    Duplicate,
}

impl SkipReason {
    #[must_use]
    pub fn describe(self) -> &'static str {
        match self {
            Self::Malformed => "a column has the wrong type or length",
            Self::UnknownSource => "its source_id names no source",
            Self::UnknownRelease => "its revision_id names no release",
            Self::DoesNotOpen => "it does not open",
            Self::NoEquals => "it is not NAME=value",
            Self::KeyHashMismatch => "its key_hash is not the name MAC of its name",
            Self::InvalidName => "its name is not a valid secret name",
            Self::Duplicate => "another item has the same source, name and release",
        }
    }
}

/// A skipped item, by the public columns of the version 4 file. Text from the file is
/// untrusted; escape it before display.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Skipped {
    /// The alias of its source, when the source exists.
    pub source: Option<String>,
    pub revision_id: Option<String>,
    /// Lowercase hex of `key_hash`, as stored.
    pub key_hash: Option<String>,
    pub reason: SkipReason,
}

#[derive(Debug)]
pub enum ImportError {
    Store(StoreError),
    Crypto(CryptoError),
    /// The version 4 file is refused: schema, rows or a missing column.
    Source(&'static str),
    /// `schema_meta.version` is outside 1 to 4.
    SchemaVersion(i64),
    /// No unretired wrap opened with the `ENVS_KEK` or recovery code given.
    Unlock,
    /// The recovery wraps tried carry scrypt parameters 0.x never wrote.
    ScryptParams,
    /// The user refused the plan.
    Refused,
    /// The confirmed plan or the options are not valid.
    Plan(&'static str),
    /// The written catalog does not read back as the version 4 side.
    Verify(&'static str),
    /// `error` stopped the write, and removing what it had written then failed too.
    Cleanup {
        error: Box<ImportError>,
        cleanup: StoreError,
    },
}

impl fmt::Display for ImportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Store(e) => write!(f, "{e}"),
            Self::Crypto(e) => write!(f, "{e}"),
            Self::Source(what) => write!(f, "the version 4 file is refused: {what}"),
            Self::SchemaVersion(v) => write!(
                f,
                "the version 4 file is at schema {v}; only schemas 1 to 4 are imported"
            ),
            Self::Unlock => {
                f.write_str("no version 4 key wrap opened: the ENVS_KEK or recovery code is wrong")
            }
            Self::ScryptParams => f.write_str(
                "the recovery wraps carry scrypt parameters envs 0.x never wrote; refused",
            ),
            Self::Refused => f.write_str("the import was not confirmed; nothing was written"),
            Self::Plan(what) => write!(f, "the import plan is refused: {what}"),
            Self::Verify(what) => write!(f, "the imported catalog failed its check: {what}"),
            Self::Cleanup { error, cleanup } => write!(
                f,
                "{error}; removing the partial catalog or its trust record also failed: {cleanup}"
            ),
        }
    }
}

impl std::error::Error for ImportError {}

impl From<StoreError> for ImportError {
    fn from(e: StoreError) -> Self {
        Self::Store(e)
    }
}

impl From<CryptoError> for ImportError {
    fn from(e: CryptoError) -> Self {
        Self::Crypto(e)
    }
}

impl From<std::io::Error> for ImportError {
    fn from(e: std::io::Error) -> Self {
        Self::Store(StoreError::Io(e))
    }
}

impl From<rusqlite::Error> for ImportError {
    fn from(e: rusqlite::Error) -> Self {
        Self::Store(StoreError::Sqlite(e))
    }
}

/// Where the version 5 catalog goes.
#[derive(Debug)]
pub enum Target<'a> {
    /// Everything is done in a private temporary directory and removed; nothing is written.
    DryRun,
    /// A new catalog at `path`, which must not exist, trusted in `trust`.
    Write { path: &'a Path, trust: TrustStore },
}

#[derive(Debug)]
pub struct ImportOptions<'a> {
    /// `ENVS_KEK` or a version 4 recovery code; opens the version 4 file only.
    pub unlock: V4Unlock<'a>,
    /// Becomes the genesis owner and root recipient, and signs every entry.
    pub identity: &'a Identity,
    /// The public identity label of the genesis entry.
    pub label: &'a str,
    /// How many fresh recovery codes to issue; at least one.
    pub recovery_codes: usize,
    pub target: Target<'a>,
}

/// Fresh version 5 recovery codes. Debug never shows them.
pub struct RecoveryCodes(pub Vec<Zeroizing<String>>);

impl fmt::Debug for RecoveryCodes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RecoveryCodes([{} redacted])", self.0.len())
    }
}

/// Per source: the set it became, and the digests computed on both sides.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetReport {
    pub alias: String,
    pub set_name: String,
    pub v4: Digests,
    pub v5: Digests,
}

#[derive(Debug)]
pub struct Report {
    pub dry_run: bool,
    pub file_sha256: [u8; 32],
    pub schema_version: u32,
    pub releases: usize,
    pub pointer: Option<String>,
    pub sets: Vec<SetReport>,
    pub collisions: Vec<(String, String)>,
    pub skipped: Vec<Skipped>,
    /// Empty for a dry run: those codes open nothing that is kept.
    pub recovery_codes: RecoveryCodes,
    /// The written catalog's genesis hash; `None` for a dry run.
    pub genesis_hash: Option<Hash>,
}

struct Prepared<'a> {
    sets: Vec<write::SetIn<'a>>,
    file_hex: String,
    pointer: Option<u64>,
}

/// The plan shown to the user: default set names, releases in the proposed order, and the
/// stored pointer when it names a release.
fn build_plan(
    src: &source::Source,
    sources: &[source::SourceRow],
    releases: &[source::ReleaseRow],
    stored_pointer: Option<&str>,
    opened: &items::Opened,
) -> Plan {
    let (names, collisions) = plan::set_names(sources);
    let pointer_index =
        stored_pointer.and_then(|id| releases.iter().position(|r| r.revision_id == id));
    let mut keys_at_pointer = vec![0usize; sources.len()];
    let mut items_of_source = vec![0usize; sources.len()];
    let mut items_of_release = vec![0usize; releases.len()];
    for ((si, _), versions) in opened {
        items_of_source[*si] += versions.len();
        if pointer_index.is_some_and(|p| versions.contains_key(&p)) {
            keys_at_pointer[*si] += 1;
        }
        for ri in versions.keys() {
            items_of_release[*ri] += 1;
        }
    }
    Plan {
        file_sha256: src.file_sha256,
        schema_version: src.schema_version,
        sets: sources
            .iter()
            .enumerate()
            .map(|(si, s)| SetMapping {
                source_id: s.source_id.clone(),
                alias: s.alias.clone(),
                set_name: names[si].clone(),
                keys_at_pointer: keys_at_pointer[si],
                items: items_of_source[si],
            })
            .collect(),
        collisions,
        releases: plan::proposed_order(releases)
            .into_iter()
            .map(|ri| Release {
                revision_id: releases[ri].revision_id.clone(),
                created_at: releases[ri].created_at.clone(),
                items: items_of_release[ri],
            })
            .collect(),
        pointer: pointer_index.map(|i| releases[i].revision_id.clone()),
        skipped: Vec::new(),
    }
}

type SecretsOfSet<'a> = BTreeMap<&'a str, Vec<(u64, &'a [u8])>>;

/// The version 4 side digests and what to write, in the confirmed order.
fn prepare<'a>(
    opened: &'a items::Opened,
    confirmed: &'a plan::Confirmed,
    file_sha256: &[u8; 32],
) -> (Vec<digest::Collector>, Prepared<'a>) {
    let count = confirmed.set_names.len();
    let mut v4_digests: Vec<digest::Collector> = std::iter::repeat_with(Default::default)
        .take(count)
        .collect();
    let mut by_set: Vec<SecretsOfSet<'a>> = vec![BTreeMap::new(); count];
    for ((si, name), versions) in opened {
        for (ri, value) in versions {
            let position = confirmed.position[*ri];
            v4_digests[*si].add(name, position, value, Some(*ri) == confirmed.pointer);
            by_set[*si]
                .entry(name.as_str())
                .or_default()
                .push((position, value.as_slice()));
        }
    }
    let sets = by_set
        .into_iter()
        .enumerate()
        .map(|(si, secrets)| write::SetIn {
            name: &confirmed.set_names[si],
            secrets: secrets
                .into_iter()
                .map(|(name, mut versions)| {
                    versions.sort_by_key(|(p, _)| *p);
                    write::SecretIn { name, versions }
                })
                .collect(),
        })
        .collect();
    let prepared = Prepared {
        sets,
        file_hex: hex::lower(file_sha256),
        pointer: confirmed.pointer.map(|ri| confirmed.position[ri]),
    };
    (v4_digests, prepared)
}

/// Imports the version 4 catalog at `source`: steps 1 to 7 of section 12. `confirm` sees
/// the plan before anything is written.
///
/// # Errors
/// `Source` or `SchemaVersion` for a refused file, `Unlock` or `ScryptParams` when no wrap
/// opens, `Refused` when the user declines, `Plan` for an invalid confirmed plan, `Verify`
/// when the written catalog does not read back as the version 4 side.
pub fn import_v4(
    source: &Path,
    options: ImportOptions<'_>,
    confirm: &mut dyn Confirm,
) -> Result<Report, ImportError> {
    if options.recovery_codes == 0 {
        return Err(ImportError::Plan(
            "at least one fresh recovery code is issued",
        ));
    }
    // Checked again by the exclusive create, which also covers a file made meanwhile.
    if let Target::Write { path, .. } = &options.target
        && std::fs::symlink_metadata(path).is_ok()
    {
        return Err(ImportError::Plan(
            "the version 5 catalog path already exists",
        ));
    }
    let src = source::open(source)?;
    let sources = src.sources()?;
    let releases = src.releases()?;
    let stored_pointer = src.pointer()?;
    let dek = items::unlock(&src.wraps()?, &options.unlock)?;
    let (opened, skipped) = items::open_all(&dek, &sources, &releases, src.items()?);
    drop(dek);

    let mut plan = build_plan(
        &src,
        &sources,
        &releases,
        stored_pointer.as_deref(),
        &opened,
    );
    plan.skipped = skipped;
    if !confirm.confirm(&mut plan) {
        return Err(ImportError::Refused);
    }
    let confirmed = plan::check(&plan, &sources, &releases)?;
    let (v4_digests, prepared) = prepare(&opened, &confirmed, &src.file_sha256);
    let v4_digests: Vec<Digests> = v4_digests
        .into_iter()
        .map(digest::Collector::finish)
        .collect();

    let dry_run = matches!(options.target, Target::DryRun);
    let (path, trust) = match options.target {
        Target::DryRun => (
            src.scratch.path("v5.db"),
            TrustStore::new(&src.scratch.path("trust"))?,
        ),
        Target::Write { path, trust } => (path.to_path_buf(), trust),
    };
    let writing = Writing {
        identity: options.identity,
        label: options.label,
        recovery_codes: options.recovery_codes,
        check_codes: !dry_run,
        prepared: &prepared,
        v4: &v4_digests,
    };
    let (v5_digests, codes, genesis) = write_and_verify(&path, trust, &writing)?;
    let sets = v4_digests
        .into_iter()
        .zip(v5_digests)
        .enumerate()
        .map(|(si, (v4, v5))| SetReport {
            alias: sources[si].alias.clone(),
            set_name: confirmed.set_names[si].clone(),
            v4,
            v5,
        })
        .collect::<Vec<_>>();
    Ok(Report {
        dry_run,
        file_sha256: src.file_sha256,
        schema_version: src.schema_version,
        releases: plan.releases.len(),
        pointer: plan.pointer,
        sets,
        collisions: plan.collisions,
        skipped: plan.skipped,
        recovery_codes: RecoveryCodes(if dry_run { Vec::new() } else { codes }),
        genesis_hash: (!dry_run).then_some(genesis),
    })
}

type Written = (Vec<Digests>, Vec<Zeroizing<String>>, Hash);

/// What the write needs besides the target.
struct Writing<'a> {
    identity: &'a Identity,
    label: &'a str,
    recovery_codes: usize,
    check_codes: bool,
    prepared: &'a Prepared<'a>,
    v4: &'a [Digests],
}

/// What a failed write leaves behind and how to take it away: the catalog file this import
/// created, and the trust record changes creating it made. Armed only after the create
/// succeeded, so a file someone else put at the path is never touched.
struct Rollback<'a> {
    path: &'a Path,
    /// `None` when the created file could not be identified; it is then left in place.
    file: Option<platform::FileId>,
    genesis_hash: Hash,
    before: Vec<TrustRecord>,
    trust: TrustStore,
}

impl Rollback<'_> {
    /// Keeps `error` and attaches any failure of the cleanup itself.
    fn undo(self, error: ImportError) -> ImportError {
        let removed = match self.file {
            Some(id) => {
                let still_ours = std::fs::symlink_metadata(self.path)
                    .is_ok_and(|meta| platform::FileId::of(&meta) == id);
                if still_ours {
                    std::fs::remove_file(self.path).map_err(StoreError::Io)
                } else {
                    Ok(())
                }
            }
            None => Err(StoreError::File(
                "the partial catalog could not be identified and was left in place",
            )),
        };
        let undone = self.trust.undo_create(&self.before, &self.genesis_hash);
        match removed.and(undone) {
            Ok(()) => error,
            Err(cleanup) => ImportError::Cleanup {
                error: Box::new(error),
                cleanup,
            },
        }
    }
}

/// Creates the catalog; on any later failure removes it and its trust record changes.
fn write_and_verify(
    path: &Path,
    trust: TrustStore,
    writing: &Writing<'_>,
) -> Result<Written, ImportError> {
    let before = trust.all()?;
    // A create that fails made nothing of ours: its error is returned as it is.
    let mut session = Session::create(path, writing.identity, writing.label, trust.clone())?;
    let identified = std::fs::symlink_metadata(path).map(|meta| platform::FileId::of(&meta));
    let rollback = Rollback {
        path,
        file: identified.as_ref().ok().copied(),
        genesis_hash: session.state.genesis_hash,
        before,
        trust,
    };
    let result = match identified {
        Ok(_) => fill_and_verify(&mut session, writing),
        Err(e) => Err(ImportError::from(e)),
    };
    // The catalog file must be closed before it can be removed on every system.
    drop(session);
    result.map_err(|e| rollback.undo(e))
}

/// Writes every set into the new catalog, replays it again from the file, digests every set
/// read back and compares them with the version 4 side.
fn fill_and_verify(session: &mut Session, writing: &Writing<'_>) -> Result<Written, ImportError> {
    let identity = writing.identity;
    let prepared = writing.prepared;
    let mut codes = Vec::with_capacity(writing.recovery_codes);
    for _ in 0..writing.recovery_codes {
        codes.push(session.recovery_add(identity)?);
    }
    let rk: Key32 = Keys::new(&session.state, Unlock::Identity(identity))
        .map_err(StoreError::Read)?
        .root()
        .cloned()
        .ok_or(StoreError::Authority("the signer has no root wrap"))?;
    let mut batch = write::Batch::new(session, identity);
    for set in &prepared.sets {
        write::import_set(&mut batch, &rk, set, &prepared.file_hex, prepared.pointer)?;
    }
    batch.flush()?;
    drop(rk);
    let rows = session.catalog().rows()?;
    let fresh = replay::replay(&session.state.catalog_id, &rows).map_err(StoreError::Replay)?;
    if fresh != session.state || fresh.sets.len() != prepared.sets.len() {
        return Err(ImportError::Verify(
            "the log replayed from the file differs from what was written",
        ));
    }
    // A dry run discards its codes, so the extra Argon2id calls would prove nothing kept.
    for code in codes.iter().filter(|_| writing.check_codes) {
        Keys::new(&fresh, Unlock::RecoveryCode(code))
            .ok()
            .and_then(|k| k.root().cloned())
            .ok_or(ImportError::Verify(
                "a fresh recovery code does not open the root",
            ))?;
    }
    let keys = Keys::new(&fresh, Unlock::Identity(identity)).map_err(StoreError::Read)?;
    let mut by_set: HashMap<Uuid, Vec<&SecretRec>> = HashMap::new();
    for secret in fresh.secrets.values() {
        by_set.entry(secret.set_id).or_default().push(secret);
    }
    let mut digests = Vec::with_capacity(prepared.sets.len());
    for (set, v4) in prepared.sets.iter().zip(writing.v4) {
        let set_id = fresh
            .set_by_name(set.name)
            .ok_or(ImportError::Verify(
                "a set is missing from the written catalog",
            ))?
            .id;
        let v5 = digest::v5_side(
            &fresh,
            session.catalog(),
            &keys,
            by_set.get(&set_id).map_or(&[][..], Vec::as_slice),
            &prepared.file_hex,
            prepared.pointer,
        )?;
        if v5 != *v4 {
            return Err(ImportError::Verify(
                "a set's digests differ between the version 4 and version 5 sides",
            ));
        }
        digests.push(v5);
    }
    Ok((digests, codes, fresh.genesis_hash))
}
