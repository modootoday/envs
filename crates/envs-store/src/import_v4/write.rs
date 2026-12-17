//! Writing the imported catalog: genesis by the importing identity, fresh recovery codes, then
//! per source one set, a version per item in confirmed release order, `disabled` for every
//! release but the pointer, and a `current` alias at the pointer release.

use std::collections::BTreeMap;

use envs_core::op::{Hash, Op, State, Uuid};
use envs_crypto::identity::Identity;
use envs_crypto::kdf::sha256;
use envs_crypto::v5::{self, SetEpoch, Use};
use envs_crypto::{Key32, envelope};
use zeroize::Zeroizing;

use super::ImportError;
use crate::error::StoreError;
use crate::file::Append;
use crate::ids;
use crate::keys::{Keys, Unlock};
use crate::payload::{self, Payload};
use crate::session::Session;
use crate::write::new_dek;

/// Operations per entry, so that no entry nears the 64 MiB value limit.
const OPS_PER_ENTRY: usize = 512;

/// One secret to import: its name and `(release position, value)` oldest first.
#[derive(Debug)]
pub(crate) struct SecretIn<'a> {
    pub name: &'a str,
    pub versions: Vec<(u64, &'a [u8])>,
}

/// One set to import.
#[derive(Debug)]
pub(crate) struct SetIn<'a> {
    pub name: &'a str,
    pub secrets: Vec<SecretIn<'a>>,
}

/// Appends `ops` with their blobs in entries of at most `OPS_PER_ENTRY` operations.
struct Batch<'s> {
    session: &'s mut Session,
    signer: &'s Identity,
    ops: Vec<Op>,
    blobs: Vec<(Hash, Vec<u8>)>,
}

impl Batch<'_> {
    fn push(&mut self, op: Op, blob: Option<(Hash, Vec<u8>)>) -> Result<(), StoreError> {
        self.ops.push(op);
        self.blobs.extend(blob);
        if self.ops.len() >= OPS_PER_ENTRY {
            self.flush()?;
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<(), StoreError> {
        if self.ops.is_empty() {
            return Ok(());
        }
        let ops = std::mem::take(&mut self.ops);
        let blobs = std::mem::take(&mut self.blobs);
        let extra = Append {
            blobs: blobs.iter().map(|(h, b)| (*h, b.as_slice())).collect(),
            ..Append::default()
        };
        self.session.commit(self.signer, ops, &extra)?;
        Ok(())
    }

    fn next_seq(&self) -> u64 {
        self.session.state.head_seq() + 1
    }
}

fn origin(file_sha256: &str, release: u64) -> BTreeMap<String, String> {
    BTreeMap::from([
        ("import".to_owned(), "v4".to_owned()),
        ("file_sha256".to_owned(), file_sha256.to_owned()),
        ("release".to_owned(), release.to_string()),
    ])
}

/// The payload envelope of version `number` at epoch 1 (section 7.3).
fn seal_version(
    key: &Key32,
    at: SetEpoch<'_>,
    secret_id: &Uuid,
    number: u64,
    payload: &Payload,
) -> Result<Vec<u8>, ImportError> {
    let padded = v5::pad(&payload::encode(payload))?;
    Ok(envelope::seal(
        key,
        at.epoch,
        &padded,
        &v5::version_context(at, secret_id, number),
    )?)
}

/// Writes one set: `set.create`, then every `version.put`, then the states, then the aliases.
pub(crate) fn import_set(
    session: &mut Session,
    signer: &Identity,
    set: &SetIn<'_>,
    file_sha256: &str,
    pointer: Option<u64>,
) -> Result<(), ImportError> {
    let catalog_id = session.state.catalog_id;
    let root_epoch = session.state.root.epoch;
    let rk: Key32 = Keys::new(&session.state, Unlock::Identity(signer))
        .map_err(StoreError::Read)?
        .root()
        .cloned()
        .ok_or(StoreError::Authority("the signer has no root wrap"))?;
    let set_id: Uuid = ids::uuid_v7()?;
    let at = SetEpoch {
        catalog_id: &catalog_id,
        set_id: &set_id,
        epoch: 1,
    };
    let (dek, dek_under_root, dek_commit) = new_dek(at, &rk, root_epoch)?;
    drop(rk);
    let mut batch = Batch {
        session,
        signer,
        ops: Vec::new(),
        blobs: Vec::new(),
    };
    batch.push(
        Op::SetCreate {
            set_id,
            name: set.name.to_owned(),
            dek_under_root,
            dek_commit,
            wraps: Vec::new(),
        },
        None,
    )?;
    let version_key = v5::use_key(&dek, at, Use::Version);
    let mut states = Vec::new();
    let mut currents = Vec::new();
    for secret in &set.secrets {
        let secret_id: Uuid = ids::uuid_v7()?;
        let name_mac = v5::name_mac(&dek, at, secret.name);
        for (i, (release, value)) in secret.versions.iter().enumerate() {
            let number = u64::try_from(i).unwrap_or(u64::MAX - 1) + 1;
            let payload = Payload {
                name: secret.name.to_owned(),
                value: Zeroizing::new(value.to_vec()),
                labels: BTreeMap::new(),
                origin: Some(origin(file_sha256, *release)),
            };
            let sealed = seal_version(&version_key, at, &secret_id, number, &payload)?;
            let payload_hash = sha256(&sealed);
            let op = Op::VersionPut {
                set_id,
                secret_id,
                name_mac,
                number,
                epoch: 1,
                payload_hash,
                payload_len: u64::try_from(sealed.len()).unwrap_or(u64::MAX),
                expires_at: None,
            };
            batch.push(op, Some((payload_hash, sealed)))?;
            if Some(*release) == pointer {
                currents.push((secret_id, number));
            } else {
                states.push(Op::VersionState {
                    set_id,
                    secret_id,
                    number,
                    state: State::Disabled,
                    destroy_at: None,
                });
            }
        }
    }
    batch.flush()?;
    for op in states {
        batch.push(op, None)?;
    }
    batch.flush()?;
    let alias_key = v5::use_key(&dek, at, Use::Aliases);
    for (secret_id, number) in currents {
        if batch.ops.len() + 1 >= OPS_PER_ENTRY {
            batch.flush()?;
        }
        let aliases = BTreeMap::from([("current".to_owned(), number)]);
        let padded = v5::pad(&payload::encode_aliases(&aliases))?;
        let context = v5::aliases_context(at, &secret_id, batch.next_seq());
        let sealed_aliases = envelope::seal(&alias_key, 1, &padded, &context)?;
        batch.ops.push(Op::AliasSet {
            set_id,
            secret_id,
            sealed_aliases,
        });
    }
    batch.flush()?;
    Ok(())
}
