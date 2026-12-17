//! The replay state: everything a log replay produces, and nothing it did not check.

use std::collections::{BTreeMap, HashMap, HashSet};

use envs_core::op::{Hash, Key, Mac, PasswordWrap, RecipientWrap, Role, State, Uuid, Wrap};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityRec {
    pub fingerprint: String,
    pub x25519: Key,
    pub ed25519: Key,
    /// `None` once removed; a removed identity never gets another role.
    pub role: Option<Role>,
    pub label: String,
    pub added_by: String,
    pub added_seq: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootRec {
    pub epoch: u32,
    /// The root wraps at the current root epoch.
    pub wraps: Vec<Wrap>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetEpochRec {
    pub epoch: u32,
    /// The root epoch `dek_under_root` was sealed under.
    pub root_epoch: u32,
    pub dek_under_root: Vec<u8>,
    pub dek_commit: Mac,
    /// The previous epoch's DEK sealed under this epoch; `None` at epoch 1.
    pub prev_under_new: Option<Vec<u8>>,
    pub wraps: Vec<RecipientWrap>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetRec {
    pub id: Uuid,
    pub name: String,
    /// Index `e - 1` holds epoch `e`.
    pub epochs: Vec<SetEpochRec>,
}

impl SetRec {
    /// # Panics
    /// Never: a set is created with its first epoch.
    #[must_use]
    pub fn current(&self) -> &SetEpochRec {
        self.epochs.last().expect("a set has at least one epoch")
    }

    #[must_use]
    pub fn epoch(&self) -> u32 {
        self.current().epoch
    }

    #[must_use]
    pub fn at(&self, epoch: u32) -> Option<&SetEpochRec> {
        let index = usize::try_from(epoch.checked_sub(1)?).ok()?;
        self.epochs.get(index)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VersionRec {
    pub number: u64,
    pub epoch: u32,
    pub payload_hash: Hash,
    pub payload_len: u64,
    pub expires_at: Option<String>,
    pub state: State,
    pub destroy_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AliasRec {
    pub sealed: Vec<u8>,
    /// The sequence of the entry that carried it; part of its context.
    pub seq: u64,
    pub epoch: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretRec {
    pub id: Uuid,
    pub set_id: Uuid,
    pub name_mac: Mac,
    /// Index `n - 1` holds version `n`.
    pub versions: Vec<VersionRec>,
    pub aliases: Option<AliasRec>,
}

impl SecretRec {
    #[must_use]
    pub fn is_live(&self) -> bool {
        self.versions.iter().any(|v| v.state != State::Destroyed)
    }

    #[must_use]
    pub fn version(&self, number: u64) -> Option<&VersionRec> {
        let index = usize::try_from(number.checked_sub(1)?).ok()?;
        self.versions.get(index)
    }
}

/// The verified state at the end of a replay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogState {
    pub catalog_id: Uuid,
    pub genesis_hash: Hash,
    /// `entry_hash` of every entry; index `seq - 1`.
    pub hashes: Vec<Hash>,
    pub identities: BTreeMap<String, IdentityRec>,
    pub root: RootRec,
    pub sets: BTreeMap<Uuid, SetRec>,
    pub secrets: BTreeMap<Uuid, SecretRec>,
    pub(crate) used_keys: HashSet<Key>,
    pub(crate) wrap_ids: HashSet<Uuid>,
    pub(crate) salts: HashSet<[u8; 16]>,
    pub(crate) payload_hashes: HashSet<Hash>,
    /// Every passphrase wrap ever written; a writer tries a new passphrase against them.
    pub passphrase_wraps: Vec<PasswordWrap>,
    /// Live secrets by `(set_id, name_mac)`, so a lookup is not a scan of every secret.
    pub(crate) live_index: HashMap<(Uuid, Mac), Uuid>,
    pub(crate) set_names: HashMap<String, Uuid>,
}

impl CatalogState {
    #[must_use]
    pub fn head_seq(&self) -> u64 {
        u64::try_from(self.hashes.len()).unwrap_or(u64::MAX)
    }

    /// # Panics
    /// Never: a state exists only after the genesis entry.
    #[must_use]
    pub fn head_hash(&self) -> Hash {
        *self
            .hashes
            .last()
            .expect("a replayed log has a genesis entry")
    }

    #[must_use]
    pub fn hash_at(&self, seq: u64) -> Option<Hash> {
        let index = usize::try_from(seq.checked_sub(1)?).ok()?;
        self.hashes.get(index).copied()
    }

    #[must_use]
    pub fn role_of(&self, fingerprint: &str) -> Option<Role> {
        self.identities.get(fingerprint).and_then(|i| i.role)
    }

    /// Section 6: an owner holds every set; anyone else holds a set through a recipient wrap
    /// at its current epoch.
    #[must_use]
    pub fn holds(&self, fingerprint: &str, set_id: &Uuid) -> bool {
        if self.role_of(fingerprint) == Some(Role::Owner) {
            return true;
        }
        self.sets
            .get(set_id)
            .is_some_and(|set| set.current().wraps.iter().any(|w| w.holder == fingerprint))
    }

    #[must_use]
    pub fn set_by_name(&self, name: &str) -> Option<&SetRec> {
        self.set_names.get(name).and_then(|id| self.sets.get(id))
    }

    #[must_use]
    pub fn owner_count(&self) -> usize {
        self.identities
            .values()
            .filter(|i| i.role == Some(Role::Owner))
            .count()
    }

    /// The live secret of a set with this `name_mac`.
    #[must_use]
    pub fn live_secret(&self, set_id: &Uuid, name_mac: &Mac) -> Option<&SecretRec> {
        let id = self.live_index.get(&(*set_id, *name_mac))?;
        self.secrets
            .get(id)
            .filter(|s| s.set_id == *set_id && s.name_mac == *name_mac && s.is_live())
    }

    /// Hashes of every version's blob, for the missing and unreferenced blob reports.
    #[must_use]
    pub fn referenced_blobs(&self) -> HashSet<Hash> {
        self.payload_hashes.clone()
    }
}
