//! Writers of `version.put`, `version.state` and `alias.set` (sections 7.3, 7.4 and 10).

use std::collections::BTreeMap;

use envs_core::op::{Op, State, Uuid};
use envs_core::rules::{valid_alias_name, valid_secret_name, valid_time};
use envs_crypto::envelope;
use envs_crypto::identity::Identity;
use envs_crypto::kdf::sha256;
use envs_crypto::v5::{self, SetEpoch, Use};
use zeroize::Zeroizing;

use crate::error::StoreError;
use crate::file::Append;
use crate::ids;
use crate::keys::{Keys, Unlock};
use crate::payload::{self, Payload};
use crate::read::find;
use crate::session::{Need, Session};

/// What a new version holds besides its value.
#[derive(Debug, Clone, Default)]
pub struct PutOptions {
    pub labels: BTreeMap<String, String>,
    pub origin: Option<BTreeMap<String, String>>,
    pub expires_at: Option<String>,
}

const MAX_LABEL_TEXT: usize = 255;

impl Session {
    /// The live secret named `name` in `set`, found through the signer's keys.
    fn secret_id(
        &self,
        signer: &Identity,
        set: &str,
        name: &str,
    ) -> Result<(Uuid, Uuid), StoreError> {
        let keys = Keys::new(&self.state, Unlock::Identity(signer))?;
        let (set, secret) = find(&self.state, &keys, set, name)?;
        Ok((set.id, secret.id))
    }

    /// Seals and appends a new version. Returns its number.
    ///
    /// # Errors
    /// `Authority` unless an owner or a writer holding the set; `Input` for a bad name,
    /// label or time.
    pub fn version_put(
        &mut self,
        signer: &Identity,
        set: &str,
        name: &str,
        value: &[u8],
        options: &PutOptions,
    ) -> Result<u64, StoreError> {
        let set_id = self.set_id(set)?;
        self.require(signer, Need::WriteSet(set_id))?;
        if !valid_secret_name(name) {
            return Err(StoreError::Input("the secret name is invalid"));
        }
        let long = options
            .labels
            .iter()
            .any(|(k, v)| k.len() > MAX_LABEL_TEXT || v.len() > MAX_LABEL_TEXT);
        if long {
            return Err(StoreError::Input("a label is longer than 255 bytes"));
        }
        if options
            .expires_at
            .as_deref()
            .is_some_and(|t| !valid_time(t))
        {
            return Err(StoreError::Input("expires_at is not a valid time"));
        }
        let keys = Keys::new(&self.state, Unlock::Identity(signer))?;
        let epoch = self.state.sets[&set_id].epoch();
        let dek = keys.dek(&set_id, epoch)?;
        drop(keys);
        let at = SetEpoch {
            catalog_id: &self.state.catalog_id,
            set_id: &set_id,
            epoch,
        };
        let name_mac = v5::name_mac(&dek, at, name);
        let (secret_id, number) = match self.state.live_secret(&set_id, &name_mac) {
            Some(secret) => (
                secret.id,
                u64::try_from(secret.versions.len()).unwrap_or(u64::MAX) + 1,
            ),
            None => (ids::uuid_v7()?, 1),
        };
        let content = payload::encode(&Payload {
            name: name.to_owned(),
            value: Zeroizing::new(value.to_vec()),
            labels: options.labels.clone(),
            origin: options.origin.clone(),
        });
        let padded = v5::pad(&content)?;
        let key = v5::use_key(&dek, at, Use::Version);
        let sealed = envelope::seal(
            &key,
            epoch,
            &padded,
            &v5::version_context(at, &secret_id, number),
        )?;
        let payload_hash = sha256(&sealed);
        let op = Op::VersionPut {
            set_id,
            secret_id,
            name_mac,
            number,
            epoch: u64::from(epoch),
            payload_hash,
            payload_len: u64::try_from(sealed.len()).unwrap_or(u64::MAX),
            expires_at: options.expires_at.clone(),
        };
        let extra = Append {
            blobs: vec![(payload_hash, sealed.as_slice())],
            ..Append::default()
        };
        self.commit(signer, vec![op], &extra)?;
        Ok(number)
    }

    /// Changes a version's state. `destroyed` deletes its blob in the same transaction.
    ///
    /// # Errors
    /// `Authority` unless an owner or a writer holding the set; `Input` for an unknown
    /// version or a bad `destroy_at`.
    pub fn version_state(
        &mut self,
        signer: &Identity,
        set: &str,
        name: &str,
        number: u64,
        state: State,
        destroy_at: Option<&str>,
    ) -> Result<(), StoreError> {
        let set_id = self.set_id(set)?;
        self.require(signer, Need::WriteSet(set_id))?;
        let (_, secret_id) = self.secret_id(signer, set, name)?;
        let version = self.state.secrets[&secret_id]
            .version(number)
            .ok_or(StoreError::Input("no such version"))?;
        let mut extra = Append::default();
        if state == State::Destroyed {
            extra.delete_blobs.push(version.payload_hash);
        }
        let op = Op::VersionState {
            set_id,
            secret_id,
            number,
            state,
            destroy_at: destroy_at.map(str::to_owned),
        };
        self.commit(signer, vec![op], &extra)?;
        Ok(())
    }

    /// Replaces a secret's aliases, sealed under the set's current epoch.
    ///
    /// # Errors
    /// `Authority` unless an owner or a writer holding the set; `Input` for a bad alias.
    pub fn alias_set(
        &mut self,
        signer: &Identity,
        set: &str,
        name: &str,
        aliases: &BTreeMap<String, u64>,
    ) -> Result<(), StoreError> {
        let set_id = self.set_id(set)?;
        self.require(signer, Need::WriteSet(set_id))?;
        if aliases.keys().any(|k| !valid_alias_name(k)) {
            return Err(StoreError::Input("an alias name is invalid"));
        }
        let (_, secret_id) = self.secret_id(signer, set, name)?;
        let keys = Keys::new(&self.state, Unlock::Identity(signer))?;
        let epoch = self.state.sets[&set_id].epoch();
        let dek = keys.dek(&set_id, epoch)?;
        drop(keys);
        let at = SetEpoch {
            catalog_id: &self.state.catalog_id,
            set_id: &set_id,
            epoch,
        };
        let seq = self.state.head_seq() + 1;
        let padded = v5::pad(&payload::encode_aliases(aliases))?;
        let key = v5::use_key(&dek, at, Use::Aliases);
        let sealed_aliases = envelope::seal(
            &key,
            epoch,
            &padded,
            &v5::aliases_context(at, &secret_id, seq),
        )?;
        let op = Op::AliasSet {
            set_id,
            secret_id,
            sealed_aliases,
        };
        self.commit(signer, vec![op], &Append::default())?;
        Ok(())
    }
}
