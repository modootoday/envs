//! Unlocking the root key and set DEKs (sections 7.1 and 7.2). Every failure here is a read
//! failure: it never touches log validity.

use envs_core::op::{PasswordKind, Uuid, Wrap};
use envs_crypto::identity::Identity;
use envs_crypto::recovery::{self, Method};
use envs_crypto::v5::{self, SetEpoch, Use};
use envs_crypto::{Key32, envelope, hpke_wrap};

use crate::error::ReadError;
use crate::replay::state::SetRec;
use crate::replay::{CatalogState, root_target, set_target};

/// How a reader or writer proves access.
#[derive(Clone, Copy)]
pub enum Unlock<'a> {
    Identity(&'a Identity),
    RecoveryCode(&'a str),
    Passphrase(&'a str),
}

impl std::fmt::Debug for Unlock<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Identity(id) => f.debug_tuple("Identity").field(id).finish(),
            Self::RecoveryCode(_) => f.write_str("RecoveryCode(<redacted>)"),
            Self::Passphrase(_) => f.write_str("Passphrase(<redacted>)"),
        }
    }
}

/// Keys reached from one unlock method against one verified state.
#[derive(Debug)]
pub struct Keys<'s> {
    state: &'s CatalogState,
    identity: Option<(String, Key32)>,
    root: Option<Key32>,
}

fn password_root(state: &CatalogState, kind: PasswordKind, input: &[u8]) -> Option<Key32> {
    let method = match kind {
        PasswordKind::Recovery => Method::Recovery,
        PasswordKind::Passphrase => Method::Passphrase,
    };
    state.root.wraps.iter().find_map(|wrap| {
        let Wrap::Password(w) = wrap else {
            return None;
        };
        if w.kind != kind {
            return None;
        }
        let cost = crate::replay::password_cost(w).ok()?;
        let context = recovery::wrap_context(
            &state.catalog_id,
            &w.target,
            &w.wrap_id,
            method,
            &w.salt,
            cost,
        );
        recovery::open(input, &w.salt, cost, &w.wrapped, &context).ok()
    })
}

impl<'s> Keys<'s> {
    /// Opens the root key when the method reaches it. A recovery code or passphrase that
    /// opens no wrap is `NoAccess`.
    ///
    /// # Errors
    /// `NoAccess` when a password opens nothing; an identity with no root wrap is not an error.
    pub fn new(state: &'s CatalogState, unlock: Unlock<'_>) -> Result<Self, ReadError> {
        match unlock {
            Unlock::Identity(id) => {
                let fp = id.fingerprint();
                let root = state.root.wraps.iter().find_map(|wrap| match wrap {
                    Wrap::Recipient(w) if w.holder == fp => {
                        let info = v5::wrap_recipient_info(
                            &state.catalog_id,
                            &root_target(state.root.epoch),
                            &w.wrap_id,
                            &fp,
                        );
                        hpke_wrap::open(id.x25519_secret(), &info, &w.wrapped).ok()
                    }
                    _ => None,
                });
                Ok(Self {
                    state,
                    identity: Some((fp, id.x25519_secret().clone())),
                    root,
                })
            }
            Unlock::RecoveryCode(code) => {
                let input = recovery::normalise(code).map_err(|_| ReadError::NoAccess)?;
                let root = password_root(state, PasswordKind::Recovery, &input)
                    .ok_or(ReadError::NoAccess)?;
                Ok(Self {
                    state,
                    identity: None,
                    root: Some(root),
                })
            }
            Unlock::Passphrase(text) => {
                let input = recovery::passphrase_input(text);
                let root = password_root(state, PasswordKind::Passphrase, &input)
                    .ok_or(ReadError::NoAccess)?;
                Ok(Self {
                    state,
                    identity: None,
                    root: Some(root),
                })
            }
        }
    }

    #[must_use]
    pub fn root(&self) -> Option<&Key32> {
        self.root.as_ref()
    }

    fn check_commit(&self, set: &SetRec, epoch: u32, dek: &Key32) -> Result<(), ReadError> {
        let rec = set.at(epoch).ok_or(ReadError::NoAccess)?;
        let at = SetEpoch {
            catalog_id: &self.state.catalog_id,
            set_id: &set.id,
            epoch,
        };
        if v5::dek_commit(dek, at) == rec.dek_commit {
            Ok(())
        } else {
            Err(ReadError::DekCommit)
        }
    }

    /// The current DEK through the identity's set wrap, if it has one.
    fn wrapped_dek(&self, set: &SetRec) -> Option<Result<Key32, ReadError>> {
        let (fp, secret) = self.identity.as_ref()?;
        let rec = set.current();
        let w = rec.wraps.iter().find(|w| w.holder == *fp)?;
        let info = v5::wrap_recipient_info(
            &self.state.catalog_id,
            &set_target(&set.id, rec.epoch),
            &w.wrap_id,
            fp,
        );
        Some(
            hpke_wrap::open(secret, &info, &w.wrapped)
                .map_err(|_| ReadError::Envelope)
                .and_then(|dek| self.check_commit(set, rec.epoch, &dek).map(|()| dek)),
        )
    }

    /// A set wrap that does not open falls back to the root path before giving up, so one
    /// bad wrap written by an owner does not lock another owner out of the set.
    fn current_dek(&self, set: &SetRec) -> Result<Key32, ReadError> {
        let wrapped = match self.wrapped_dek(set) {
            Some(Ok(dek)) => return Ok(dek),
            Some(Err(e)) => Some(e),
            None => None,
        };
        match (&self.root, wrapped) {
            (Some(_), _) => self.root_dek(set),
            (None, Some(e)) => Err(e),
            (None, None) => Err(ReadError::NoAccess),
        }
    }

    fn root_dek(&self, set: &SetRec) -> Result<Key32, ReadError> {
        let rec = set.current();
        let at = SetEpoch {
            catalog_id: &self.state.catalog_id,
            set_id: &set.id,
            epoch: rec.epoch,
        };
        let root = self.root.as_ref().ok_or(ReadError::NoAccess)?;
        if rec.root_epoch != self.state.root.epoch {
            return Err(ReadError::KeyEpoch);
        }
        let context = v5::set_dek_context(at, rec.root_epoch);
        let (key_epoch, plain) =
            envelope::open(root, &rec.dek_under_root, &context).map_err(|_| ReadError::Envelope)?;
        if key_epoch != rec.root_epoch {
            return Err(ReadError::KeyEpoch);
        }
        let dek = Key32::from_slice(&plain).map_err(|_| ReadError::Envelope)?;
        self.check_commit(set, rec.epoch, &dek)?;
        Ok(dek)
    }

    /// `DEK(s, epoch)`, reached from the current DEK through `prev_under_new`, each one
    /// checked against its `dek_commit`.
    ///
    /// # Errors
    /// A read failure when a wrap or envelope does not open or a commitment does not match.
    pub fn dek(&self, set_id: &Uuid, epoch: u32) -> Result<Key32, ReadError> {
        let set = self.state.sets.get(set_id).ok_or(ReadError::NoSuchSet)?;
        if epoch == 0 || epoch > set.epoch() {
            return Err(ReadError::KeyEpoch);
        }
        let mut dek = self.current_dek(set)?;
        let mut at_epoch = set.epoch();
        while at_epoch > epoch {
            let rec = set.at(at_epoch).ok_or(ReadError::KeyEpoch)?;
            let sealed = rec.prev_under_new.as_ref().ok_or(ReadError::KeyEpoch)?;
            let newer = SetEpoch {
                catalog_id: &self.state.catalog_id,
                set_id,
                epoch: at_epoch,
            };
            let older = SetEpoch {
                epoch: at_epoch - 1,
                ..newer
            };
            let key = v5::use_key(&dek, newer, Use::Prev);
            let (key_epoch, plain) = envelope::open(&key, sealed, &v5::set_dek_prev_context(older))
                .map_err(|_| ReadError::Envelope)?;
            if key_epoch != at_epoch {
                return Err(ReadError::KeyEpoch);
            }
            dek = Key32::from_slice(&plain).map_err(|_| ReadError::Envelope)?;
            at_epoch -= 1;
            self.check_commit(set, at_epoch, &dek)?;
        }
        Ok(dek)
    }
}
