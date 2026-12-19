//! Hub v2 Ed25519 freshness receipt signing and public key advertisement.

use std::fmt;

use serde::{Deserialize, Serialize};

use envs_crypto::Key32;
use envs_crypto::hex::lower as hex_lower;
use envs_crypto::identity::Identity;
use envs_crypto::kdf::hkdf32;

use crate::config::{OverlapPublicKey, ServerConfig};
use crate::error::{ServerError, format_utc_rfc3339_ms, now_utc_ms};
use crate::protocol::{ReceiptData, receipt_signing_input};

/// Public hub verification key metadata advertised by `GET /v2/health`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HealthKeyInfo {
    pub key_id: String,
    pub ed25519_pubkey: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub not_after: Option<String>,
}

/// Wire JSON representation of a signed `hub-v2-receipt` (`docs/protocol/hub-v2.md` section 4).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignedReceipt {
    pub hub_id: String,
    pub hub_origin: String,
    pub hub_key_id: String,
    pub catalog_id: String,
    pub genesis_hash: String,
    pub head_seq: u64,
    pub head_hash: String,
    pub issued_at: String,
    pub signature: String,
}

/// Active hub Ed25519 signing keypair and optional retiring verification key.
pub struct HubKeyring {
    pub hub_id: String,
    pub hub_origin: String,
    pub hub_key_id: String,
    identity: Identity,
    previous_key: Option<OverlapPublicKey>,
}

impl fmt::Debug for HubKeyring {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HubKeyring")
            .field("hub_id", &self.hub_id)
            .field("hub_origin", &self.hub_origin)
            .field("hub_key_id", &self.hub_key_id)
            .field(
                "ed25519_pubkey",
                &hex_lower(&self.identity.ed25519_public()),
            )
            .finish_non_exhaustive()
    }
}

impl HubKeyring {
    /// Constructs a hub signing keyring from `ServerConfig`.
    ///
    /// # Errors
    /// Returns `ServerError::Internal` if key derivation fails or fields are empty.
    pub fn from_config(config: &ServerConfig) -> Result<Self, ServerError> {
        if config.hub_id.is_empty() || config.hub_origin.is_empty() || config.hub_key_id.is_empty()
        {
            return Err(ServerError::Internal(
                "hub_id, hub_origin, and hub_key_id must be non-empty".into(),
            ));
        }
        let x25519_dummy: Key32 =
            hkdf32(config.hub_ed25519_seed.expose(), b"hub-v2-keyring-x25519");
        let identity =
            Identity::from_secrets(x25519_dummy, &config.hub_ed25519_seed).map_err(|_| {
                ServerError::Internal("failed to construct hub Ed25519 identity".into())
            })?;
        Ok(Self {
            hub_id: config.hub_id.clone(),
            hub_origin: config.hub_origin.clone(),
            hub_key_id: config.hub_key_id.clone(),
            identity,
            previous_key: config.previous_key.clone(),
        })
    }

    #[must_use]
    pub fn public_key(&self) -> [u8; 32] {
        self.identity.ed25519_public()
    }

    /// Lists active and overlap verification keys for `GET /v2/health`.
    #[must_use]
    pub fn health_keys(&self) -> Vec<HealthKeyInfo> {
        let mut out = vec![HealthKeyInfo {
            key_id: self.hub_key_id.clone(),
            ed25519_pubkey: hex_lower(&self.identity.ed25519_public()),
            not_after: None,
        }];
        if let Some(prev) = &self.previous_key {
            out.push(HealthKeyInfo {
                key_id: prev.key_id.clone(),
                ed25519_pubkey: hex_lower(&prev.ed25519_pubkey),
                not_after: Some(prev.not_after.clone()),
            });
        }
        out
    }

    /// Signs a `hub-v2-receipt` binding `hub_key_id`, catalog genesis/head, and current UTC time.
    ///
    /// # Errors
    /// Returns `ServerError` if timestamp formatting or protocol input construction fails.
    pub fn sign_now(
        &self,
        catalog_id: &str,
        genesis_hash: &[u8; 32],
        head_seq: u64,
        head_hash: &[u8; 32],
    ) -> Result<SignedReceipt, ServerError> {
        let issued_at = format_utc_rfc3339_ms(now_utc_ms()?)?;
        let data = ReceiptData {
            hub_id: &self.hub_id,
            hub_origin: &self.hub_origin,
            hub_key_id: &self.hub_key_id,
            catalog_id,
            genesis_hash,
            head_seq,
            head_hash,
            issued_at: &issued_at,
        };
        let input = receipt_signing_input(&data)?;
        let sig = self.identity.sign(&input);
        Ok(SignedReceipt {
            hub_id: self.hub_id.clone(),
            hub_origin: self.hub_origin.clone(),
            hub_key_id: self.hub_key_id.clone(),
            catalog_id: catalog_id.to_owned(),
            genesis_hash: hex_lower(genesis_hash),
            head_seq,
            head_hash: hex_lower(head_hash),
            issued_at,
            signature: hex_lower(&sig),
        })
    }
}
