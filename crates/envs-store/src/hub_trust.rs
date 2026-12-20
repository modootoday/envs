//! Companion Hub v2 pinning and receipt continuity records (`<genesis>.hub.cbor`).

use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::PathBuf;

use envs_core::cbor::{self, Value};
use envs_core::op::{Hash, Uuid};

use crate::error::StoreError;
use crate::platform;
use crate::trust::{TrustStore, private};

const HUB_TAG: &str = "envs-hub-trust";
const HUB_VERSION: u64 = 1;
const HUB_SUFFIX: &str = ".hub.cbor";

/// Pinned public Ed25519 key for a linked Hub v2 server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinnedHubKey {
    pub key_id: String,
    pub ed25519_pubkey: [u8; 32],
    pub not_after: Option<String>,
}

/// Monotonic continuity state of the newest verified `hub-v2-receipt`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HubReceiptState {
    pub head_seq: u64,
    pub head_hash: Hash,
    pub issued_at_ms: i64,
}

/// Companion record stored alongside `<genesis>.trust` at `<genesis>.hub.cbor`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HubPinRecord {
    pub genesis_hash: Hash,
    pub catalog_id: Uuid,
    pub hub_id: String,
    pub hub_origin: String,
    pub active_key: PinnedHubKey,
    pub overlap_key: Option<PinnedHubKey>,
    pub last_receipt: Option<HubReceiptState>,
}

impl PinnedHubKey {
    fn encode(&self) -> Value {
        Value::Array(vec![
            Value::Text(self.key_id.clone()),
            Value::Bytes(self.ed25519_pubkey.to_vec()),
            self.not_after
                .as_ref()
                .map_or(Value::Null, |ts| Value::Text(ts.clone())),
        ])
    }

    fn decode(v: Value) -> Result<Self, StoreError> {
        let bad = StoreError::TrustRecord;
        let Value::Array(items) = v else {
            return Err(bad("hub key is not a CBOR array"));
        };
        let [id_v, pk_v, na_v] = <[Value; 3]>::try_from(items).map_err(|_| bad("hub key len"))?;
        let Value::Text(key_id) = id_v else {
            return Err(bad("hub key_id type"));
        };
        let Value::Bytes(pk_bytes) = pk_v else {
            return Err(bad("hub ed25519_pubkey type"));
        };
        let ed25519_pubkey: [u8; 32] = pk_bytes
            .try_into()
            .map_err(|_| bad("hub ed25519_pubkey length"))?;
        let not_after = match na_v {
            Value::Null => None,
            Value::Text(s) => Some(s),
            _ => return Err(bad("hub key not_after type")),
        };
        Ok(Self {
            key_id,
            ed25519_pubkey,
            not_after,
        })
    }
}

impl HubPinRecord {
    fn encode(&self) -> Result<Vec<u8>, StoreError> {
        let receipt_v = match self.last_receipt {
            Some(r) => {
                let issued_u64 = u64::try_from(r.issued_at_ms)
                    .map_err(|_| StoreError::TrustRecord("receipt issued_at_ms is negative"))?;
                Value::Array(vec![
                    Value::Uint(r.head_seq),
                    Value::Bytes(r.head_hash.to_vec()),
                    Value::Uint(issued_u64),
                ])
            }
            None => Value::Null,
        };
        Ok(cbor::encode(&Value::Array(vec![
            Value::Text(HUB_TAG.into()),
            Value::Uint(HUB_VERSION),
            Value::Bytes(self.genesis_hash.to_vec()),
            Value::Bytes(self.catalog_id.to_vec()),
            Value::Text(self.hub_id.clone()),
            Value::Text(self.hub_origin.clone()),
            self.active_key.encode(),
            self.overlap_key
                .as_ref()
                .map_or(Value::Null, PinnedHubKey::encode),
            receipt_v,
        ])))
    }

    fn decode(bytes: &[u8]) -> Result<Self, StoreError> {
        let bad = StoreError::TrustRecord;
        let Ok(Value::Array(items)) = cbor::decode(bytes) else {
            return Err(bad("hub pin record is not a CBOR array"));
        };
        let [tag, ver, genesis_v, cat, hid, orig, act, ovl, rec] =
            <[Value; 9]>::try_from(items).map_err(|_| bad("hub pin record length"))?;
        if tag != Value::Text(HUB_TAG.into()) || ver != Value::Uint(HUB_VERSION) {
            return Err(bad("unknown hub pin tag or version"));
        }
        let Value::Bytes(gen_b) = genesis_v else {
            return Err(bad("hub genesis_hash type"));
        };
        let genesis_hash: Hash = gen_b
            .try_into()
            .map_err(|_| bad("hub genesis_hash length"))?;
        let Value::Bytes(cat_b) = cat else {
            return Err(bad("hub catalog_id type"));
        };
        let catalog_id: Uuid = cat_b.try_into().map_err(|_| bad("hub catalog_id length"))?;
        let Value::Text(hub_id) = hid else {
            return Err(bad("hub_id type"));
        };
        let Value::Text(hub_origin) = orig else {
            return Err(bad("hub_origin type"));
        };
        let active_key = PinnedHubKey::decode(act)?;
        let overlap_key = match ovl {
            Value::Null => None,
            other => Some(PinnedHubKey::decode(other)?),
        };
        let last_receipt = decode_receipt_state(rec)?;
        Ok(Self {
            genesis_hash,
            catalog_id,
            hub_id,
            hub_origin,
            active_key,
            overlap_key,
            last_receipt,
        })
    }
}

fn decode_receipt_state(v: Value) -> Result<Option<HubReceiptState>, StoreError> {
    let bad = StoreError::TrustRecord;
    match v {
        Value::Null => Ok(None),
        Value::Array(items) => {
            let [seq_v, hash_v, ts_v] =
                <[Value; 3]>::try_from(items).map_err(|_| bad("hub receipt length"))?;
            let Value::Uint(head_seq) = seq_v else {
                return Err(bad("hub receipt head_seq type"));
            };
            let Value::Bytes(hash_b) = hash_v else {
                return Err(bad("hub receipt head_hash type"));
            };
            let head_hash: Hash = hash_b
                .try_into()
                .map_err(|_| bad("hub receipt head_hash length"))?;
            let Value::Uint(ts_u) = ts_v else {
                return Err(bad("hub receipt issued_at_ms type"));
            };
            let issued_at_ms =
                i64::try_from(ts_u).map_err(|_| bad("hub receipt issued_at_ms range"))?;
            Ok(Some(HubReceiptState {
                head_seq,
                head_hash,
                issued_at_ms,
            }))
        }
        _ => Err(bad("hub receipt state type")),
    }
}

fn validate_receipt_advance(
    prev: HubReceiptState,
    next: HubReceiptState,
) -> Result<(), StoreError> {
    if next.head_seq < prev.head_seq {
        return Err(StoreError::Fork { seq: next.head_seq });
    }
    if next.head_seq == prev.head_seq && next.head_hash != prev.head_hash {
        return Err(StoreError::Fork { seq: next.head_seq });
    }
    if next.issued_at_ms < prev.issued_at_ms {
        return Err(StoreError::TrustRecord(
            "hub receipt timestamp regressed relative to last accepted receipt",
        ));
    }
    Ok(())
}

impl TrustStore {
    fn hub_file_of(&self, genesis_hash: &Hash) -> PathBuf {
        self.dir().join(format!(
            "{}{HUB_SUFFIX}",
            envs_crypto::hex::lower(genesis_hash)
        ))
    }

    fn read_hub_pin_unlocked(
        &self,
        genesis_hash: &Hash,
    ) -> Result<Option<HubPinRecord>, StoreError> {
        let path = self.hub_file_of(genesis_hash);
        let mut file = match fs::File::open(&path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        private(
            &file.metadata()?,
            "a hub trust record is open to group or other",
        )?;
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)?;
        let pin = HubPinRecord::decode(&bytes)?;
        if pin.genesis_hash != *genesis_hash {
            return Err(StoreError::TrustRecord(
                "hub trust file name and genesis hash differ",
            ));
        }
        Ok(Some(pin))
    }

    fn write_hub_pin_unlocked(&self, pin: &HubPinRecord) -> Result<(), StoreError> {
        let target = self.hub_file_of(&pin.genesis_hash);
        let suffix = envs_crypto::hex::lower(&envs_crypto::random::bytes::<8>()?);
        let temp = self.dir().join(format!(
            "{}{HUB_SUFFIX}.{suffix}.tmp",
            envs_crypto::hex::lower(&pin.genesis_hash)
        ));
        let bytes = pin.encode()?;
        let written = {
            let mut file = platform::private_file(OpenOptions::new().write(true).create_new(true))
                .open(&temp)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
            Ok::<_, StoreError>(())
        }
        .and_then(|()| {
            fs::rename(&temp, &target)?;
            Ok(())
        });
        if written.is_err() {
            let _ = fs::remove_file(&temp);
        }
        written?;
        platform::sync_dir(self.dir())?;
        Ok(())
    }

    /// Loads the companion Hub v2 pinning record for `genesis_hash`, if linked.
    ///
    /// # Errors
    /// Returns `StoreError::TrustRecord` if permissions or CBOR decoding fail.
    pub fn load_hub_pin(&self, genesis_hash: &Hash) -> Result<Option<HubPinRecord>, StoreError> {
        self.read_hub_pin_unlocked(genesis_hash)
    }

    /// Saves or updates the Hub v2 pinning record under the exclusive store lock.
    ///
    /// # Errors
    /// Returns `StoreError::NotTrusted`, `Fork`, or `TrustRecord` if the genesis is untrusted,
    /// the hub identity/origin changes without an explicit unlink, or receipt state regresses.
    pub fn save_hub_pin(&self, pin: &HubPinRecord) -> Result<(), StoreError> {
        let _lock = self.lock()?;
        if self.load(&pin.genesis_hash)?.is_none() {
            return Err(StoreError::NotTrusted {
                genesis_hash: pin.genesis_hash,
            });
        }
        if let Some(prev) = self.read_hub_pin_unlocked(&pin.genesis_hash)? {
            if prev.hub_id != pin.hub_id || prev.hub_origin != pin.hub_origin {
                return Err(StoreError::TrustRecord(
                    "cannot replace linked hub without removing existing pin",
                ));
            }
            match (prev.last_receipt, pin.last_receipt) {
                (Some(prev_rec), None) => {
                    return Err(StoreError::Fork {
                        seq: prev_rec.head_seq,
                    });
                }
                (Some(prev_rec), Some(next_rec)) => {
                    validate_receipt_advance(prev_rec, next_rec)?;
                }
                (None, _) => {}
            }
        }
        self.write_hub_pin_unlocked(pin)
    }

    /// Advances the pinned receipt state after checking anti-rollback, anti-equivocation, and
    /// monotonic `issued_at_ms` invariants under the exclusive store lock.
    ///
    /// # Errors
    /// Returns `StoreError::Fork`, `NotTrusted`, or `TrustRecord` if any invariant fails.
    pub fn advance_hub_receipt(
        &self,
        genesis_hash: &Hash,
        next: HubReceiptState,
        local_hash_at_seq: Option<Hash>,
    ) -> Result<(), StoreError> {
        let _lock = self.lock()?;
        let mut pin = self
            .read_hub_pin_unlocked(genesis_hash)?
            .ok_or(StoreError::NotTrusted {
                genesis_hash: *genesis_hash,
            })?;
        if let Some(local_hash) = local_hash_at_seq
            && local_hash != next.head_hash
        {
            return Err(StoreError::Fork { seq: next.head_seq });
        }
        if let Some(prev) = pin.last_receipt {
            validate_receipt_advance(prev, next)?;
        }
        pin.last_receipt = Some(next);
        self.write_hub_pin_unlocked(&pin)
    }

    /// Removes a companion hub pinning record if present.
    ///
    /// # Errors
    /// Returns `StoreError` on I/O failure.
    pub fn remove_hub_pin(&self, genesis_hash: &Hash) -> Result<bool, StoreError> {
        let _lock = self.lock()?;
        let path = self.hub_file_of(genesis_hash);
        match fs::remove_file(path) {
            Ok(()) => {
                platform::sync_dir(self.dir())?;
                Ok(true)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e.into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{HubPinRecord, HubReceiptState, PinnedHubKey};
    use crate::error::StoreError;
    use crate::trust::TrustStore;

    fn scratch_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "envs-hub-trust-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn round_trip_and_rollback_equivocation_hard_stops() {
        let dir = scratch_dir("pin");
        let trust = TrustStore::new(&dir).unwrap();
        let genesis = [0x11; 32];
        let cat = [0x22; 16];
        trust.trust(&genesis, None).unwrap();

        let pin = HubPinRecord {
            genesis_hash: genesis,
            catalog_id: cat,
            hub_id: "hub-1".into(),
            hub_origin: "https://hub.example".into(),
            active_key: PinnedHubKey {
                key_id: "k1".into(),
                ed25519_pubkey: [0x33; 32],
                not_after: None,
            },
            overlap_key: Some(PinnedHubKey {
                key_id: "k0".into(),
                ed25519_pubkey: [0x44; 32],
                not_after: Some("2027-01-01T00:00:00.000Z".into()),
            }),
            last_receipt: None,
        };
        trust.save_hub_pin(&pin).unwrap();
        let loaded = trust.load_hub_pin(&genesis).unwrap().unwrap();
        assert_eq!(loaded, pin);

        let r5 = HubReceiptState {
            head_seq: 5,
            head_hash: [0x55; 32],
            issued_at_ms: 1_800_000_000_000,
        };
        trust
            .advance_hub_receipt(&genesis, r5, Some([0x55; 32]))
            .unwrap();

        let rollback = HubReceiptState {
            head_seq: 4,
            head_hash: [0x44; 32],
            issued_at_ms: 1_800_000_001_000,
        };
        assert!(matches!(
            trust.advance_hub_receipt(&genesis, rollback, None),
            Err(StoreError::Fork { seq: 4 })
        ));

        let equiv = HubReceiptState {
            head_seq: 5,
            head_hash: [0x99; 32],
            issued_at_ms: 1_800_000_001_000,
        };
        assert!(matches!(
            trust.advance_hub_receipt(&genesis, equiv, None),
            Err(StoreError::Fork { seq: 5 })
        ));

        let local_mismatch = HubReceiptState {
            head_seq: 6,
            head_hash: [0x66; 32],
            issued_at_ms: 1_800_000_002_000,
        };
        assert!(matches!(
            trust.advance_hub_receipt(&genesis, local_mismatch, Some([0x77; 32])),
            Err(StoreError::Fork { seq: 6 })
        ));

        let ts_regress = HubReceiptState {
            head_seq: 6,
            head_hash: [0x66; 32],
            issued_at_ms: 1_799_999_999_000,
        };
        assert!(matches!(
            trust.advance_hub_receipt(&genesis, ts_regress, None),
            Err(StoreError::TrustRecord(_))
        ));

        let mut wipe_pin = loaded.clone();
        wipe_pin.last_receipt = None;
        assert!(matches!(
            trust.save_hub_pin(&wipe_pin),
            Err(StoreError::Fork { seq: 5 })
        ));

        let mut eq_pin = loaded.clone();
        eq_pin.last_receipt = Some(equiv);
        assert!(matches!(
            trust.save_hub_pin(&eq_pin),
            Err(StoreError::Fork { seq: 5 })
        ));

        let mut ts_pin = loaded.clone();
        ts_pin.last_receipt = Some(ts_regress);
        assert!(matches!(
            trust.save_hub_pin(&ts_pin),
            Err(StoreError::TrustRecord(_))
        ));

        let mut switched_hub = loaded;
        switched_hub.hub_id = "hub-2".into();
        switched_hub.last_receipt = Some(local_mismatch);
        assert!(matches!(
            trust.save_hub_pin(&switched_hub),
            Err(StoreError::TrustRecord(_))
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
