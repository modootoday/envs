//! WebAssembly helpers for edge runtimes (`envs-mcp` Worker).

use envs_crypto::envelope;
use envs_crypto::hex;
use envs_crypto::identity;
use envs_crypto::kdf;
use envs_crypto::{CryptoError, Key32};
use zeroize::Zeroizing;

/// Hub v2 `POST /v2/catalogs/{id}/entries` batch limit (`crates/envs-server/src/storage.rs`).
pub const HUB_PUSH_MAX_BATCH: usize = 500;

/// Version of the envs engine this crate was built with.
#[must_use]
pub fn engine_version() -> &'static str {
    envs_core::VERSION
}

/// Computes canonical `sha256:<hex>` digest over normalized plan bytes.
#[must_use]
pub fn plan_hash_hex(canonical_plan_bytes: &[u8]) -> String {
    let digest = kdf::sha256(canonical_plan_bytes);
    format!("sha256:{}", hex::lower(&digest))
}

/// Verifies a strict Owner Ed25519 signature over canonical approval challenge bytes.
///
/// # Errors
/// Returns `CryptoError::Auth` on weak/non-canonical public keys or invalid signatures.
pub fn verify_owner_signature(
    ed25519_public: &[u8; 32],
    challenge_bytes: &[u8],
    signature: &[u8; 64],
) -> Result<(), CryptoError> {
    identity::verify(ed25519_public, challenge_bytes, signature)
}

/// Seals sensitive delegate or connector material with XChaCha20-Poly1305 bound to AAD context.
///
/// # Errors
/// Returns `CryptoError` if the RNG or AEAD sealing fails.
pub fn seal_with_aad(
    kek: &Key32,
    key_epoch: u32,
    plaintext: &[u8],
    aad_context: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    envelope::seal(kek, key_epoch, plaintext, aad_context)
}

/// Opens a sealed delegate or connector payload, verifying AAD context and returning zeroizing bytes.
///
/// # Errors
/// Returns `CryptoError::Auth` when the key, AAD context, format, or tag fails verification.
pub fn open_with_aad(
    kek: &Key32,
    sealed_blob: &[u8],
    aad_context: &[u8],
) -> Result<(u32, Zeroizing<Vec<u8>>), CryptoError> {
    envelope::open(kek, sealed_blob, aad_context)
}

/// Splits `total_entries` into `(start_inclusive, end_exclusive)` ranges bounded by `max_batch`.
#[must_use]
pub fn chunk_entry_ranges(total_entries: usize, max_batch: usize) -> Vec<(usize, usize)> {
    let batch = max_batch.max(1);
    let mut out = Vec::new();
    let mut start = 0;
    while start < total_entries {
        let end = total_entries.min(start.saturating_add(batch));
        out.push((start, end));
        start = end;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{
        HUB_PUSH_MAX_BATCH, chunk_entry_ranges, engine_version, open_with_aad, plan_hash_hex,
        seal_with_aad, verify_owner_signature,
    };
    use envs_crypto::identity::Identity;
    use envs_crypto::{CryptoError, Key32};

    #[test]
    fn exposes_core_version_and_deterministic_plan_hash() {
        assert_ne!(engine_version(), "");
        let h1 = plan_hash_hex(br#"{"capability":"connector.push"}"#);
        let h2 = plan_hash_hex(br#"{"capability":"connector.push"}"#);
        assert!(h1.starts_with("sha256:"));
        assert_eq!(h1.len(), 7 + 64);
        assert_eq!(h1, h2);
    }

    #[test]
    fn seals_and_opens_delegate_secrets_bound_to_aad() {
        let kek = Key32::random().unwrap();
        let aad = b"bind-001||tenant:modootoday||catalog:01a295a2";
        let blob = seal_with_aad(&kek, 1, b"ed25519-private-seed", aad).unwrap();

        let (epoch, plain) = open_with_aad(&kek, &blob, aad).unwrap();
        assert_eq!(epoch, 1);
        assert_eq!(&plain[..], b"ed25519-private-seed");

        assert_eq!(
            open_with_aad(&kek, &blob, b"wrong-aad"),
            Err(CryptoError::Auth)
        );
    }

    #[test]
    fn verifies_owner_ed25519_signatures_strictly() {
        let owner = Identity::generate().unwrap();
        let challenge = br#"{"plan_id":"019c","plan_hash":"sha256:abc"}"#;
        let sig = owner.sign(challenge);
        assert_eq!(
            verify_owner_signature(&owner.ed25519_public(), challenge, &sig),
            Ok(())
        );
        assert_eq!(
            verify_owner_signature(&owner.ed25519_public(), b"tampered", &sig),
            Err(CryptoError::Auth)
        );
    }

    #[test]
    fn plans_500_entry_hub_push_batches() {
        assert_eq!(HUB_PUSH_MAX_BATCH, 500);
        assert_eq!(
            chunk_entry_ranges(1250, HUB_PUSH_MAX_ENTRIES_OR_DEFAULT),
            vec![(0, 500), (500, 1000), (1000, 1250)]
        );
        assert_eq!(chunk_entry_ranges(0, HUB_PUSH_MAX_BATCH), []);
    }

    const HUB_PUSH_MAX_ENTRIES_OR_DEFAULT: usize = HUB_PUSH_MAX_BATCH;
}
