//! The version 5 catalog file (docs/format/catalog-v5.md): storage, log replay, reads,
//! writes and trust records. Values and names are never logged or put in errors.

pub mod error;
pub mod file;
pub mod hub_trust;
pub mod ids;
pub mod import_v4;
pub mod keys;
pub mod ledger;
pub mod payload;
mod platform;
pub mod read;
pub mod replay;
pub mod schema;
pub mod session;
pub mod trust;
mod write;

pub use error::{ReadError, ReplayError, StoreError};
pub use file::{Catalog, Expect, LogRow};
pub use hub_trust::{HubPinRecord, HubReceiptState, PinnedHubKey};
pub use keys::{Keys, Unlock};
pub use ledger::{
    CatalogEntryRef, DriftEntry, DriftKind, DriftReport, PushLedger, PushLedgerEntry,
    PushTargetSummary,
};
pub use read::{Secret, Selector};
pub use replay::{CatalogState, replay};
pub use session::Session;
pub use trust::{TrustRecord, TrustStore};
pub use write::{PutOptions, RotateOptions, RotationReport};
