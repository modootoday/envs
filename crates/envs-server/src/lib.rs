//! Reference hub server for envs: stores and relays ciphertext only.

pub mod auth;
pub mod config;
pub mod error;
pub mod handlers;
pub mod http;
pub mod nonce;
pub mod protocol;
pub mod receipt;
pub mod storage;

pub use config::{OverlapPublicKey, ServerConfig};
pub use error::ServerError;
pub use handlers::{HttpRequest, HttpResponse, HubApp};
pub use http::RunningServer;
pub use receipt::{HealthKeyInfo, HubKeyring, SignedReceipt};

/// Version of the envs engine this crate was built with.
#[must_use]
pub fn engine_version() -> &'static str {
    envs_core::VERSION
}
