//! Reference hub server for envs: stores and relays ciphertext only. Arrives in phase P7.

/// Version of the envs engine this crate was built with.
#[must_use]
pub fn engine_version() -> &'static str {
    envs_core::VERSION
}
