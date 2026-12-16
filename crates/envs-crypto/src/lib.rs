//! Sealing and key wrapping for the envs catalog. Arrives in phase P3.

/// Version of the envs engine this crate was built with.
#[must_use]
pub fn engine_version() -> &'static str {
    envs_core::VERSION
}
