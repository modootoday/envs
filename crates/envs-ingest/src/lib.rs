//! Readers and writers for standard env layouts. Arrives in phase P4.

/// Version of the envs engine this crate was built with.
#[must_use]
pub fn engine_version() -> &'static str {
    envs_core::VERSION
}
