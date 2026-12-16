//! The Luau host that runs envs connectors and layout profiles. Arrives in phase P5.

/// Version of the envs engine this crate was built with.
#[must_use]
pub fn engine_version() -> &'static str {
    envs_core::VERSION
}
