//! WebAssembly build of envs helpers for edge runtimes. Arrives in phase P8.

/// Version of the envs engine this crate was built with.
#[must_use]
pub fn engine_version() -> &'static str {
    envs_core::VERSION
}
