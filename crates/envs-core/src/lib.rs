//! Domain types of the envs catalog: secrets, versions, recipients and access sets.
//! This crate performs no I/O.

pub mod cbor;
pub mod op;
pub mod rules;

/// Version of the envs engine, shared by every binary built from this workspace.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[cfg(test)]
mod tests {
    use super::VERSION;

    #[test]
    fn version_is_the_workspace_version() {
        assert!(VERSION.starts_with("1."));
    }
}
