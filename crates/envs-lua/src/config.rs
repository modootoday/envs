use std::time::Duration;

/// Resource and output budgets enforced for every script executed by [`crate::Sandbox`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SandboxConfig {
    /// Maximum VM heap size in bytes (default: 16 MiB).
    pub memory_limit_bytes: usize,
    /// Maximum execution budget ticks/instructions before aborting (default: `1_000_000`).
    pub max_instructions: u64,
    /// Maximum wall-clock duration per evaluation (default: 500 ms).
    pub max_duration: Duration,
    /// Maximum source script size in bytes (default: 256 KiB).
    pub max_script_bytes: usize,
    /// Maximum nesting depth when extracting returned tables (default: 32).
    pub max_output_depth: usize,
    /// Maximum total value nodes extracted from a return value (default: `10_000`).
    pub max_output_nodes: usize,
}

impl Default for SandboxConfig {
    fn default() -> Self {
        Self {
            memory_limit_bytes: 16 * 1024 * 1024,
            max_instructions: 1_000_000,
            max_duration: Duration::from_millis(500),
            max_script_bytes: 256 * 1024,
            max_output_depth: 32,
            max_output_nodes: 10_000,
        }
    }
}
