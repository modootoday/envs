use std::fmt;

/// Errors raised by script validation, VM isolation, or resource limits in [`crate::Sandbox`].
///
/// No variant exposes script secret bytes or raw host paths outside caller-provided script names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SandboxError {
    DigestInvalid,
    DigestMismatch { expected: String, actual: String },
    UntrustedScript,
    ScriptTooLarge { limit: usize, actual: usize },
    BytecodeRejected,
    MemoryLimitExceeded,
    InstructionLimitExceeded { limit: u64 },
    TimeLimitExceeded { limit_ms: u64 },
    OutputDepthExceeded { limit: usize },
    OutputSizeExceeded { limit: usize },
    SecretNotFound { name: String },
    InvalidPublicKey,
    SealFailed,
    CapabilityDenied(&'static str),
    HttpDenied(String),
    HttpTransport(String),
    LayoutError(String),
    Syntax(String),
    Runtime(String),
    Init(String),
}

impl fmt::Display for SandboxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DigestInvalid => write!(f, "invalid script digest; expected sha256:<64 hex>"),
            Self::DigestMismatch { expected, actual } => {
                write!(
                    f,
                    "script digest mismatch: expected {expected}, got {actual}"
                )
            }
            Self::UntrustedScript => {
                write!(
                    f,
                    "script has no pinned digest and local trust was not granted"
                )
            }
            Self::ScriptTooLarge { limit, actual } => {
                write!(f, "script size {actual} bytes exceeds {limit} byte limit")
            }
            Self::BytecodeRejected => {
                write!(f, "binary chunks and precompiled bytecode are refused")
            }
            Self::MemoryLimitExceeded => write!(f, "Lua sandbox memory limit exceeded"),
            Self::InstructionLimitExceeded { limit } => {
                write!(f, "Lua sandbox instruction limit ({limit}) exceeded")
            }
            Self::TimeLimitExceeded { limit_ms } => {
                write!(
                    f,
                    "Lua sandbox execution time limit ({limit_ms} ms) exceeded"
                )
            }
            Self::OutputDepthExceeded { limit } => {
                write!(
                    f,
                    "Lua return value exceeds maximum nesting depth ({limit})"
                )
            }
            Self::OutputSizeExceeded { limit } => {
                write!(f, "Lua return value exceeds maximum node count ({limit})")
            }
            Self::SecretNotFound { name } => write!(f, "secret `{name}` not found"),
            Self::InvalidPublicKey => write!(f, "invalid X25519 public key"),
            Self::SealFailed => write!(f, "failed to seal secret payload"),
            Self::CapabilityDenied(cap) => write!(f, "capability `{cap}` is denied"),
            Self::HttpDenied(msg) => write!(f, "HTTP request denied: {msg}"),
            Self::HttpTransport(msg) => write!(f, "HTTP transport failed: {msg}"),
            Self::LayoutError(msg) => write!(f, "layout descriptor invalid: {msg}"),
            Self::Syntax(msg) => write!(f, "Lua syntax error: {msg}"),
            Self::Runtime(msg) => write!(f, "Lua runtime error: {msg}"),
            Self::Init(msg) => write!(f, "Lua sandbox initialization failed: {msg}"),
        }
    }
}

impl std::error::Error for SandboxError {}
