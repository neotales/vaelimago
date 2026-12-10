//! Structured error types and `VIMG_CONTAINER_*` codes for `vaelimago-container`.

use thiserror::Error;
use vaelimago_core::CoreError;

/// Error returned by container runtime detection, OCI packaging, or disk/KVM execution.
#[derive(Debug, Error)]
pub enum ContainerError {
    /// Required container CLI (`docker` or `podman`) is not installed or unreachable.
    #[error("[VIMG_CONTAINER_MISSING] {0}")]
    RuntimeMissing(String),

    /// Failed to spawn or execute the container CLI binary.
    #[error("[VIMG_CONTAINER_EXEC] {0}")]
    Exec(String),

    /// Container CLI process exited with a non-zero status code.
    #[error("[VIMG_CONTAINER_FAILED] {binary} failed (exit {exit_code:?}): {output}")]
    CommandFailed {
        /// Container CLI executable name (`docker` or `podman`).
        binary: &'static str,
        /// Process exit code if available.
        exit_code: Option<i32>,
        /// Redacted diagnostic output.
        output: String,
    },

    /// Unsupported or mismatched container builder mode.
    #[error("[VIMG_CONTAINER_MODE] {0}")]
    UnsupportedMode(String),

    /// OCI image layout assembly or digest verification failed.
    #[error("[VIMG_CONTAINER_OCI] {0}")]
    Oci(String),

    /// Secret resolution failed during container step execution.
    #[error("[VIMG_CONTAINER_SECRET] {0}")]
    Secret(String),

    /// Container configuration or path validation failed.
    #[error("[VIMG_CONTAINER_VALIDATION] {0}")]
    Validation(String),

    /// Filesystem or archive I/O failure.
    #[error("[VIMG_CONTAINER_IO] I/O error: {0}")]
    Io(#[from] std::io::Error),
}

impl ContainerError {
    /// Returns the structured `VIMG_CONTAINER_*` error code.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::RuntimeMissing(_) => "VIMG_CONTAINER_MISSING",
            Self::Exec(_) => "VIMG_CONTAINER_EXEC",
            Self::CommandFailed { .. } => "VIMG_CONTAINER_FAILED",
            Self::UnsupportedMode(_) => "VIMG_CONTAINER_MODE",
            Self::Oci(_) => "VIMG_CONTAINER_OCI",
            Self::Secret(_) => "VIMG_CONTAINER_SECRET",
            Self::Validation(_) => "VIMG_CONTAINER_VALIDATION",
            Self::Io(_) => "VIMG_CONTAINER_IO",
        }
    }
}

impl From<ContainerError> for CoreError {
    fn from(err: ContainerError) -> Self {
        match err {
            ContainerError::Validation(msg) => Self::Validation(msg),
            ContainerError::Secret(msg) => Self::Secret(msg),
            ContainerError::Oci(msg) => Self::Artifact(msg),
            ContainerError::Io(io_err) => Self::Io(io_err),
            other => Self::driver(other.code(), other.to_string()),
        }
    }
}

/// Convenience result alias for `vaelimago-container`.
pub type Result<T> = std::result::Result<T, ContainerError>;
