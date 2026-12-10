//! Structured error types and `VIMG_HYPERV_*` error codes for `vaelimago-hyperv`.

use thiserror::Error;
use vaelimago_core::CoreError;

/// Error returned by Hyper-V validation, PowerShell execution, KVP IP discovery, or VHDX export.
#[derive(Debug, Error)]
pub enum HypervError {
    /// Host OS is not Windows with Hyper-V available.
    #[error("[VIMG_HYPERV_HOST] {0}")]
    UnsupportedHost(String),

    /// Required PowerShell executable (`powershell.exe` or `pwsh`) was not found.
    #[error("[VIMG_HYPERV_PS_MISSING] {0}")]
    PowerShellMissing(String),

    /// Failed to spawn PowerShell subprocess.
    #[error("[VIMG_HYPERV_EXEC] {0}")]
    Exec(String),

    /// PowerShell script exited with a non-zero exit status.
    #[error("[VIMG_HYPERV_PS_FAILED] {binary} failed (exit {exit_code:?}): {output}")]
    CommandFailed {
        /// Invoked PowerShell binary.
        binary: String,
        /// Process exit code if available.
        exit_code: Option<i32>,
        /// Captured stderr/stdout diagnostics.
        output: String,
    },

    /// Timed out waiting for Hyper-V KVP IP address reporting.
    #[error("[VIMG_HYPERV_IP_TIMEOUT] {0}")]
    IpTimeout(String),

    /// Seed ISO generation failed.
    #[error("[VIMG_HYPERV_SEED_ISO] {0}")]
    SeedIso(String),

    /// Ephemeral SSH identity or guest SSH session failed.
    #[error("[VIMG_HYPERV_SSH] {0}")]
    Ssh(String),

    /// Declarative provisioning step failed inside the guest VM.
    #[error("[VIMG_HYPERV_STEP_FAILED] {0}")]
    StepFailed(String),

    /// Mandatory pre-seal guest sanitization failed.
    #[error("[VIMG_HYPERV_SEAL_FAILED] {0}")]
    SealFailed(String),

    /// Hyper-V builder configuration validation failed.
    #[error("[VIMG_HYPERV_VALIDATION] {0}")]
    Validation(String),

    /// Local filesystem or I/O failure.
    #[error("[VIMG_HYPERV_IO] I/O error: {0}")]
    Io(#[from] std::io::Error),
}

impl HypervError {
    /// Returns the structured `VIMG_HYPERV_*` error code.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::UnsupportedHost(_) => "VIMG_HYPERV_HOST",
            Self::PowerShellMissing(_) => "VIMG_HYPERV_PS_MISSING",
            Self::Exec(_) => "VIMG_HYPERV_EXEC",
            Self::CommandFailed { .. } => "VIMG_HYPERV_PS_FAILED",
            Self::IpTimeout(_) => "VIMG_HYPERV_IP_TIMEOUT",
            Self::SeedIso(_) => "VIMG_HYPERV_SEED_ISO",
            Self::Ssh(_) => "VIMG_HYPERV_SSH",
            Self::StepFailed(_) => "VIMG_HYPERV_STEP_FAILED",
            Self::SealFailed(_) => "VIMG_HYPERV_SEAL_FAILED",
            Self::Validation(_) => "VIMG_HYPERV_VALIDATION",
            Self::Io(_) => "VIMG_HYPERV_IO",
        }
    }
}

impl From<HypervError> for CoreError {
    fn from(err: HypervError) -> Self {
        match err {
            HypervError::Validation(msg) => Self::Validation(msg),
            HypervError::Io(io_err) => Self::Io(io_err),
            other => Self::driver(other.code(), other.to_string()),
        }
    }
}

/// Convenience result alias for `vaelimago-hyperv`.
pub type Result<T> = std::result::Result<T, HypervError>;
