//! Structured error types and `VIMG_VBOX_*` error codes for `vaelimago-virtualbox`.

use thiserror::Error;
use vaelimago_core::CoreError;

/// Error returned by `VirtualBox` `VBoxManage` execution, VM lifecycle, or disk export.
#[derive(Debug, Error)]
pub enum VirtualboxError {
    /// Required `VBoxManage` executable was not found in `PATH`.
    #[error("[VIMG_VBOX_MISSING] {0}")]
    BinaryMissing(String),

    /// Failed to spawn `VBoxManage` subprocess.
    #[error("[VIMG_VBOX_EXEC] {0}")]
    Exec(String),

    /// `VBoxManage` exited with a non-zero exit code.
    #[error("[VIMG_VBOX_FAILED] {binary} failed (exit {exit_code:?}): {output}")]
    CommandFailed {
        /// Invoked `VBoxManage` binary.
        binary: String,
        /// Process exit code if available.
        exit_code: Option<i32>,
        /// Captured stderr/stdout diagnostics.
        output: String,
    },

    /// Timed out polling `showvminfo` for `VMState=poweroff`.
    #[error("[VIMG_VBOX_POWEROFF_TIMEOUT] {0}")]
    PoweroffTimeout(String),

    /// Seed ISO generation failed.
    #[error("[VIMG_VBOX_SEED_ISO] {0}")]
    SeedIso(String),

    /// Ephemeral SSH identity or guest SSH session failed.
    #[error("[VIMG_VBOX_SSH] {0}")]
    Ssh(String),

    /// Declarative provisioning step failed inside the guest VM.
    #[error("[VIMG_VBOX_STEP_FAILED] {0}")]
    StepFailed(String),

    /// Mandatory pre-seal guest sanitization failed.
    #[error("[VIMG_VBOX_SEAL_FAILED] {0}")]
    SealFailed(String),

    /// `VirtualBox` builder configuration validation failed.
    #[error("[VIMG_VBOX_VALIDATION] {0}")]
    Validation(String),

    /// Local filesystem or socket I/O failure.
    #[error("[VIMG_VBOX_IO] I/O error: {0}")]
    Io(#[from] std::io::Error),
}

impl VirtualboxError {
    /// Returns the structured `VIMG_VBOX_*` error code.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::BinaryMissing(_) => "VIMG_VBOX_MISSING",
            Self::Exec(_) => "VIMG_VBOX_EXEC",
            Self::CommandFailed { .. } => "VIMG_VBOX_FAILED",
            Self::PoweroffTimeout(_) => "VIMG_VBOX_POWEROFF_TIMEOUT",
            Self::SeedIso(_) => "VIMG_VBOX_SEED_ISO",
            Self::Ssh(_) => "VIMG_VBOX_SSH",
            Self::StepFailed(_) => "VIMG_VBOX_STEP_FAILED",
            Self::SealFailed(_) => "VIMG_VBOX_SEAL_FAILED",
            Self::Validation(_) => "VIMG_VBOX_VALIDATION",
            Self::Io(_) => "VIMG_VBOX_IO",
        }
    }
}

impl From<VirtualboxError> for CoreError {
    fn from(err: VirtualboxError) -> Self {
        match err {
            VirtualboxError::Validation(msg) => Self::Validation(msg),
            VirtualboxError::Io(io_err) => Self::Io(io_err),
            other => Self::driver(other.code(), other.to_string()),
        }
    }
}

/// Convenience result alias for `vaelimago-virtualbox`.
pub type Result<T> = std::result::Result<T, VirtualboxError>;
