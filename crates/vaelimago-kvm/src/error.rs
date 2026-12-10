//! Structured error types and `VIMG_KVM_*` error codes for `vaelimago-kvm`.

use thiserror::Error;
use vaelimago_core::CoreError;

/// Error returned by KVM/QEMU validation, QMP control, `qemu-img` operations, or VM provisioning.
#[derive(Debug, Error)]
pub enum KvmError {
    /// Required `qemu-system-*` executable was not found in `PATH`.
    #[error("[VIMG_KVM_QEMU_MISSING] {0}")]
    QemuMissing(String),

    /// Required `qemu-img` executable was not found in `PATH`.
    #[error("[VIMG_KVM_QEMU_IMG_MISSING] {0}")]
    QemuImgMissing(String),

    /// Failed to spawn or execute `qemu-img`.
    #[error("[VIMG_KVM_QEMU_IMG_EXEC] {0}")]
    QemuImgExec(String),

    /// `qemu-img` returned a non-zero exit status.
    #[error("[VIMG_KVM_QEMU_IMG_FAILED] qemu-img failed (exit {exit_code:?}): {output}")]
    QemuImgFailed {
        /// Exit status code if available.
        exit_code: Option<i32>,
        /// Error output from `qemu-img`.
        output: String,
    },

    /// Failed to parse JSON output from `qemu-img info --output=json`.
    #[error("[VIMG_KVM_QEMU_IMG_PARSE] {0}")]
    QemuImgParse(String),

    /// Failed to spawn `qemu-system-*`.
    #[error("[VIMG_KVM_QEMU_SPAWN] {0}")]
    QemuSpawn(String),

    /// Failed to connect to the QEMU QMP endpoint.
    #[error("[VIMG_KVM_QMP_CONNECT] {0}")]
    QmpConnect(String),

    /// Timed out waiting on QMP socket I/O.
    #[error("[VIMG_KVM_QMP_TIMEOUT] {0}")]
    QmpTimeout(String),

    /// QMP protocol handshake, framing, or JSON parse failure.
    #[error("[VIMG_KVM_QMP_PROTOCOL] {0}")]
    QmpProtocol(String),

    /// QMP returned an `error` object for a command.
    #[error("[VIMG_KVM_QMP_ERROR] {0}")]
    QmpError(String),

    /// Unix domain socket QMP transport is unavailable on this host OS.
    #[error("[VIMG_KVM_QMP_UNSUPPORTED] {0}")]
    QmpUnsupported(String),

    /// Configured `cloudImage` or installer ISO was missing.
    #[error("[VIMG_KVM_BASE_IMAGE_MISSING] {0}")]
    BaseImageMissing(String),

    /// Seed ISO generation failed.
    #[error("[VIMG_KVM_SEED_ISO] {0}")]
    SeedIso(String),

    /// SSH identity generation or guest SSH connection failed.
    #[error("[VIMG_KVM_SSH] {0}")]
    Ssh(String),

    /// Declarative provisioning step failed inside the guest VM.
    #[error("[VIMG_KVM_STEP_FAILED] {0}")]
    StepFailed(String),

    /// Mandatory pre-seal guest sanitization failed.
    #[error("[VIMG_KVM_SEAL_FAILED] {0}")]
    SealFailed(String),

    /// KVM builder configuration validation failed.
    #[error("[VIMG_KVM_VALIDATION] {0}")]
    Validation(String),

    /// Filesystem or socket I/O failure.
    #[error("[VIMG_KVM_IO] I/O error: {0}")]
    Io(#[from] std::io::Error),
}

impl KvmError {
    /// Returns the structured `VIMG_KVM_*` error code.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::QemuMissing(_) => "VIMG_KVM_QEMU_MISSING",
            Self::QemuImgMissing(_) => "VIMG_KVM_QEMU_IMG_MISSING",
            Self::QemuImgExec(_) => "VIMG_KVM_QEMU_IMG_EXEC",
            Self::QemuImgFailed { .. } => "VIMG_KVM_QEMU_IMG_FAILED",
            Self::QemuImgParse(_) => "VIMG_KVM_QEMU_IMG_PARSE",
            Self::QemuSpawn(_) => "VIMG_KVM_QEMU_SPAWN",
            Self::QmpConnect(_) => "VIMG_KVM_QMP_CONNECT",
            Self::QmpTimeout(_) => "VIMG_KVM_QMP_TIMEOUT",
            Self::QmpProtocol(_) => "VIMG_KVM_QMP_PROTOCOL",
            Self::QmpError(_) => "VIMG_KVM_QMP_ERROR",
            Self::QmpUnsupported(_) => "VIMG_KVM_QMP_UNSUPPORTED",
            Self::BaseImageMissing(_) => "VIMG_KVM_BASE_IMAGE_MISSING",
            Self::SeedIso(_) => "VIMG_KVM_SEED_ISO",
            Self::Ssh(_) => "VIMG_KVM_SSH",
            Self::StepFailed(_) => "VIMG_KVM_STEP_FAILED",
            Self::SealFailed(_) => "VIMG_KVM_SEAL_FAILED",
            Self::Validation(_) => "VIMG_KVM_VALIDATION",
            Self::Io(_) => "VIMG_KVM_IO",
        }
    }
}

impl From<KvmError> for CoreError {
    fn from(err: KvmError) -> Self {
        match err {
            KvmError::Validation(msg) => Self::Validation(msg),
            KvmError::Io(io_err) => Self::Io(io_err),
            other => Self::driver(other.code(), other.to_string()),
        }
    }
}

/// Convenience result alias for `vaelimago-kvm`.
pub type Result<T> = std::result::Result<T, KvmError>;
