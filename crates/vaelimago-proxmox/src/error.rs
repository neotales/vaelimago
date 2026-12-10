//! Structured error types and `VIMG_PVE_*` error codes for `vaelimago-proxmox`.

use thiserror::Error;
use vaelimago_core::CoreError;

/// Error returned by Proxmox VE REST API operations, QGA polling, or VM provisioning.
#[derive(Debug, Error)]
pub enum ProxmoxError {
    /// Failed to construct the `reqwest` HTTPS client.
    #[error("[VIMG_PVE_HTTP_INIT] failed to initialize Proxmox HTTP client: {0}")]
    HttpInit(String),

    /// Transport-level HTTP request error talking to Proxmox VE.
    #[error("[VIMG_PVE_HTTP] Proxmox HTTP transport error: {0}")]
    Http(String),

    /// Proxmox VE REST API returned a non-success HTTP status.
    #[error("[VIMG_PVE_API] Proxmox {method} `{path}` failed ({status}): {body}")]
    Api {
        /// HTTP method (`GET`, `POST`, `PUT`, `DELETE`).
        method: &'static str,
        /// API path relative to `/api2/json`.
        path: String,
        /// HTTP status code.
        status: u16,
        /// Secret-redacted response body.
        body: String,
    },

    /// Failed to deserialize Proxmox VE JSON envelope.
    #[error("[VIMG_PVE_JSON] invalid Proxmox JSON response on `{path}`: {message}")]
    Json {
        /// API path relative to `/api2/json`.
        path: String,
        /// Deserialization error message.
        message: String,
    },

    /// Invalid or unparseable VMID returned by `/cluster/nextid`.
    #[error("[VIMG_PVE_VMID] {0}")]
    Vmid(String),

    /// ISO upload to Proxmox storage failed.
    #[error("[VIMG_PVE_UPLOAD] {0}")]
    Upload(String),

    /// Proxmox VM deletion failed.
    #[error("[VIMG_PVE_DELETE] {0}")]
    Delete(String),

    /// Retry policy configuration error.
    #[error("[VIMG_PVE_RETRY] {0}")]
    Retry(String),

    /// Timed out waiting for QEMU Guest Agent to report a usable IPv4 address.
    #[error("[VIMG_PVE_QGA_TIMEOUT] {0}")]
    QgaTimeout(String),

    /// Async Proxmox VE task (`UPID`) terminated with a non-OK exit status.
    #[error("[VIMG_PVE_TASK_FAILED] Proxmox task `{upid}` failed with exitstatus `{exitstatus}`")]
    TaskFailed {
        /// Proxmox Unique Process ID (`UPID:...`).
        upid: String,
        /// Task exit status string reported by Proxmox.
        exitstatus: String,
    },

    /// Timed out polling a Proxmox VE task (`UPID`).
    #[error("[VIMG_PVE_TASK_TIMEOUT] timed out waiting for Proxmox task `{0}`")]
    TaskTimeout(String),

    /// Seed ISO generation failed.
    #[error("[VIMG_PVE_SEED_ISO] {0}")]
    SeedIso(String),

    /// Ephemeral SSH identity or guest SSH session failed.
    #[error("[VIMG_PVE_SSH] {0}")]
    Ssh(String),

    /// Declarative provisioning step failed inside the guest VM.
    #[error("[VIMG_PVE_STEP_FAILED] {0}")]
    StepFailed(String),

    /// Mandatory pre-seal guest sanitization failed.
    #[error("[VIMG_PVE_SEAL_FAILED] {0}")]
    SealFailed(String),

    /// Vault or environment secret resolution failed.
    #[error("[VIMG_PVE_SECRET] {0}")]
    Secret(String),

    /// Proxmox builder configuration validation failed.
    #[error("[VIMG_PVE_VALIDATION] {0}")]
    Validation(String),

    /// Local filesystem or I/O failure.
    #[error("[VIMG_PVE_IO] I/O error: {0}")]
    Io(#[from] std::io::Error),
}

impl ProxmoxError {
    /// Returns the structured `VIMG_PVE_*` error code.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::HttpInit(_) => "VIMG_PVE_HTTP_INIT",
            Self::Http(_) => "VIMG_PVE_HTTP",
            Self::Api { .. } => "VIMG_PVE_API",
            Self::Json { .. } => "VIMG_PVE_JSON",
            Self::Vmid(_) => "VIMG_PVE_VMID",
            Self::Upload(_) => "VIMG_PVE_UPLOAD",
            Self::Delete(_) => "VIMG_PVE_DELETE",
            Self::Retry(_) => "VIMG_PVE_RETRY",
            Self::QgaTimeout(_) => "VIMG_PVE_QGA_TIMEOUT",
            Self::TaskFailed { .. } => "VIMG_PVE_TASK_FAILED",
            Self::TaskTimeout(_) => "VIMG_PVE_TASK_TIMEOUT",
            Self::SeedIso(_) => "VIMG_PVE_SEED_ISO",
            Self::Ssh(_) => "VIMG_PVE_SSH",
            Self::StepFailed(_) => "VIMG_PVE_STEP_FAILED",
            Self::SealFailed(_) => "VIMG_PVE_SEAL_FAILED",
            Self::Secret(_) => "VIMG_PVE_SECRET",
            Self::Validation(_) => "VIMG_PVE_VALIDATION",
            Self::Io(_) => "VIMG_PVE_IO",
        }
    }
}

impl From<ProxmoxError> for CoreError {
    fn from(err: ProxmoxError) -> Self {
        match err {
            ProxmoxError::Validation(msg) => Self::Validation(msg),
            ProxmoxError::Secret(msg) => Self::Secret(msg),
            ProxmoxError::Io(io_err) => Self::Io(io_err),
            other => Self::driver(other.code(), other.to_string()),
        }
    }
}

/// Convenience result alias for `vaelimago-proxmox`.
pub type Result<T> = std::result::Result<T, ProxmoxError>;
