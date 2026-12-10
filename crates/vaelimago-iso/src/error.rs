//! Error types for `vaelimago-iso`.

use thiserror::Error;

/// Error returned during seed ISO assembly or offline disk inspection.
#[derive(Debug, Error)]
pub enum IsoError {
    /// Failed to construct or read ISO 9660 filesystem tree.
    #[error("[VIMG_ISO_BUILD] ISO assembly error: {0}")]
    Iso(String),

    /// Offline disk inspection (`imago`, `gptman`, `fatfs`, `vhdx`) failed.
    #[error("[VIMG_DISK_INSPECT] disk inspection error: {0}")]
    Inspect(String),

    /// SSH key/cert encoding failed while preparing seed metadata.
    #[error("[VIMG_ISO_SSH] seed SSH error: {0}")]
    Ssh(#[from] vaelimago_ssh::SshError),

    /// I/O error.
    #[error("[VIMG_ISO_IO] I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Convenience result alias for `vaelimago-iso`.
pub type Result<T> = std::result::Result<T, IsoError>;
