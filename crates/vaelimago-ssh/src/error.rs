//! Structured error types for `vaelimago-ssh`.

use thiserror::Error;

/// Error returned by SSH certificate issuance, SSH/SFTP communication, reboot tracking, or sealing.
#[derive(Debug, Error)]
pub enum SshError {
    /// Ephemeral key or certificate generation/verification failed.
    #[error("[VIMG_SSH_CERT] SSH certificate error: {0}")]
    Certificate(String),

    /// Connection or authentication over `neotales-ssh` failed.
    #[error("[VIMG_SSH_CONNECT] SSH connection/auth error: {0}")]
    Connect(String),

    /// Remote command execution failed or returned a non-zero exit status.
    #[error("[VIMG_SSH_EXEC] remote command failed (exit {exit_code}): {message}")]
    Exec {
        /// Process exit code returned by remote `sshd`.
        exit_code: u32,
        /// Redacted output or diagnostic context.
        message: String,
    },

    /// SFTP file transfer failed.
    #[error("[VIMG_SFTP] SFTP error: {0}")]
    Sftp(String),

    /// Guest reboot timed out or failed boot-ID verification.
    #[error("[VIMG_REBOOT] reboot error: {0}")]
    Reboot(String),

    /// Pre-seal guest sanitization failed.
    #[error("[VIMG_SEAL] seal error: {0}")]
    Seal(String),

    /// I/O failure.
    #[error("[VIMG_SSH_IO] I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Convenience result alias for `vaelimago-ssh`.
pub type Result<T> = std::result::Result<T, SshError>;
