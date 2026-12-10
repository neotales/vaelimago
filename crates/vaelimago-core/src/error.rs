//! Structured error types and `VIMG_*` error codes for Vaelimago.

use thiserror::Error;

/// Canonical error type returned by `vaelimago-core` and driver crates.
#[derive(Debug, Error)]
pub enum CoreError {
    /// Failed to parse configuration file or input stream.
    #[error("[{code}] configuration parse error: {message}")]
    Parse {
        /// Structured `VIMG_*` code.
        code: &'static str,
        /// Human-readable reason.
        message: String,
    },

    /// Configuration failed semantic validation.
    #[error("[VIMG_VALIDATION_ERROR] validation failed: {0}")]
    Validation(String),

    /// Secret resolution or vault operation failed.
    #[error("[VIMG_SECRET_ERROR] secret error: {0}")]
    Secret(String),

    /// Cache index or checkpoint operation failed.
    #[error("[VIMG_CACHE_ERROR] cache error: {0}")]
    Cache(String),

    /// Requested builder is planned for a future wave or unsupported on this host.
    #[error("[{code}] {message}")]
    Driver {
        /// Structured `VIMG_*` code.
        code: &'static str,
        /// Human-readable reason.
        message: String,
    },

    /// Artifact signing or verification failed.
    #[error("[VIMG_ARTIFACT_ERROR] artifact error: {0}")]
    Artifact(String),

    /// Underlying filesystem or I/O error.
    #[error("[VIMG_IO_ERROR] I/O error: {0}")]
    Io(#[from] std::io::Error),
}

impl CoreError {
    /// Returns the structured `VIMG_*` code associated with this error.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Parse { code, .. } | Self::Driver { code, .. } => code,
            Self::Validation(_) => "VIMG_VALIDATION_ERROR",
            Self::Secret(_) => "VIMG_SECRET_ERROR",
            Self::Cache(_) => "VIMG_CACHE_ERROR",
            Self::Artifact(_) => "VIMG_ARTIFACT_ERROR",
            Self::Io(_) => "VIMG_IO_ERROR",
        }
    }

    /// Creates a parse error with an explicit `VIMG_*` code.
    #[must_use]
    pub fn parse(code: &'static str, message: impl Into<String>) -> Self {
        Self::Parse {
            code,
            message: message.into(),
        }
    }

    /// Creates a driver error with an explicit `VIMG_*` code.
    #[must_use]
    pub fn driver(code: &'static str, message: impl Into<String>) -> Self {
        Self::Driver {
            code,
            message: message.into(),
        }
    }
}

/// Convenience result alias for `vaelimago-core`.
pub type Result<T> = std::result::Result<T, CoreError>;
