//! Error types for `vaelimago-js`.

use thiserror::Error;

/// Error returned while evaluating a `.vts`/`.ts`/`.js` recipe into [`vaelimago_core::ImageConfig`].
#[derive(Debug, Error)]
pub enum JsConfigError {
    /// Host module registration or validation failed.
    #[error("[VIMG_JS_HOST] host module error: {0}")]
    HostModule(String),

    /// `VaelJS` evaluation threw or failed to load the recipe.
    #[error("[VIMG_JS_EVAL] recipe evaluation error: {0}")]
    Eval(String),

    /// Recipe default export did not produce a valid `ImageConfig`.
    #[error("[VIMG_JS_SCHEMA] invalid ImageConfig returned by recipe: {0}")]
    Schema(String),

    /// Core validation or vault secret resolution failed.
    #[error(transparent)]
    Core(#[from] vaelimago_core::CoreError),

    /// Filesystem I/O error.
    #[error("[VIMG_JS_IO] I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Convenience result alias for `vaelimago-js`.
pub type Result<T> = std::result::Result<T, JsConfigError>;
