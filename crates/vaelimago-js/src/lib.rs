//! Embedded `VaelJS` Lite configuration generator evaluating `.vts`/`.ts`/`.js`
//! recipes into validated [`vaelimago_core::ImageConfig`] + [`vaelimago_core::SecretStore`].

pub mod error;
pub mod eval;
pub mod modules;

pub use error::{JsConfigError, Result};
pub use eval::{EvalOptions, EvaluatedRecipe, evaluate_recipe, host_value_to_json};
pub use modules::{EvalSecretState, build_imago_host_modules};
