//! Synchronous-isolated `VaelJS` Lite evaluator converting `.vts`/`.ts`/`.js`
//! recipes into validated [`ImageConfig`] + [`SecretStore`] + [`SecretRedactor`].
//!
//! The `QuickJS` runtime is dropped before this function returns — no JS runtime
//! executes during the VM/container build phase.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex};

use serde_json::{Map, Number, Value};
use vaelimago_core::{ImageConfig, SecretRedactor, SecretStore, VaultResolver, validate_config};
use vaeljs_lite_core::{Runtime, RuntimeOptions};
use vaeljs_manifest::{ImportResolver, discover_manifest};
use vaeljs_module_policy::host::HostValue;

use crate::error::{JsConfigError, Result};
use crate::modules::{EvalSecretState, build_imago_host_modules};

/// Options controlling `.vts`/`.ts`/`.js` recipe evaluation.
#[derive(Default)]
pub struct EvalOptions {
    /// Variables injected into `ctx.vars` when default export is a function.
    pub vars: BTreeMap<String, String>,
    /// Target OS label passed to `ctx.os`.
    pub host_os: Option<String>,
    /// Target arch label passed to `ctx.arch`.
    pub host_arch: Option<String>,
    /// Optional pre-configured [`VaultResolver`] (for KeePass/age/custom vaults).
    pub vault_resolver: Option<Arc<VaultResolver>>,
    /// Offline mode (disables remote network fetches).
    pub offline: bool,
    /// Enforce frozen `vael.lock` resolution when remote imports are used.
    pub frozen_lockfile: bool,
}

/// Output of evaluating a JS/TS recipe: canonical Rust [`ImageConfig`] + secrets.
#[derive(Debug)]
pub struct EvaluatedRecipe {
    /// Validated declarative [`ImageConfig`].
    pub config: ImageConfig,
    /// Secrets resolved during evaluation (zeroized on drop).
    pub secrets: SecretStore,
    /// Redactor containing all resolved secrets.
    pub redactor: SecretRedactor,
}

/// Evaluates a `.vts`, `.ts`, `.mts`, `.js`, `.mjs`, or `.vjs` recipe file into an [`EvaluatedRecipe`].
pub fn evaluate_recipe(path: &Path, options: EvalOptions) -> Result<EvaluatedRecipe> {
    let canonical = std::fs::canonicalize(path)?;
    let parent = canonical
        .parent()
        .ok_or_else(|| JsConfigError::Eval("recipe path has no parent directory".to_owned()))?
        .to_path_buf();

    // Run VaelJS Lite on a dedicated clean OS thread so callers inside an active
    // Tokio runtime never hit `Error::BlockingInAsyncContext`, and drop the JS
    // engine completely before returning.
    let handle = std::thread::spawn(move || evaluate_on_clean_thread(&canonical, &parent, options));
    handle
        .join()
        .map_err(|_| JsConfigError::Eval("VaelJS evaluator thread panicked".to_owned()))?
}

fn evaluate_on_clean_thread(
    recipe_path: &Path,
    recipe_dir: &Path,
    options: EvalOptions,
) -> Result<EvaluatedRecipe> {
    let redactor = SecretRedactor::new();
    let resolver = options
        .vault_resolver
        .unwrap_or_else(|| Arc::new(VaultResolver::new()));
    let secret_state = EvalSecretState::with_resolver(resolver, redactor.clone());
    let captured_export: Arc<Mutex<Option<HostValue>>> = Arc::new(Mutex::new(None));

    let host_modules = build_imago_host_modules(secret_state.clone(), Arc::clone(&captured_export));

    let mut rt_opts = RuntimeOptions::new()
        .with_host_modules(host_modules)
        .with_offline(options.offline)
        .with_frozen_lockfile(options.frozen_lockfile);

    if let Ok(Some(discovered)) = discover_manifest(recipe_dir, None) {
        let import_resolver = ImportResolver::from_manifest(&discovered);
        rt_opts = rt_opts.with_import_resolver(import_resolver);
    }

    let mut runtime = Runtime::with_options(rt_opts).map_err(|e| {
        JsConfigError::HostModule(format!("failed initializing VaelJS runtime: {e}"))
    })?;

    // Import the recipe relative to `wrapper_name` (both sit in `recipe_dir`),
    // avoiding `file://\\?\C:\...` canonical path issues on Windows.
    let file_name = recipe_path
        .file_name()
        .ok_or_else(|| JsConfigError::Eval("recipe path has no file name".to_owned()))?
        .to_string_lossy();
    let relative_import = format!("./{file_name}");

    let ctx_vars_json =
        serde_json::to_string(&options.vars).map_err(|e| JsConfigError::Eval(e.to_string()))?;
    let host_os = options
        .host_os
        .unwrap_or_else(|| std::env::consts::OS.to_owned());
    let host_arch = options
        .host_arch
        .unwrap_or_else(|| std::env::consts::ARCH.to_owned());

    let wrapper_source = format!(
        r#"import {{ __capture }} from "vael:imago-internal";
import * as recipe from {url_json};

const ctx = {{
  vars: {ctx_vars_json},
  os: {os_json},
  arch: {arch_json},
}};

const exported = recipe.default;
const resolved = typeof exported === "function" ? await exported(ctx) : exported;
__capture(resolved);
"#,
        url_json = serde_json::to_string(&relative_import)
            .map_err(|e| JsConfigError::Eval(e.to_string()))?,
        os_json =
            serde_json::to_string(&host_os).map_err(|e| JsConfigError::Eval(e.to_string()))?,
        arch_json =
            serde_json::to_string(&host_arch).map_err(|e| JsConfigError::Eval(e.to_string()))?,
    );

    let wrapper_name = recipe_dir.join("__vimg_eval_bootstrap__.mjs");
    let wrapper_id = wrapper_name.to_string_lossy().into_owned();
    runtime
        .run_source(&wrapper_id, &wrapper_source)
        .map_err(|e| JsConfigError::Eval(redactor.redact(&e.to_string())))?;

    // Explicitly drop the QuickJS runtime before converting & validating ImageConfig.
    drop(runtime);

    let raw_val = captured_export
        .lock()
        .map_err(|_| JsConfigError::Eval("capture lock poisoned".to_owned()))?
        .take()
        .ok_or_else(|| {
            JsConfigError::Schema(
                "recipe must have a `default` export returning an ImageConfig".to_owned(),
            )
        })?;

    let json_val = host_value_to_json(raw_val)?;
    let config: ImageConfig = serde_json::from_value(json_val)
        .map_err(|e| JsConfigError::Schema(redactor.redact(&e.to_string())))?;
    validate_config(&config)?;

    let secrets = secret_state
        .store
        .lock()
        .map_err(|_| JsConfigError::Eval("secret store lock poisoned".to_owned()))?
        .clone();

    Ok(EvaluatedRecipe {
        config,
        secrets,
        redactor,
    })
}

/// Converts a [`HostValue`] tree into [`serde_json::Value`].
pub fn host_value_to_json(val: HostValue) -> Result<Value> {
    match val {
        HostValue::Undefined | HostValue::Null => Ok(Value::Null),
        HostValue::Bool(b) => Ok(Value::Bool(b)),
        HostValue::Int(i) => Ok(Value::Number(Number::from(i))),
        HostValue::Float(f) => Number::from_f64(f)
            .map(Value::Number)
            .ok_or_else(|| JsConfigError::Schema("non-finite float in ImageConfig".to_owned())),
        HostValue::BigInt(bi) => bi
            .to_i64()
            .map(|n| Value::Number(Number::from(n)))
            .ok_or_else(|| JsConfigError::Schema("BigInt out of JSON i64 range".to_owned())),
        HostValue::String(s) => Ok(Value::String(s)),
        HostValue::Bytes(_) => Err(JsConfigError::Schema(
            "raw Uint8Array/Bytes cannot be serialized directly into ImageConfig".to_owned(),
        )),
        HostValue::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                if !matches!(item, HostValue::Undefined) {
                    out.push(host_value_to_json(item)?);
                }
            }
            Ok(Value::Array(out))
        }
        HostValue::Object(entries) => {
            let mut map = Map::new();
            for (k, v) in entries {
                if !matches!(v, HostValue::Undefined) {
                    map.insert(k, host_value_to_json(v)?);
                }
            }
            Ok(Value::Object(map))
        }
        HostValue::Function(_) => Err(JsConfigError::Schema(
            "JavaScript functions are not allowed inside declarative ImageConfig; steps must be declarative data"
                .to_owned(),
        )),
    }
}
