//! Ephemeral build-time secret resolution, `Zeroizing` storage, and log redaction.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use neotales_vaults::{Registry, Resource, VaultUri};
use zeroize::Zeroizing;

use crate::error::{CoreError, Result};

/// Validates a secret reference URI (`nv://vault/{secrets|certs|keys}/name[/version]` or `env://VAR`).
pub fn validate_vault_uri(uri: &str) -> Result<()> {
    if let Some(var) = uri.strip_prefix("env://") {
        if var.trim().is_empty() || !var.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            return Err(CoreError::Validation(format!(
                "invalid env secret URI `{uri}`"
            )));
        }
        return Ok(());
    }
    uri.parse::<VaultUri>().map(|_| ()).map_err(|e| {
        CoreError::Validation(format!(
            "invalid vault URI `{uri}` ({e}); expected nv://<vault>/secrets/<name> or env://<VAR>"
        ))
    })
}

/// Thread-safe secret redactor that scrubs raw and base64-encoded secret values
/// from logs, error messages, and exported manifests.
#[derive(Clone, Default)]
pub struct SecretRedactor {
    secrets: Arc<Mutex<Vec<Zeroizing<String>>>>,
}

impl std::fmt::Debug for SecretRedactor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let count = self.secrets.lock().map_or(0, |g| g.len());
        f.debug_struct("SecretRedactor")
            .field("registered_count", &count)
            .finish()
    }
}

impl SecretRedactor {
    /// Creates an empty [`SecretRedactor`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a secret value (non-empty) for automatic redaction.
    pub fn register(&self, secret: impl AsRef<str>) {
        let raw = secret.as_ref();
        if raw.is_empty() {
            return;
        }
        if let Ok(mut guard) = self.secrets.lock() {
            if !guard.iter().any(|s| s.as_str() == raw) {
                guard.push(Zeroizing::new(raw.to_owned()));
            }
            let b64 = BASE64_STD.encode(raw.as_bytes());
            if b64.len() >= 6 && !guard.iter().any(|s| s.as_str() == b64) {
                guard.push(Zeroizing::new(b64));
            }
        }
    }

    /// Replaces any registered secret substring with `[REDACTED]`.
    #[must_use]
    pub fn redact(&self, input: &str) -> String {
        let Ok(guard) = self.secrets.lock() else {
            return input.to_owned();
        };
        let mut out = input.to_owned();
        // Sort longest-first so shorter substrings do not partially mask longer tokens.
        let mut sorted: Vec<&str> = guard.iter().map(|s| s.as_str()).collect();
        sorted.sort_by_key(|s| std::cmp::Reverse(s.len()));
        for secret in sorted {
            if !secret.is_empty() && out.contains(secret) {
                out = out.replace(secret, "[REDACTED]");
            }
        }
        out
    }
}

/// Ephemeral RAM-only store of resolved secrets keyed by URI or logical name.
#[derive(Default, Clone)]
pub struct SecretStore {
    values: BTreeMap<String, Zeroizing<String>>,
}

impl std::fmt::Debug for SecretStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let keys: Vec<&str> = self.values.keys().map(String::as_str).collect();
        f.debug_struct("SecretStore").field("keys", &keys).finish()
    }
}

impl SecretStore {
    /// Creates an empty [`SecretStore`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts a secret value and registers it with `redactor`.
    pub fn insert(
        &mut self,
        uri: impl Into<String>,
        value: Zeroizing<String>,
        redactor: &SecretRedactor,
    ) {
        redactor.register(value.as_str());
        self.values.insert(uri.into(), value);
    }

    /// Looks up a previously resolved secret by URI.
    #[must_use]
    pub fn get(&self, uri: &str) -> Option<&Zeroizing<String>> {
        self.values.get(uri)
    }

    /// Returns true if a secret is already cached for `uri`.
    #[must_use]
    pub fn contains(&self, uri: &str) -> bool {
        self.values.contains_key(uri)
    }
}

/// Resolves `nv://` URIs via `neotales-vaults::Registry` and `env://VAR` bindings.
pub struct VaultResolver {
    registry: Registry,
    allow_env_fallback: bool,
}

impl Default for VaultResolver {
    fn default() -> Self {
        Self::new()
    }
}

impl VaultResolver {
    /// Creates a new [`VaultResolver`] backed by an empty [`Registry`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            registry: Registry::new(),
            allow_env_fallback: true,
        }
    }

    /// Exposes the underlying `neotales_vaults::Registry` for registering vault providers.
    pub fn registry_mut(&mut self) -> &mut Registry {
        &mut self.registry
    }

    /// Resolves a secret URI (`nv://...` or `env://...`) or literal string (returned unchanged if not a URI).
    pub fn resolve_value(
        &self,
        spec: &str,
        store: &mut SecretStore,
        redactor: &SecretRedactor,
    ) -> Result<Zeroizing<String>> {
        if let Some(existing) = store.get(spec) {
            return Ok(existing.clone());
        }
        if let Some(var_name) = spec.strip_prefix("env://") {
            if !self.allow_env_fallback {
                return Err(CoreError::Secret(format!(
                    "env:// secret resolution is disabled for `{spec}`"
                )));
            }
            let val = std::env::var(var_name).map_err(|_| {
                CoreError::Secret(format!("environment variable `{var_name}` is not set"))
            })?;
            let wrapped = Zeroizing::new(val);
            store.insert(spec.to_owned(), wrapped.clone(), redactor);
            return Ok(wrapped);
        }

        if spec.starts_with("nv://") {
            let parsed: VaultUri = spec
                .parse()
                .map_err(|e| CoreError::Secret(format!("invalid vault URI `{spec}`: {e}")))?;

            // Convenience: if vault is literally `env` and not registered in Registry, read env var.
            if parsed.vault == "env" && !self.registry.contains("env") && self.allow_env_fallback {
                let val = std::env::var(&parsed.name).map_err(|_| {
                    CoreError::Secret(format!(
                        "environment variable `{}` (from `{spec}`) is not set",
                        parsed.name
                    ))
                })?;
                let wrapped = Zeroizing::new(val);
                store.insert(spec.to_owned(), wrapped.clone(), redactor);
                return Ok(wrapped);
            }

            let resource = self
                .registry
                .get_uri(spec)
                .map_err(|e| CoreError::Secret(format!("failed to resolve `{spec}`: {e}")))?;
            let secret_str = match resource {
                Resource::Secret(resp) => {
                    let bytes = resp.value.expose();
                    let text = std::str::from_utf8(bytes).map_err(|_| {
                        CoreError::Secret(format!("secret `{spec}` is not valid UTF-8"))
                    })?;
                    Zeroizing::new(text.to_owned())
                }
                Resource::Certificate(resp) => {
                    let text = std::str::from_utf8(&resp.value.data).map_err(|_| {
                        CoreError::Secret(format!("certificate `{spec}` is not valid UTF-8"))
                    })?;
                    Zeroizing::new(text.to_owned())
                }
                Resource::Key(resp) => {
                    let key_val = resp.value.private_key.ok_or_else(|| {
                        CoreError::Secret(format!(
                            "vault key `{spec}` has no exportable private key material"
                        ))
                    })?;
                    let text = std::str::from_utf8(key_val.expose()).map_err(|_| {
                        CoreError::Secret(format!("vault key `{spec}` is not valid UTF-8"))
                    })?;
                    Zeroizing::new(text.to_owned())
                }
            };
            store.insert(spec.to_owned(), secret_str.clone(), redactor);
            return Ok(secret_str);
        }

        // Literal non-URI value.
        Ok(Zeroizing::new(spec.to_owned()))
    }
}
