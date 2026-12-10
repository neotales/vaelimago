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
            if let Ok(quoted) = serde_json::to_string(raw) {
                let quoted = Zeroizing::new(quoted);
                let inner = quoted
                    .strip_prefix('"')
                    .and_then(|s| s.strip_suffix('"'))
                    .unwrap_or(quoted.as_str());
                if inner != raw && !inner.is_empty() && !guard.iter().any(|s| s.as_str() == inner) {
                    guard.push(Zeroizing::new(inner.to_owned()));
                }
            }
            if raw.contains('\'') {
                let yaml_sq = Zeroizing::new(raw.replace('\'', "''"));
                if yaml_sq.as_str() != raw && !guard.iter().any(|s| s.as_str() == yaml_sq.as_str())
                {
                    guard.push(yaml_sq);
                }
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
            if !secret.is_empty() {
                if out.contains(secret) {
                    out = out.replace(secret, "[REDACTED]");
                }
                if secret.contains('\n') {
                    out = redact_multiline_indented(&out, secret);
                }
            }
        }
        out
    }
}

fn redact_multiline_indented(input: &str, secret: &str) -> String {
    let lines: Vec<&str> = secret
        .split('\n')
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
        .collect();
    if lines.len() < 2 || lines[0].is_empty() {
        return input.to_owned();
    }

    let mut out = String::with_capacity(input.len());
    let mut cursor = 0_usize;
    let first = lines[0];

    while let Some(rel_idx) = input[cursor..].find(first) {
        let match_start = cursor + rel_idx;
        let mut pos = match_start + first.len();
        let mut matched = true;

        for line in &lines[1..] {
            if input[pos..].starts_with("\r\n") {
                pos += 2;
            } else if input[pos..].starts_with('\n') {
                pos += 1;
            } else {
                matched = false;
                break;
            }
            if !line.is_empty() {
                while let Some(b) = input.as_bytes().get(pos)
                    && matches!(*b, b' ' | b'\t')
                {
                    pos += 1;
                }
                if input[pos..].starts_with(line) {
                    pos += line.len();
                } else {
                    matched = false;
                    break;
                }
            }
        }

        if matched {
            out.push_str(&input[cursor..match_start]);
            out.push_str("[REDACTED]");
            cursor = pos;
        } else {
            let step = input[match_start..]
                .chars()
                .next()
                .map_or(1, char::len_utf8);
            out.push_str(&input[cursor..match_start + step]);
            cursor = match_start + step;
        }
    }
    out.push_str(&input[cursor..]);
    out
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
