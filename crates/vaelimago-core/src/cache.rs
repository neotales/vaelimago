//! Deterministic BLAKE3 step cache keying and local checkpoint index.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::config::{CachePolicy, ImageConfig, StepSpec};
use crate::error::{CoreError, Result};
use crate::secrets::SecretRedactor;

const CACHE_SCHEMA_V1: &[u8] = b"vaelimago.cache.v1\0";

/// Computes a deterministic BLAKE3 digest representing the builder hardware/profile.
///
/// Explicitly excludes ephemeral SSH keys, vault secret values, and runtime-only endpoints.
pub fn builder_profile_digest(config: &ImageConfig) -> Result<String> {
    builder_profile_digest_redacted(config, &SecretRedactor::new())
}

/// Computes a deterministic BLAKE3 digest representing the builder hardware/profile,
/// scrubbing any secrets registered in `redactor` before hashing.
pub fn builder_profile_digest_redacted(
    config: &ImageConfig,
    redactor: &SecretRedactor,
) -> Result<String> {
    let serialized = serde_json::to_string(&serde_json::json!({
        "schemaVersion": config.schema_version,
        "os": config.os,
        "arch": config.arch,
        "builder": config.builder,
    }))
    .map_err(|e| CoreError::Cache(e.to_string()))?;
    let scrubbed = redactor.redact(&serialized);
    let hash = blake3::hash(scrubbed.as_bytes());
    Ok(hash.to_hex().to_string())
}

/// Computes the deterministic cache key for a single step chained onto `parent_key`.
///
/// Ephemeral SSH keys and resolved secret values are intentionally excluded.
pub fn compute_step_cache_key(
    parent_key: &str,
    step: &StepSpec,
    config: &ImageConfig,
    profile_digest: &str,
) -> Result<String> {
    compute_step_cache_key_redacted(
        parent_key,
        step,
        config,
        profile_digest,
        &SecretRedactor::new(),
    )
}

/// Computes the deterministic cache key for a single step chained onto `parent_key`,
/// scrubbing any secrets registered in `redactor` before hashing.
pub fn compute_step_cache_key_redacted(
    parent_key: &str,
    step: &StepSpec,
    config: &ImageConfig,
    profile_digest: &str,
    redactor: &SecretRedactor,
) -> Result<String> {
    let step_json_raw = serde_json::to_string(&serde_json::json!({
        "id": step.id,
        "env": step.env,
        "secretEnvKeys": step.secret_env.keys().collect::<Vec<_>>(),
        "kind": step.kind,
    }))
    .map_err(|e| CoreError::Cache(e.to_string()))?;
    let step_json = redactor.redact(&step_json_raw);

    let mut hasher = blake3::Hasher::new();
    hasher.update(CACHE_SCHEMA_V1);
    hasher.update(parent_key.as_bytes());
    hasher.update(b"\0");
    hasher.update(step.id.as_bytes());
    hasher.update(b"\0");
    hasher.update(step_json.as_bytes());
    hasher.update(b"\0");
    hasher.update(config.os.as_str().as_bytes());
    hasher.update(b":");
    hasher.update(config.arch.as_str().as_bytes());
    hasher.update(b"\0");
    hasher.update(profile_digest.as_bytes());
    Ok(hasher.finalize().to_hex().to_string())
}

/// A single cached step checkpoint entry.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CacheEntry {
    /// BLAKE3 step cache key.
    pub key: String,
    /// Image name that produced this checkpoint.
    pub image_name: String,
    /// Step ID.
    pub step_id: String,
    /// Builder kind (`kvm`, `proxmox`, `hyperv`, `virtualbox`, `container`).
    pub builder: String,
    /// Artifact/snapshot/QCOW2 overlay reference for this checkpoint.
    pub checkpoint_ref: String,
    /// Unix epoch seconds when this entry was recorded.
    pub created_unix: u64,
    /// Optional size in bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size_bytes: Option<u64>,
}

/// Persistent local step checkpoint index (`index.json`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CacheIndex {
    /// Entries keyed by BLAKE3 `step_cache_key`.
    pub entries: BTreeMap<String, CacheEntry>,
}

impl CacheIndex {
    /// Returns the default Neotales cache directory (`~/.cache/neotales/vaelimago`).
    #[must_use]
    pub fn default_cache_dir() -> PathBuf {
        if let Ok(xdg) = std::env::var("XDG_CACHE_HOME")
            && !xdg.is_empty()
        {
            return PathBuf::from(xdg).join("neotales").join("vaelimago");
        }
        if let Ok(home) = std::env::var("HOME")
            && !home.is_empty()
        {
            return PathBuf::from(home)
                .join(".cache")
                .join("neotales")
                .join("vaelimago");
        }
        std::env::temp_dir()
            .join("neotales")
            .join("vaelimago-cache")
    }

    /// Loads `index.json` from `cache_dir`, returning an empty index if missing.
    pub fn load(cache_dir: &Path) -> Result<Self> {
        let path = cache_dir.join("index.json");
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw = std::fs::read_to_string(&path)?;
        serde_json::from_str(&raw)
            .map_err(|e| CoreError::Cache(format!("invalid cache index: {e}")))
    }

    /// Persists `index.json` atomically into `cache_dir`.
    pub fn save(&self, cache_dir: &Path) -> Result<()> {
        std::fs::create_dir_all(cache_dir)?;
        let path = cache_dir.join("index.json");
        let tmp = cache_dir.join("index.json.tmp");
        let data = serde_json::to_vec_pretty(self).map_err(|e| CoreError::Cache(e.to_string()))?;
        std::fs::write(&tmp, data)?;
        std::fs::rename(&tmp, &path)?;
        Ok(())
    }

    /// Looks up a cache entry honoring `CachePolicy` and optional `ttl_hours`.
    #[must_use]
    pub fn lookup(
        &self,
        key: &str,
        policy: CachePolicy,
        ttl_hours: Option<u64>,
        now_unix: u64,
    ) -> Option<&CacheEntry> {
        if policy == CachePolicy::Never {
            return None;
        }
        let entry = self.entries.get(key)?;
        if policy == CachePolicy::Auto
            && let Some(ttl) = ttl_hours
        {
            let max_age = ttl.saturating_mul(3600);
            if now_unix.saturating_sub(entry.created_unix) > max_age {
                return None;
            }
        }
        Some(entry)
    }

    /// Records a checkpoint entry.
    pub fn record(&mut self, entry: CacheEntry) {
        self.entries.insert(entry.key.clone(), entry);
    }

    /// Removes all entries and returns how many were removed.
    pub fn clear(&mut self) -> usize {
        let n = self.entries.len();
        self.entries.clear();
        n
    }
}

/// Current Unix timestamp in seconds.
#[must_use]
#[allow(clippy::cast_sign_loss)]
pub fn now_unix_secs() -> u64 {
    let ts = OffsetDateTime::now_utc().unix_timestamp();
    if ts < 0 { 0 } else { ts as u64 }
}
