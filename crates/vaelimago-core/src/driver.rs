//! `ImageDriver` trait, build context, dry-run planning, and execution result contracts.

use std::path::PathBuf;
use std::sync::Arc;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::cache::{
    CacheIndex, builder_profile_digest_redacted, compute_step_cache_key_redacted, now_unix_secs,
};
use crate::config::{CachePolicy, ImageConfig};
use crate::error::Result;
use crate::secrets::{SecretRedactor, SecretStore, VaultResolver};

/// Cache prediction state for `vimg plan`.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PlanCacheStatus {
    /// Step checkpoint exists and is within TTL.
    CacheHit,
    /// Step must execute (no entry, expired, or invalidated by upstream miss).
    CacheMiss,
    /// Step has `cache: never` or `--no-cache` was passed.
    Bypass,
}

/// Planned step entry displayed by `vimg plan`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PlannedStep {
    /// Step identifier.
    pub id: String,
    /// Human-readable description if present.
    pub description: Option<String>,
    /// Deterministic BLAKE3 cache key.
    pub cache_key: String,
    /// Predicted cache hit/miss status.
    pub status: PlanCacheStatus,
}

/// Computes the deterministic step execution plan for an [`ImageConfig`] without
/// invoking any hypervisor.
pub fn compute_plan(
    config: &ImageConfig,
    cache: &CacheIndex,
    no_cache: bool,
    from_step: Option<&str>,
) -> Result<Vec<PlannedStep>> {
    compute_plan_redacted(config, cache, no_cache, from_step, &SecretRedactor::new())
}

/// Computes the deterministic step execution plan for an [`ImageConfig`] without
/// invoking any hypervisor, scrubbing registered secrets before hashing.
pub fn compute_plan_redacted(
    config: &ImageConfig,
    cache: &CacheIndex,
    no_cache: bool,
    from_step: Option<&str>,
    redactor: &SecretRedactor,
) -> Result<Vec<PlannedStep>> {
    let profile = builder_profile_digest_redacted(config, redactor)?;
    let now = now_unix_secs();
    let mut parent_key = format!(
        "base:{}:{}:{}",
        config.name,
        config.os.as_str(),
        config.arch.as_str()
    );
    let mut upstream_dirty = no_cache;
    let mut planned = Vec::with_capacity(config.steps.len());

    for step in &config.steps {
        if let Some(target) = from_step
            && step.id == target
        {
            upstream_dirty = true;
        }

        let key = compute_step_cache_key_redacted(&parent_key, step, config, &profile, redactor)?;
        let status = if no_cache || step.cache == CachePolicy::Never {
            upstream_dirty = true;
            PlanCacheStatus::Bypass
        } else if !upstream_dirty
            && cache
                .lookup(&key, step.cache, step.ttl_hours, now)
                .is_some()
        {
            PlanCacheStatus::CacheHit
        } else {
            upstream_dirty = true;
            PlanCacheStatus::CacheMiss
        };

        planned.push(PlannedStep {
            id: step.id.clone(),
            description: step.description.clone(),
            cache_key: key.clone(),
            status,
        });
        parent_key = key;
    }

    Ok(planned)
}

/// Runtime options and state shared across driver execution.
pub struct BuildContext {
    /// Validated declarative configuration.
    pub config: ImageConfig,
    /// Ephemeral secret store (zeroized on drop).
    pub secrets: SecretStore,
    /// Shared secret redactor for logs and output.
    pub redactor: SecretRedactor,
    /// Shared vault resolver (`nv://` + `env://`) available to drivers and steps.
    pub resolver: Arc<VaultResolver>,
    /// Step checkpoint cache directory.
    pub cache_dir: PathBuf,
    /// Loaded cache index.
    pub cache: CacheIndex,
    /// Scratch/working directory for this build.
    pub work_dir: PathBuf,
    /// Output directory for produced artifacts and manifest bundle.
    pub output_dir: PathBuf,
    /// Disable cache reads.
    pub no_cache: bool,
    /// Force execution starting from this step ID.
    pub from_step: Option<String>,
    /// Allow bypassing mandatory pre-seal sanitization (marks `sealed: false`).
    pub unsafe_no_seal: bool,
}

/// Primary artifact emitted by a builder driver.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BuiltArtifact {
    /// Path to the output artifact file (or directory for OCI layout).
    pub path: PathBuf,
    /// Artifact format label (`qcow2`, `raw`, `vhdx`, `ova`, `oci-tar`, `proxmox-template`).
    pub format: String,
    /// Size in bytes (when file-backed).
    pub size_bytes: u64,
}

/// Driver execution output consumed by artifact manifest/SBOM/signing pipeline.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BuildResult {
    /// Produced primary artifacts.
    pub artifacts: Vec<BuiltArtifact>,
    /// Whether mandatory sealing completed cleanly.
    pub sealed: bool,
    /// Optional target-specific coordinates (e.g. Proxmox `node`/`vmid`/`templateName`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_ref: Option<serde_json::Value>,
    /// Guest package inventory discovered pre-seal (for `CycloneDX` SBOM).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub packages: Vec<PackageRecord>,
}

/// Guest OS package record included in `CycloneDX` SBOM output.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PackageRecord {
    /// Package name.
    pub name: String,
    /// Package version.
    pub version: String,
    /// Package manager / ecosystem (`deb`, `rpm`, `apk`, `msi`, `neoget`).
    pub ecosystem: String,
}

/// Target hypervisor / container driver interface.
#[async_trait]
pub trait ImageDriver: Send + Sync {
    /// Canonical driver identifier (`kvm`, `proxmox`, `hyperv`, `virtualbox`, `container`).
    fn name(&self) -> &'static str;

    /// Performs target-specific preflight checks without allocating VMs.
    fn validate(&self, config: &ImageConfig) -> Result<()>;

    /// Executes the full build pipeline (seed ISO -> boot -> SSH provision -> seal -> export).
    async fn build(&self, ctx: &mut BuildContext) -> Result<BuildResult>;
}
