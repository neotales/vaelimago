//! Core configuration IR, parsing (JSON/YAML/TOML), schema generation,
//! BLAKE3 step caching, vault secret resolution/redaction, and signed artifacts
//! for Vaelimago (`vimg`).

pub mod artifacts;
pub mod cache;
pub mod config;
pub mod driver;
pub mod error;
pub mod format;
pub mod secrets;
pub mod validate;

pub use artifacts::{
    ArtifactEntry, BuildManifest, CHECKSUMS_FILENAME, DetachedSignature, MANIFEST_FILENAME,
    MANIFEST_SIG_FILENAME, SBOM_FILENAME, emit_artifact_bundle, generate_signing_keypair,
    hash_file, parse_signing_key, verify_manifest_bundle,
};
pub use cache::{
    CacheEntry, CacheIndex, builder_profile_digest, compute_step_cache_key, now_unix_secs,
};
pub use config::{
    ArtifactConfig, BuilderConfig, CachePolicy, CloudStubConfig, ContainerBuilderConfig,
    ContainerBuilderMode, ContainerExecConfig, ContainerOutputFormat, ContainerRuntimeKind,
    DiskFormat, ExecutionMode, FirmwareKind, GuestArch, GuestOs, GuestRuntimeSpec,
    GuestScriptEntry, GuestToolKind, HypervBuilderConfig, ImageConfig, KvmAccel, KvmBuilderConfig,
    LinuxSeedConfig, ProxmoxBuilderConfig, SCHEMA_VERSION_V1, SealConfig, SeedConfig,
    SeedUserConfig, SeedWriteFile, SshAuthMode, SshConfig, StepKind, StepSpec, VaelhearthAction,
    VirtualboxBuilderConfig, VirtualboxExportFormat, WindowsDiskLayout, WindowsOpensshMode,
    WindowsSeedConfig,
};
pub use driver::{
    BuildContext, BuildResult, BuiltArtifact, ImageDriver, PackageRecord, PlanCacheStatus,
    PlannedStep, compute_plan,
};
pub use error::{CoreError, Result};
pub use format::{ConfigFormat, generate_json_schema, parse_config, render_config};
pub use secrets::{SecretRedactor, SecretStore, VaultResolver, validate_vault_uri};
pub use validate::validate_config;
