//! Vaelimago (`vimg`) CLI binary for recipe evaluation (`VaelJS`), declarative
//! config validation/rendering (`JSON`, `YAML`, `TOML`), cloud-init & Windows
//! seed ISO tooling, deterministic step planning, VM/container builds, and
//! Ed25519 manifest signing/verification.

#![forbid(unsafe_code)]

use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use clap::{Parser, Subcommand};
use tracing::info;
use vaelimago_container::ContainerDriver;
use vaelimago_core::{
    BuildContext, BuilderConfig, CacheIndex, ConfigFormat, ContainerBuilderMode,
    ContainerExecConfig, CoreError, ExecutionMode, ImageConfig, ImageDriver, PlanCacheStatus,
    Result, SecretRedactor, SecretStore, VaultResolver, compute_plan_redacted,
    emit_artifact_bundle_redacted, generate_json_schema, generate_signing_keypair, parse_config,
    render_config, validate_config, verify_manifest_bundle,
};
use vaelimago_dts::emit_types_dir;
use vaelimago_hyperv::HypervDriver;
use vaelimago_iso::{
    inspect_image, render_seed_to_dir, validate_seed_file, write_seed_iso_for_build,
};
use vaelimago_js::{EvalOptions, evaluate_recipe};
use vaelimago_kvm::KvmDriver;
use vaelimago_proxmox::ProxmoxDriver;
use vaelimago_ssh::EphemeralBuildIdentity;
use vaelimago_virtualbox::VirtualboxDriver;

#[derive(Debug, Parser)]
#[command(
    name = "vimg",
    version,
    about = "Vaelimago: Rust & VaelJS VM, disk, and container image builder"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Validate a recipe (`.vts`/`.ts`/`.js`) or declarative config (`json`/`yaml`/`toml`, or `-` for stdin).
    Validate {
        /// Recipe or declarative config file path (use `-` for stdin).
        input: String,
        /// Force declarative format (`json`, `yaml`, `toml`) when reading stdin or non-standard filenames.
        #[arg(short, long)]
        format: Option<String>,
        /// Also run host/target driver preflight checks (requires target hypervisor/runtime tools).
        #[arg(long)]
        preflight: bool,
        /// Recipe variables passed to `ctx.vars` (`KEY=VALUE`).
        #[arg(long = "var", value_parser = parse_kv)]
        vars: Vec<(String, String)>,
        /// Disable remote network fetches during JS recipe evaluation.
        #[arg(long)]
        offline: bool,
        /// Require locked remote imports in `vael.lock`.
        #[arg(long)]
        frozen_lockfile: bool,
    },
    /// Evaluate a `.vts`/`.ts`/`.js` recipe (or parse a config) and emit canonical JSON, YAML, or TOML.
    Render {
        /// Recipe or declarative config file path (use `-` for stdin).
        input: String,
        /// Output format (`json`, `yaml`, `toml`).
        #[arg(short, long, default_value = "json")]
        format: String,
        /// Force input format (`json`, `yaml`, `toml`) for stdin or non-standard filenames.
        #[arg(long)]
        input_format: Option<String>,
        /// Write rendered configuration to a file instead of stdout.
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Recipe variables passed to `ctx.vars` (`KEY=VALUE`).
        #[arg(long = "var", value_parser = parse_kv)]
        vars: Vec<(String, String)>,
        /// Disable remote network fetches during JS recipe evaluation.
        #[arg(long)]
        offline: bool,
        /// Require locked remote imports in `vael.lock`.
        #[arg(long)]
        frozen_lockfile: bool,
        /// Emit resolved `getSecret(...)` values in plaintext instead of redacting them.
        #[arg(long)]
        allow_plaintext_secrets: bool,
    },
    /// Compute the deterministic BLAKE3 step execution & cache plan without running a hypervisor.
    Plan {
        /// Recipe or declarative config file path (use `-` for stdin).
        input: String,
        /// Force input format (`json`, `yaml`, `toml`).
        #[arg(short, long)]
        format: Option<String>,
        /// Custom cache directory (defaults to `~/.cache/neotales/vaelimago`).
        #[arg(long)]
        cache_dir: Option<PathBuf>,
        /// Disable reading cached checkpoints.
        #[arg(long)]
        no_cache: bool,
        /// Force invalidation starting from the given step ID.
        #[arg(long)]
        from_step: Option<String>,
        /// Emit machine-readable JSON plan output.
        #[arg(long)]
        json: bool,
        /// Recipe variables (`KEY=VALUE`).
        #[arg(long = "var", value_parser = parse_kv)]
        vars: Vec<(String, String)>,
    },
    /// Execute a full image build (ephemeral SSH CA, seed ISO, provisioning steps, mandatory seal, artifacts).
    Build {
        /// Recipe or declarative config file path (use `-` for stdin).
        input: String,
        /// Force input format (`json`, `yaml`, `toml`).
        #[arg(short, long)]
        format: Option<String>,
        /// Output directory for built disk/image artifacts and manifest bundle.
        #[arg(short, long)]
        output_dir: Option<PathBuf>,
        /// Custom cache directory.
        #[arg(long)]
        cache_dir: Option<PathBuf>,
        /// Ignore existing step checkpoints.
        #[arg(long)]
        no_cache: bool,
        /// Re-run from a specific step ID onward.
        #[arg(long)]
        from_step: Option<String>,
        /// Bypass mandatory pre-seal OS sanitization (records `sealed: false` in manifest).
        #[arg(long)]
        unsafe_no_seal: bool,
        /// Path to 32-byte Ed25519 secret seed file for signing `manifest.vimg.json`.
        #[arg(long)]
        sign_key: Option<PathBuf>,
        /// Recipe variables (`KEY=VALUE`).
        #[arg(long = "var", value_parser = parse_kv)]
        vars: Vec<(String, String)>,
        /// Disable remote network fetches during JS recipe evaluation.
        #[arg(long)]
        offline: bool,
        /// Require locked remote imports in `vael.lock`.
        #[arg(long)]
        frozen_lockfile: bool,
    },
    /// Generate, render, or validate `cloud-init` (`CIDATA`) and Windows `Autounattend` seed payloads.
    Seed {
        #[command(subcommand)]
        action: SeedCommands,
    },
    /// Emit TypeScript declaration files (`vael-imago.d.ts`, `vaeljs-lite.d.ts`) and `tsconfig.json`.
    Types {
        /// Target directory for emitted `.d.ts` files.
        #[arg(long, default_value = ".vimg/types")]
        out: PathBuf,
        /// Skip writing or updating `tsconfig.json` in the current directory.
        #[arg(long)]
        no_tsconfig: bool,
    },
    /// Print or write the canonical Draft 2020-12 JSON Schema for `ImageConfig`.
    Schema {
        /// Write schema JSON to a file instead of stdout.
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Verify `manifest.vimg.json`, artifact SHA-256/BLAKE3 digests, and optional Ed25519 signature.
    Verify {
        /// Path to `manifest.vimg.json`.
        manifest: PathBuf,
        /// Optional expected Ed25519 verifying key (file path or 64-char hex string).
        #[arg(long)]
        pubkey: Option<String>,
    },
    /// Generate a fresh Ed25519 signing keypair for `manifest.vimg.json.sig`.
    Keygen {
        /// Write the 32-byte secret seed hex to a private file (`0600` on Unix) instead of stdout JSON.
        #[arg(long)]
        out_secret: Option<PathBuf>,
    },
    /// Inspect or prune the local BLAKE3 step checkpoint cache.
    Cache {
        #[command(subcommand)]
        action: CacheCommands,
    },
    /// Inspect an ISO 9660, QCOW2, VHDX, or raw GPT image offline without external tools.
    Inspect {
        /// Path to disk image or ISO file.
        path: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
enum SeedCommands {
    /// Render generated `cloud-init` or Windows `Autounattend` files to a directory.
    Render {
        /// Recipe or declarative config file path (use `-` for stdin).
        input: String,
        /// Directory where seed files are written.
        #[arg(long)]
        out: PathBuf,
        /// Force input format (`json`, `yaml`, `toml`).
        #[arg(short, long)]
        format: Option<String>,
        /// Recipe variables (`KEY=VALUE`).
        #[arg(long = "var", value_parser = parse_kv)]
        vars: Vec<(String, String)>,
    },
    /// Package generated `cloud-init` (`CIDATA`) or Windows `VIMG_SEED` files into an ISO 9660 image.
    Iso {
        /// Recipe or declarative config file path (use `-` for stdin).
        input: String,
        /// Destination ISO path.
        #[arg(long)]
        out: PathBuf,
        /// Force input format (`json`, `yaml`, `toml`).
        #[arg(short, long)]
        format: Option<String>,
        /// Recipe variables (`KEY=VALUE`).
        #[arg(long = "var", value_parser = parse_kv)]
        vars: Vec<(String, String)>,
    },
    /// Validate an existing `cloud-init` YAML or Windows `Autounattend.xml` file offline.
    Validate {
        /// Path to `user-data`, `network-config`, or `Autounattend.xml`.
        file: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
enum CacheCommands {
    /// List recorded step checkpoints in the cache index.
    Ls {
        /// Custom cache directory.
        #[arg(long)]
        cache_dir: Option<PathBuf>,
    },
    /// Clear all entries from the cache index.
    Prune {
        /// Custom cache directory.
        #[arg(long)]
        cache_dir: Option<PathBuf>,
    },
}

fn parse_kv(raw: &str) -> std::result::Result<(String, String), String> {
    let (k, v) = raw
        .split_once('=')
        .ok_or_else(|| format!("expected `KEY=VALUE`, got `{raw}`"))?;
    if k.is_empty() {
        return Err("variable key cannot be empty".to_owned());
    }
    Ok((k.to_owned(), v.to_owned()))
}

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .with_writer(io::stderr)
        .init();

    let cli = Cli::parse();
    let redactor = SecretRedactor::new();

    match run(cli, &redactor).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {}", redactor.redact(&err.to_string()));
            ExitCode::FAILURE
        }
    }
}

async fn run(cli: Cli, shared_redactor: &SecretRedactor) -> Result<()> {
    match cli.command {
        Commands::Validate {
            input,
            format,
            preflight,
            vars,
            offline,
            frozen_lockfile,
        } => {
            let loaded = load_input(
                &input,
                format.as_deref(),
                &vars,
                offline,
                frozen_lockfile,
                None,
            )?;
            if preflight {
                preflight_driver(&loaded.config)?;
            }
            println!(
                "valid: {}@{} (builder={}, os={}, arch={}, steps={})",
                loaded.config.name,
                loaded.config.version,
                loaded.config.builder.kind(),
                loaded.config.os.as_str(),
                loaded.config.arch.as_str(),
                loaded.config.steps.len()
            );
            Ok(())
        }
        Commands::Render {
            input,
            format,
            input_format,
            output,
            vars,
            offline,
            frozen_lockfile,
            allow_plaintext_secrets,
        } => {
            let out_fmt = ConfigFormat::parse_name(&format)?;
            let loaded = load_input(
                &input,
                input_format.as_deref(),
                &vars,
                offline,
                frozen_lockfile,
                None,
            )?;
            let rendered = render_config(&loaded.config, out_fmt)?;
            let output_text = if allow_plaintext_secrets {
                rendered
            } else {
                loaded.redactor.redact(&shared_redactor.redact(&rendered))
            };
            write_text_output(output.as_deref(), &output_text)
        }
        Commands::Plan {
            input,
            format,
            cache_dir,
            no_cache,
            from_step,
            json,
            vars,
        } => {
            let loaded = load_input(&input, format.as_deref(), &vars, false, false, None)?;
            let dir = cache_dir.unwrap_or_else(CacheIndex::default_cache_dir);
            let cache = CacheIndex::load(&dir)?;
            let plan = compute_plan_redacted(
                &loaded.config,
                &cache,
                no_cache,
                from_step.as_deref(),
                &loaded.redactor,
            )?;
            if json {
                let text = serde_json::to_string_pretty(&plan)
                    .map_err(|e| CoreError::Artifact(e.to_string()))?;
                println!("{text}");
            } else {
                println!(
                    "plan: {}@{} ({}, {} steps)",
                    loaded.config.name,
                    loaded.config.version,
                    loaded.config.builder.kind(),
                    plan.len()
                );
                for step in &plan {
                    let badge = match step.status {
                        PlanCacheStatus::CacheHit => "HIT",
                        PlanCacheStatus::CacheMiss => "MISS",
                        PlanCacheStatus::Bypass => "BYPASS",
                    };
                    let desc = step.description.as_deref().unwrap_or("-");
                    println!(
                        "  [{badge:6}] {:<24} {} ({})",
                        step.id,
                        &step.cache_key[..12.min(step.cache_key.len())],
                        desc
                    );
                }
            }
            Ok(())
        }
        Commands::Build {
            input,
            format,
            output_dir,
            cache_dir,
            no_cache,
            from_step,
            unsafe_no_seal,
            sign_key,
            vars,
            offline,
            frozen_lockfile,
        } => {
            let resolver = Arc::new(VaultResolver::new());
            let mut loaded = load_input(
                &input,
                format.as_deref(),
                &vars,
                offline,
                frozen_lockfile,
                Some(Arc::clone(&resolver)),
            )?;
            if let Some(key_path) = sign_key {
                loaded.config.artifacts.sign_key_path = Some(key_path);
            }
            let out_dir = output_dir.unwrap_or_else(|| {
                PathBuf::from("dist")
                    .join(format!("{}-{}", loaded.config.name, loaded.config.version))
            });
            let c_dir = cache_dir.unwrap_or_else(CacheIndex::default_cache_dir);
            let cache = CacheIndex::load(&c_dir)?;
            let temp_work = tempfile::tempdir()?;

            let mut ctx = BuildContext {
                config: loaded.config,
                secrets: loaded.secrets,
                redactor: loaded.redactor,
                resolver,
                cache_dir: c_dir.clone(),
                cache,
                work_dir: temp_work.path().to_path_buf(),
                output_dir: out_dir,
                no_cache,
                from_step,
                unsafe_no_seal,
            };

            let res = run_driver_build(&mut ctx).await;
            let result = match res {
                Ok(r) => r,
                Err(e) => {
                    let msg = ctx.redactor.redact(&shared_redactor.redact(&e.to_string()));
                    return Err(CoreError::driver("VIMG_BUILD_FAILED", msg));
                }
            };

            let manifest_path = emit_artifact_bundle_redacted(
                &ctx.config,
                &result,
                &ctx.output_dir,
                &ctx.redactor,
            )?;
            ctx.cache.save(&ctx.cache_dir)?;
            info!(manifest = %manifest_path.display(), "emitted build manifest bundle");
            println!(
                "built {}@{} -> {} (sealed={})",
                ctx.config.name,
                ctx.config.version,
                manifest_path.display(),
                result.sealed
            );
            Ok(())
        }
        Commands::Seed { action } => match action {
            SeedCommands::Render {
                input,
                out,
                format,
                vars,
            } => {
                let loaded = load_input(&input, format.as_deref(), &vars, false, false, None)?;
                let build_id = uuid::Uuid::new_v4().simple().to_string();
                let identity = build_seed_identity(&loaded.config, &build_id)?;
                let written = render_seed_to_dir(&loaded.config, &identity, &build_id, &out)
                    .map_err(|e| CoreError::driver("VIMG_ISO", e.to_string()))?;
                println!("rendered {} seed files to {}", written.len(), out.display());
                Ok(())
            }
            SeedCommands::Iso {
                input,
                out,
                format,
                vars,
            } => {
                let loaded = load_input(&input, format.as_deref(), &vars, false, false, None)?;
                let build_id = uuid::Uuid::new_v4().simple().to_string();
                let identity = build_seed_identity(&loaded.config, &build_id)?;
                let iso = write_seed_iso_for_build(&loaded.config, &identity, &build_id, &out)
                    .map_err(|e| CoreError::driver("VIMG_ISO", e.to_string()))?;
                println!(
                    "wrote seed ISO {} (label={}, sha256={})",
                    out.display(),
                    iso.volume_id,
                    iso.sha256
                );
                Ok(())
            }
            SeedCommands::Validate { file } => {
                let report = validate_seed_file(&file)
                    .map_err(|e| CoreError::driver("VIMG_ISO", e.to_string()))?;
                let json = serde_json::to_string_pretty(&report)
                    .map_err(|e| CoreError::Validation(e.to_string()))?;
                println!("{json}");
                Ok(())
            }
        },
        Commands::Types { out, no_tsconfig } => {
            let root = if no_tsconfig {
                None
            } else {
                Some(Path::new("."))
            };
            emit_types_dir(&out, root)?;
            println!("wrote TypeScript declarations to {}", out.display());
            Ok(())
        }
        Commands::Schema { output } => {
            let schema = generate_json_schema()?;
            write_text_output(output.as_deref(), &schema)
        }
        Commands::Verify { manifest, pubkey } => {
            let resolved_pubkey = if let Some(spec) = pubkey {
                let p = Path::new(&spec);
                if p.is_file() {
                    Some(std::fs::read_to_string(p)?.trim().to_owned())
                } else {
                    Some(spec)
                }
            } else {
                None
            };
            let verified = verify_manifest_bundle(&manifest, resolved_pubkey.as_deref())?;
            println!(
                "verified: {}@{} ({} artifacts, sealed={})",
                verified.name,
                verified.version,
                verified.artifacts.len(),
                verified.sealed
            );
            Ok(())
        }
        Commands::Keygen { out_secret } => {
            let (secret_hex, pub_hex) = generate_signing_keypair()?;
            if let Some(secret_path) = out_secret {
                if let Some(parent) = secret_path.parent()
                    && !parent.as_os_str().is_empty()
                {
                    std::fs::create_dir_all(parent)?;
                }
                std::fs::write(&secret_path, format!("{}\n", secret_hex.as_str()))?;
                restrict_secret_permissions(&secret_path)?;
                println!("{pub_hex}");
            } else {
                let out = serde_json::to_string_pretty(&serde_json::json!({
                    "publicKeyHex": pub_hex,
                    "secretSeedHex": secret_hex.as_str(),
                }))
                .map_err(|e| CoreError::Artifact(e.to_string()))?;
                println!("{out}");
            }
            Ok(())
        }
        Commands::Cache { action } => match action {
            CacheCommands::Ls { cache_dir } => {
                let dir = cache_dir.unwrap_or_else(CacheIndex::default_cache_dir);
                let index = CacheIndex::load(&dir)?;
                println!(
                    "cache directory: {} ({} entries)",
                    dir.display(),
                    index.entries.len()
                );
                for entry in index.entries.values() {
                    println!(
                        "  {}  {}:{}  builder={}  ref={}",
                        &entry.key[..12.min(entry.key.len())],
                        entry.image_name,
                        entry.step_id,
                        entry.builder,
                        entry.checkpoint_ref
                    );
                }
                Ok(())
            }
            CacheCommands::Prune { cache_dir } => {
                let dir = cache_dir.unwrap_or_else(CacheIndex::default_cache_dir);
                let mut index = CacheIndex::load(&dir)?;
                let removed = index.clear();
                index.save(&dir)?;
                println!("pruned {removed} cache entries in {}", dir.display());
                Ok(())
            }
        },
        Commands::Inspect { path } => {
            let summary = inspect_image(&path)
                .await
                .map_err(|e| CoreError::driver("VIMG_ISO", e.to_string()))?;
            let json = serde_json::to_string_pretty(&summary)
                .map_err(|e| CoreError::Artifact(e.to_string()))?;
            println!("{json}");
            Ok(())
        }
    }
}

struct LoadedConfig {
    config: ImageConfig,
    secrets: SecretStore,
    redactor: SecretRedactor,
}

fn load_input(
    input: &str,
    format_override: Option<&str>,
    vars: &[(String, String)],
    offline: bool,
    frozen_lockfile: bool,
    vault_resolver: Option<Arc<VaultResolver>>,
) -> Result<LoadedConfig> {
    if input == "-" {
        let mut raw = String::new();
        io::stdin().read_to_string(&mut raw)?;
        let fmt = match format_override {
            Some(name) => ConfigFormat::parse_name(name)?,
            None => ConfigFormat::Json,
        };
        let config = parse_config(&raw, fmt)?;
        validate_config(&config)?;
        return Ok(LoadedConfig {
            config,
            secrets: SecretStore::new(),
            redactor: SecretRedactor::new(),
        });
    }

    let path = Path::new(input);
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map_or_default(str::to_ascii_lowercase);

    if matches!(ext.as_str(), "vts" | "ts" | "mts" | "js" | "mjs" | "vjs") {
        let evaluated = evaluate_recipe(
            path,
            EvalOptions {
                vars: vars.iter().cloned().collect(),
                vault_resolver,
                offline,
                frozen_lockfile,
                ..Default::default()
            },
        )
        .map_err(|e| CoreError::parse("VIMG_JS_EVAL", e.to_string()))?;
        return Ok(LoadedConfig {
            config: evaluated.config,
            secrets: evaluated.secrets,
            redactor: evaluated.redactor,
        });
    }

    let fmt = if let Some(name) = format_override {
        ConfigFormat::parse_name(name)?
    } else {
        ConfigFormat::from_path(path).ok_or_else(|| {
            CoreError::parse(
                "VIMG_UNKNOWN_INPUT",
                format!(
                    "cannot infer config format from `{}`; pass `--format json|yaml|toml`",
                    path.display()
                ),
            )
        })?
    };

    let raw = std::fs::read_to_string(path)?;
    let config = parse_config(&raw, fmt)?;
    validate_config(&config)?;
    Ok(LoadedConfig {
        config,
        secrets: SecretStore::new(),
        redactor: SecretRedactor::new(),
    })
}

fn build_seed_identity(config: &ImageConfig, build_id: &str) -> Result<EphemeralBuildIdentity> {
    let host_principals = vec![
        "127.0.0.1".to_owned(),
        "localhost".to_owned(),
        config.name.clone(),
        format!("{}.local", config.name),
    ];
    EphemeralBuildIdentity::generate(
        build_id,
        &config.ssh.username,
        &config.ssh.principals,
        &host_principals,
        config.ssh.cert_ttl_secs,
    )
    .map_err(|e| CoreError::driver("VIMG_SSH_IDENTITY", e.to_string()))
}

fn preflight_driver(config: &ImageConfig) -> Result<()> {
    match &config.builder {
        BuilderConfig::Kvm(_) => KvmDriver.validate(config),
        BuilderConfig::Proxmox(_) => ProxmoxDriver.validate(config),
        BuilderConfig::Hyperv(_) => HypervDriver::default().validate(config),
        BuilderConfig::Virtualbox(_) => VirtualboxDriver::default().validate(config),
        BuilderConfig::Container(ct) => {
            if ct.mode == ContainerBuilderMode::KvmInContainer {
                let mut kvm_cfg = ct.kvm.clone().ok_or_else(|| {
                    CoreError::Validation(
                        "container `kvm-in-container` mode requires `builder.kvm`".to_owned(),
                    )
                })?;
                kvm_cfg.execution = ExecutionMode::Container(ContainerExecConfig {
                    image: ct.builder_image.clone(),
                    runtime: ct.runtime,
                    mount_kvm: ct.mount_kvm,
                    privileged: ct.privileged,
                });
                let mut delegated = config.clone();
                delegated.builder = BuilderConfig::Kvm(kvm_cfg);
                KvmDriver.validate(&delegated)
            } else {
                ContainerDriver.validate(config)
            }
        }
        BuilderConfig::Aws(_) | BuilderConfig::Azure(_) | BuilderConfig::Gcp(_) => {
            Err(CoreError::driver(
                "VIMG_BUILDER_PLANNED",
                format!(
                    "builder `{}` schema is valid and planned for Wave 2",
                    config.builder.kind()
                ),
            ))
        }
    }
}

async fn run_driver_build(ctx: &mut BuildContext) -> Result<vaelimago_core::BuildResult> {
    preflight_driver(&ctx.config)?;

    match &ctx.config.builder {
        BuilderConfig::Kvm(_) => KvmDriver.build(ctx).await,
        BuilderConfig::Proxmox(_) => ProxmoxDriver.build(ctx).await,
        BuilderConfig::Hyperv(_) => HypervDriver::default().build(ctx).await,
        BuilderConfig::Virtualbox(_) => VirtualboxDriver::default().build(ctx).await,
        BuilderConfig::Container(ct) => {
            if ct.mode == ContainerBuilderMode::KvmInContainer {
                let mut kvm_cfg = ct.kvm.clone().ok_or_else(|| {
                    CoreError::Validation(
                        "container `kvm-in-container` mode requires `builder.kvm`".to_owned(),
                    )
                })?;
                kvm_cfg.execution = ExecutionMode::Container(ContainerExecConfig {
                    image: ct.builder_image.clone(),
                    runtime: ct.runtime,
                    mount_kvm: ct.mount_kvm,
                    privileged: ct.privileged,
                });
                ctx.config.builder = BuilderConfig::Kvm(kvm_cfg);
                KvmDriver.build(ctx).await
            } else {
                ContainerDriver.build(ctx).await
            }
        }
        BuilderConfig::Aws(_) | BuilderConfig::Azure(_) | BuilderConfig::Gcp(_) => {
            Err(CoreError::driver(
                "VIMG_BUILDER_PLANNED",
                format!(
                    "builder `{}` is planned for Wave 2",
                    ctx.config.builder.kind()
                ),
            ))
        }
    }
}

fn write_text_output(path: Option<&Path>, text: &str) -> Result<()> {
    if let Some(dest) = path {
        if let Some(parent) = dest.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(dest, format!("{text}\n"))?;
    } else {
        println!("{text}");
    }
    Ok(())
}

#[cfg(unix)]
fn restrict_secret_permissions(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mut perms = std::fs::metadata(path)?.permissions();
    perms.set_mode(0o600);
    std::fs::set_permissions(path, perms)?;
    Ok(())
}

#[cfg(not(unix))]
#[allow(clippy::unnecessary_wraps)]
fn restrict_secret_permissions(_path: &Path) -> Result<()> {
    Ok(())
}
