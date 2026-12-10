//! Deep semantic validation for [`ImageConfig`].

use std::collections::HashSet;

use crate::config::{
    BuilderConfig, ContainerBuilderMode, GuestOs, GuestScriptEntry, GuestToolKind, ImageConfig,
    SCHEMA_VERSION_V1, ScriptInterpreter, StepKind, VaelhearthAction,
};
use crate::error::{CoreError, Result};
use crate::secrets::validate_vault_uri;

/// Validates an [`ImageConfig`] before planning or building.
pub fn validate_config(config: &ImageConfig) -> Result<()> {
    if config.schema_version != SCHEMA_VERSION_V1 {
        return Err(CoreError::Validation(format!(
            "unsupported schemaVersion `{}`; expected `{SCHEMA_VERSION_V1}`",
            config.schema_version
        )));
    }
    if config.name.trim().is_empty()
        || !config
            .name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err(CoreError::Validation(format!(
            "image name `{}` must be non-empty ASCII alphanumeric with `-`, `_`, or `.`",
            config.name
        )));
    }
    if config.version.trim().is_empty() {
        return Err(CoreError::Validation(
            "image version must not be empty".to_owned(),
        ));
    }

    validate_ssh(config)?;
    validate_guest_runtimes(config)?;
    validate_builder(&config.builder, config.os)?;
    validate_steps(config)?;

    Ok(())
}

fn validate_guest_runtimes(config: &ImageConfig) -> Result<()> {
    for rt in &config.guest_runtimes {
        if let Some(sha) = &rt.sha256
            && (sha.len() != 64 || !sha.chars().all(|c| c.is_ascii_hexdigit()))
        {
            return Err(CoreError::Validation(format!(
                "guestRuntime sha256 `{sha}` must be 64 lowercase/uppercase hex characters"
            )));
        }
    }
    Ok(())
}

fn validate_ssh(config: &ImageConfig) -> Result<()> {
    if config.ssh.username.trim().is_empty() {
        return Err(CoreError::Validation(
            "ssh.username must not be empty".to_owned(),
        ));
    }
    if config.ssh.port == 0 {
        return Err(CoreError::Validation("ssh.port must be > 0".to_owned()));
    }
    if !(60..=86_400).contains(&config.ssh.cert_ttl_secs) {
        return Err(CoreError::Validation(format!(
            "ssh.certTtlSecs ({}) must be between 60 and 86400 seconds",
            config.ssh.cert_ttl_secs
        )));
    }
    if config.ssh.connect_timeout_secs == 0 {
        return Err(CoreError::Validation(
            "ssh.connectTimeoutSecs must be > 0".to_owned(),
        ));
    }
    Ok(())
}

fn validate_builder(builder: &BuilderConfig, os: GuestOs) -> Result<()> {
    match builder {
        BuilderConfig::Kvm(kvm) => {
            if kvm.iso.is_none() && kvm.cloud_image.is_none() {
                return Err(CoreError::Validation(
                    "kvm builder requires either `iso` or `cloudImage`".to_owned(),
                ));
            }
            if kvm.disk_size_gb == 0 || kvm.memory_mb < 128 || kvm.cpus == 0 {
                return Err(CoreError::Validation(
                    "kvm diskSizeGb (>= 1), memoryMb (>= 128), and cpus (>= 1) must be valid"
                        .to_owned(),
                ));
            }
        }
        BuilderConfig::Proxmox(pve) => {
            if pve.endpoint.trim().is_empty() || pve.node.trim().is_empty() {
                return Err(CoreError::Validation(
                    "proxmox builder requires non-empty `endpoint` and `node`".to_owned(),
                ));
            }
            if pve.storage.trim().is_empty() {
                return Err(CoreError::Validation(
                    "proxmox builder requires non-empty `storage`".to_owned(),
                ));
            }
            if pve.iso.is_none() && pve.cloud_image.is_none() {
                return Err(CoreError::Validation(
                    "proxmox builder requires either `iso` or `cloudImage`".to_owned(),
                ));
            }
            if pve.token_id.starts_with("nv://") {
                validate_vault_uri(&pve.token_id)?;
            }
            if pve.token_secret.starts_with("nv://") {
                validate_vault_uri(&pve.token_secret)?;
            }
            if pve.endpoint.starts_with("nv://") {
                validate_vault_uri(&pve.endpoint)?;
            }
        }
        BuilderConfig::Hyperv(hv) => {
            if hv.iso.is_none() && hv.base_vhdx.is_none() {
                return Err(CoreError::Validation(
                    "hyperv builder requires either `iso` or `baseVhdx`".to_owned(),
                ));
            }
            if hv.generation != 1 && hv.generation != 2 {
                return Err(CoreError::Validation(format!(
                    "hyperv generation must be 1 or 2 (got {})",
                    hv.generation
                )));
            }
            if hv.disk_size_gb == 0 || hv.memory_mb < 256 || hv.cpus == 0 {
                return Err(CoreError::Validation(
                    "hyperv diskSizeGb (>= 1), memoryMb (>= 256), and cpus (>= 1) must be valid"
                        .to_owned(),
                ));
            }
        }
        BuilderConfig::Virtualbox(vb) => {
            if vb.iso.is_none() && vb.base_disk.is_none() {
                return Err(CoreError::Validation(
                    "virtualbox builder requires either `iso` or `baseDisk`".to_owned(),
                ));
            }
            if vb.disk_size_gb == 0 || vb.memory_mb < 128 || vb.cpus == 0 {
                return Err(CoreError::Validation(
                    "virtualbox diskSizeGb (>= 1), memoryMb (>= 128), and cpus (>= 1) must be valid"
                        .to_owned(),
                ));
            }
        }
        BuilderConfig::Container(ct) => {
            if ct.base_image.trim().is_empty() {
                return Err(CoreError::Validation(
                    "container builder requires non-empty `baseImage`".to_owned(),
                ));
            }
            if matches!(
                ct.mode,
                ContainerBuilderMode::Oci | ContainerBuilderMode::RootfsToVm
            ) && os != GuestOs::Linux
            {
                return Err(CoreError::Validation(
                    "container `oci` and `rootfs-to-vm` modes only support Linux guests; use `kvm-in-container` for non-Linux ISOs"
                        .to_owned(),
                ));
            }
            if ct.mode == ContainerBuilderMode::KvmInContainer {
                if let Some(kvm) = &ct.kvm {
                    validate_builder(&BuilderConfig::Kvm(kvm.clone()), os)?;
                } else {
                    return Err(CoreError::Validation(
                        "container `kvm-in-container` mode requires `builder.kvm` configuration"
                            .to_owned(),
                    ));
                }
            }
        }
        BuilderConfig::Aws(c) | BuilderConfig::Azure(c) | BuilderConfig::Gcp(c) => {
            if c.region.trim().is_empty() || c.source_image.trim().is_empty() {
                return Err(CoreError::Validation(format!(
                    "{} builder requires `region` and `sourceImage`",
                    builder.kind()
                )));
            }
        }
    }
    Ok(())
}

fn validate_steps(config: &ImageConfig) -> Result<()> {
    let mut seen = HashSet::new();
    for step in &config.steps {
        if step.id.trim().is_empty() {
            return Err(CoreError::Validation(
                "step `id` must not be empty".to_owned(),
            ));
        }
        if !seen.insert(step.id.as_str()) {
            return Err(CoreError::Validation(format!(
                "duplicate step id `{}`",
                step.id
            )));
        }
        for env_key in step.env.keys() {
            if !is_valid_env_key(env_key) {
                return Err(CoreError::Validation(format!(
                    "step `{}` has invalid env key `{env_key}`; expected ^[A-Za-z_][A-Za-z0-9_]*$",
                    step.id
                )));
            }
        }
        for (env_key, uri) in &step.secret_env {
            if !is_valid_env_key(env_key) {
                return Err(CoreError::Validation(format!(
                    "step `{}` has invalid secretEnv key `{env_key}`; expected ^[A-Za-z_][A-Za-z0-9_]*$",
                    step.id
                )));
            }
            validate_vault_uri(uri)?;
        }
        match &step.kind {
            StepKind::Exec { argv } if argv.is_empty() => {
                return Err(CoreError::Validation(format!(
                    "step `{}` exec `argv` must not be empty",
                    step.id
                )));
            }
            StepKind::Shell { command, .. } if command.trim().is_empty() => {
                return Err(CoreError::Validation(format!(
                    "step `{}` shell `command` must not be empty",
                    step.id
                )));
            }
            StepKind::Script {
                interpreter,
                path,
                inline,
                ..
            } => {
                if let ScriptInterpreter::Custom(bin) = interpreter
                    && bin.trim().is_empty()
                {
                    return Err(CoreError::Validation(format!(
                        "step `{}` script custom interpreter must not be empty",
                        step.id
                    )));
                }
                match (path, inline) {
                    (Some(_), Some(_)) => {
                        return Err(CoreError::Validation(format!(
                            "step `{}` script cannot specify both `path` and `inline`",
                            step.id
                        )));
                    }
                    (None, None) => {
                        return Err(CoreError::Validation(format!(
                            "step `{}` script must specify either `path` or `inline`",
                            step.id
                        )));
                    }
                    (Some(p), None) if p.as_os_str().is_empty() => {
                        return Err(CoreError::Validation(format!(
                            "step `{}` script `path` must not be empty",
                            step.id
                        )));
                    }
                    (None, Some(code)) if code.trim().is_empty() => {
                        return Err(CoreError::Validation(format!(
                            "step `{}` script `inline` must not be empty",
                            step.id
                        )));
                    }
                    _ => {}
                }
            }
            StepKind::Upload { destination, .. } | StepKind::Template { destination, .. }
                if destination.trim().is_empty() =>
            {
                return Err(CoreError::Validation(format!(
                    "step `{}` destination path must not be empty",
                    step.id
                )));
            }
            StepKind::Vjs {
                engine, scripts, ..
            } => {
                if *engine == Some(GuestToolKind::Vaelhearth) {
                    return Err(CoreError::Validation(format!(
                        "step `{}` vjs `engine` cannot be `vaelhearth`; use `vaelhearth` step kind instead",
                        step.id
                    )));
                }
                if scripts.is_empty() {
                    return Err(CoreError::Validation(format!(
                        "step `{}` vjs `scripts` must not be empty",
                        step.id
                    )));
                }
                for entry in scripts {
                    match entry {
                        GuestScriptEntry::Inline { filename, .. } if filename.trim().is_empty() => {
                            return Err(CoreError::Validation(format!(
                                "step `{}` inline vjs script filename must not be empty",
                                step.id
                            )));
                        }
                        GuestScriptEntry::Remote { specifier, .. }
                            if specifier.trim().is_empty() =>
                        {
                            return Err(CoreError::Validation(format!(
                                "step `{}` remote vjs script specifier must not be empty",
                                step.id
                            )));
                        }
                        _ => {}
                    }
                }
            }
            StepKind::Vaelhearth { actions, .. } => {
                if actions.is_empty() {
                    return Err(CoreError::Validation(format!(
                        "step `{}` vaelhearth `actions` must not be empty",
                        step.id
                    )));
                }
                for act in actions {
                    match act {
                        VaelhearthAction::Run { target, .. } if target.trim().is_empty() => {
                            return Err(CoreError::Validation(format!(
                                "step `{}` vaelhearth run target must not be empty",
                                step.id
                            )));
                        }
                        VaelhearthAction::Task { name, .. } if name.trim().is_empty() => {
                            return Err(CoreError::Validation(format!(
                                "step `{}` vaelhearth task name must not be empty",
                                step.id
                            )));
                        }
                        VaelhearthAction::Args { argv } if argv.is_empty() => {
                            return Err(CoreError::Validation(format!(
                                "step `{}` vaelhearth args `argv` must not be empty",
                                step.id
                            )));
                        }
                        VaelhearthAction::Script { filename, .. } if filename.trim().is_empty() => {
                            return Err(CoreError::Validation(format!(
                                "step `{}` vaelhearth script filename must not be empty",
                                step.id
                            )));
                        }
                        _ => {}
                    }
                }
            }
            StepKind::Reboot { timeout_secs } if *timeout_secs == 0 => {
                return Err(CoreError::Validation(format!(
                    "step `{}` reboot timeoutSecs must be > 0",
                    step.id
                )));
            }
            _ => {}
        }
    }
    Ok(())
}

fn is_valid_env_key(key: &str) -> bool {
    let mut chars = key.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}
