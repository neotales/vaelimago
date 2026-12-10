//! Hyper-V Gen 2 [`ImageDriver`] lifecycle implementation.

use std::path::Path;
use std::time::Duration;

use async_trait::async_trait;
use neotales_exec::which;
use serde_json::json;
use tracing::{info, warn};
use vaelimago_core::{
    BuildContext, BuildResult, BuilderConfig, BuiltArtifact, CacheEntry, CachePolicy, CoreError,
    GuestOs, ImageConfig, ImageDriver, Result, builder_profile_digest_redacted,
    compute_step_cache_key_redacted, now_unix_secs,
};
use vaelimago_iso::write_seed_iso_for_build;
use vaelimago_ssh::{
    EphemeralBuildIdentity, GuestRuntimeManager, SshCommunicator, SshTarget, execute_step_over_ssh,
    run_mandatory_seal,
};

use crate::error::HypervError;
use crate::ps::{
    HostPowerShellRunner, PowerShellRunner, poll_hyperv_ipv4, resolve_powershell_binary,
    script_checkpoint_vm, script_create_vm, script_export_vhdx, script_remove_vm, script_start_vm,
    script_stop_vm,
};

/// Hyper-V Gen 2 builder driver (`BuilderConfig::Hyperv`).
pub struct HypervDriver<R: PowerShellRunner = HostPowerShellRunner> {
    runner: R,
}

impl Default for HypervDriver<HostPowerShellRunner> {
    fn default() -> Self {
        Self::with_runner(HostPowerShellRunner)
    }
}

impl<R: PowerShellRunner> std::fmt::Debug for HypervDriver<R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HypervDriver").finish_non_exhaustive()
    }
}

impl<R: PowerShellRunner> HypervDriver<R> {
    /// Creates a [`HypervDriver`] backed by a custom [`PowerShellRunner`] (for testing).
    #[must_use]
    pub const fn with_runner(runner: R) -> Self {
        Self { runner }
    }
}

#[async_trait]
impl<R: PowerShellRunner> ImageDriver for HypervDriver<R> {
    fn name(&self) -> &'static str {
        "hyperv"
    }

    fn validate(&self, config: &ImageConfig) -> Result<()> {
        let BuilderConfig::Hyperv(hv) = &config.builder else {
            return Err(CoreError::Validation(
                "HypervDriver requires a `hyperv` builder config".to_owned(),
            ));
        };
        if !cfg!(windows) {
            return Err(HypervError::UnsupportedHost(
                "Hyper-V native builds require a Windows host with Hyper-V enabled".to_owned(),
            )
            .into());
        }
        let ps_bin = resolve_powershell_binary(hv);
        if which(&ps_bin).is_none() {
            return Err(HypervError::PowerShellMissing(format!(
                "PowerShell `{ps_bin}` not found in PATH"
            ))
            .into());
        }
        Ok(())
    }

    async fn build(&self, ctx: &mut BuildContext) -> Result<BuildResult> {
        let BuilderConfig::Hyperv(hv) = ctx.config.builder.clone() else {
            return Err(CoreError::Validation(
                "HypervDriver requires a `hyperv` builder config".to_owned(),
            ));
        };

        std::fs::create_dir_all(&ctx.work_dir)?;
        let out_dir = hv
            .output_dir
            .clone()
            .unwrap_or_else(|| ctx.output_dir.clone());
        std::fs::create_dir_all(&out_dir)?;

        let build_id = uuid::Uuid::new_v4().simple().to_string();
        let vm_name = format!("vimg-{}-{}", ctx.config.name, &build_id[..8]);
        let ps_bin = resolve_powershell_binary(&hv);

        let identity = EphemeralBuildIdentity::generate(
            &build_id,
            &ctx.config.ssh.username,
            &ctx.config.ssh.principals,
            &[],
            ctx.config.ssh.cert_ttl_secs,
        )
        .map_err(|e| HypervError::Ssh(e.to_string()))?;

        let seed_iso_path = ctx.work_dir.join("vimg-seed.iso");
        let seed_iso = if ctx.config.seed.enabled {
            let _ = write_seed_iso_for_build(&ctx.config, &identity, &build_id, &seed_iso_path)
                .map_err(|e| HypervError::SeedIso(e.to_string()))?;
            Some(seed_iso_path)
        } else {
            None
        };

        let working_vhdx = ctx.work_dir.join(format!("{vm_name}.vhdx"));
        let export_vhdx = out_dir.join(format!("{}-{}.vhdx", ctx.config.name, ctx.config.version));

        let create_script = script_create_vm(&vm_name, &hv, &working_vhdx, seed_iso.as_deref());
        if let Err(err) = self.runner.run_script(&ps_bin, &create_script).await {
            let cleanup_script = script_remove_vm(&vm_name);
            let _ = self.runner.run_script(&ps_bin, &cleanup_script).await;
            return Err(err.into());
        }

        let res = self
            .run_lifecycle(
                &ps_bin,
                &vm_name,
                &working_vhdx,
                &export_vhdx,
                identity,
                ctx,
            )
            .await;

        let cleanup_script = script_remove_vm(&vm_name);
        if let Err(err) = self.runner.run_script(&ps_bin, &cleanup_script).await {
            warn!(vm = %vm_name, err = %err, "Hyper-V VM cleanup returned warning");
        }
        res
    }
}

impl<R: PowerShellRunner> HypervDriver<R> {
    async fn run_lifecycle(
        &self,
        ps_bin: &str,
        vm_name: &str,
        working_vhdx: &Path,
        export_vhdx: &Path,
        identity: EphemeralBuildIdentity,
        ctx: &mut BuildContext,
    ) -> Result<BuildResult> {
        let start_script = script_start_vm(vm_name);
        self.runner.run_script(ps_bin, &start_script).await?;

        let guest_ip = poll_hyperv_ipv4(
            &self.runner,
            ps_bin,
            vm_name,
            Duration::from_secs(ctx.config.ssh.connect_timeout_secs.max(1)),
        )
        .await?;
        info!(vm = vm_name, ip = %guest_ip, "Hyper-V guest IP discovered");

        let mut ssh_cfg = ctx.config.ssh.clone();
        ssh_cfg.host_cert_verification = false;
        let target = SshTarget {
            host: guest_ip.clone(),
            port: ssh_cfg.port,
            username: ssh_cfg.username.clone(),
            host_principal: guest_ip,
            os: ctx.config.os,
            identity,
            config: ssh_cfg,
        };
        let ssh = SshCommunicator::new(target, ctx.redactor.clone());
        ssh.wait_ready()
            .await
            .map_err(|e| HypervError::Ssh(e.to_string()))?;

        let profile_digest = builder_profile_digest_redacted(&ctx.config, &ctx.redactor)?;
        let mut parent_key = format!(
            "base:{}:{}:{}",
            ctx.config.name,
            ctx.config.os.as_str(),
            ctx.config.arch.as_str()
        );
        let mut runtime_mgr = GuestRuntimeManager::new();

        for (idx, step) in ctx.config.steps.iter().enumerate() {
            execute_step_over_ssh(
                &ssh,
                &ctx.config,
                step,
                &mut ctx.secrets,
                &ctx.redactor,
                &ctx.resolver,
                &mut runtime_mgr,
                ctx.unsafe_no_seal,
            )
            .await
            .map_err(|e| HypervError::StepFailed(ctx.redactor.redact(&e.to_string())))?;

            let step_key = compute_step_cache_key_redacted(
                &parent_key,
                step,
                &ctx.config,
                &profile_digest,
                &ctx.redactor,
            )?;
            if step.cache != CachePolicy::Never {
                let snap_name = format!("vimg-step-{idx}");
                let snap_script = script_checkpoint_vm(vm_name, &snap_name);
                self.runner.run_script(ps_bin, &snap_script).await?;
                ctx.cache.record(CacheEntry {
                    key: step_key.clone(),
                    image_name: ctx.config.name.clone(),
                    step_id: step.id.clone(),
                    builder: "hyperv".to_owned(),
                    checkpoint_ref: format!("{vm_name}:{snap_name}"),
                    created_unix: now_unix_secs(),
                    size_bytes: None,
                });
            }
            parent_key = step_key;
        }
        let _ = ctx.cache.save(&ctx.cache_dir);

        let sealed = if !ctx.unsafe_no_seal && ctx.config.seal.enabled {
            run_mandatory_seal(
                &ssh,
                ctx.config.os,
                &ctx.config.seal,
                &ctx.config.guest_runtimes,
            )
            .await
            .map_err(|e| HypervError::SealFailed(ctx.redactor.redact(&e.to_string())))?;
            if ctx.config.os == GuestOs::Windows {
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
            true
        } else {
            false
        };

        let stop_script = script_stop_vm(vm_name, false);
        self.runner.run_script(ps_bin, &stop_script).await?;

        let export_script = script_export_vhdx(vm_name, working_vhdx, export_vhdx);
        self.runner.run_script(ps_bin, &export_script).await?;

        let size_bytes = std::fs::metadata(export_vhdx).map_or(0, |m| m.len());
        Ok(BuildResult {
            artifacts: vec![BuiltArtifact {
                path: export_vhdx.to_path_buf(),
                format: "vhdx".to_owned(),
                size_bytes,
            }],
            sealed,
            target_ref: Some(json!({ "driver": "hyperv", "vmName": vm_name })),
            packages: Vec::new(),
        })
    }
}
