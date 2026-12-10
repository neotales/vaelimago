//! Oracle `VirtualBox` [`ImageDriver`] lifecycle implementation.

use std::path::Path;
use std::time::Duration;

use async_trait::async_trait;
use neotales_exec::which;
use serde_json::json;
use tracing::{info, warn};
use vaelimago_core::{
    BuildContext, BuildResult, BuilderConfig, BuiltArtifact, CacheEntry, CachePolicy, CoreError,
    GuestOs, ImageConfig, ImageDriver, Result, VirtualboxBuilderConfig,
    builder_profile_digest_redacted, compute_step_cache_key_redacted, now_unix_secs,
};
use vaelimago_iso::write_seed_iso_for_build;
use vaelimago_ssh::{
    EphemeralBuildIdentity, GuestRuntimeManager, SshCommunicator, SshTarget, execute_step_over_ssh,
    run_mandatory_seal,
};

use crate::error::VirtualboxError;
use crate::vbox::{
    HostVBoxRunner, VBoxRunner, allocate_nat_ssh_port, argv_acpipowerbutton, argv_attach_medium,
    argv_poweroff, argv_snapshot_delete, argv_snapshot_take, argv_unregister_delete,
    build_vbox_export_command, build_vbox_setup_commands, resolve_vboxmanage, wait_for_poweroff,
};

/// `VirtualBox` builder driver (`BuilderConfig::Virtualbox`).
pub struct VirtualboxDriver<R: VBoxRunner = HostVBoxRunner> {
    runner: R,
}

impl Default for VirtualboxDriver<HostVBoxRunner> {
    fn default() -> Self {
        Self::with_runner(HostVBoxRunner)
    }
}

impl<R: VBoxRunner> std::fmt::Debug for VirtualboxDriver<R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VirtualboxDriver").finish_non_exhaustive()
    }
}

impl<R: VBoxRunner> VirtualboxDriver<R> {
    /// Creates a [`VirtualboxDriver`] backed by a custom [`VBoxRunner`] (for testing).
    #[must_use]
    pub const fn with_runner(runner: R) -> Self {
        Self { runner }
    }
}

#[async_trait]
impl<R: VBoxRunner> ImageDriver for VirtualboxDriver<R> {
    fn name(&self) -> &'static str {
        "virtualbox"
    }

    fn validate(&self, config: &ImageConfig) -> Result<()> {
        let BuilderConfig::Virtualbox(vb) = &config.builder else {
            return Err(CoreError::Validation(
                "VirtualboxDriver requires a `virtualbox` builder config".to_owned(),
            ));
        };
        let bin = resolve_vboxmanage(vb);
        if which(&bin).is_none() {
            return Err(VirtualboxError::BinaryMissing(format!(
                "`{bin}` binary not found in PATH"
            ))
            .into());
        }
        Ok(())
    }

    async fn build(&self, ctx: &mut BuildContext) -> Result<BuildResult> {
        let BuilderConfig::Virtualbox(vb) = ctx.config.builder.clone() else {
            return Err(CoreError::Validation(
                "VirtualboxDriver requires a `virtualbox` builder config".to_owned(),
            ));
        };

        std::fs::create_dir_all(&ctx.work_dir)?;
        let out_dir = vb
            .output_dir
            .clone()
            .unwrap_or_else(|| ctx.output_dir.clone());
        std::fs::create_dir_all(&out_dir)?;

        let build_id = uuid::Uuid::new_v4().simple().to_string();
        let vm_name = format!("vimg-{}-{}", ctx.config.name, &build_id[..8]);
        let vbox_bin = resolve_vboxmanage(&vb);
        let vm_basefolder = ctx.work_dir.join("vbox-vms");
        std::fs::create_dir_all(&vm_basefolder)?;

        let identity = EphemeralBuildIdentity::generate(
            &build_id,
            &ctx.config.ssh.username,
            &ctx.config.ssh.principals,
            &["127.0.0.1".to_owned()],
            ctx.config.ssh.cert_ttl_secs,
        )
        .map_err(|e| VirtualboxError::Ssh(e.to_string()))?;

        let seed_iso_path = ctx.work_dir.join("vimg-seed.iso");
        let seed_iso = if ctx.config.seed.enabled {
            let _ = write_seed_iso_for_build(&ctx.config, &identity, &build_id, &seed_iso_path)
                .map_err(|e| VirtualboxError::SeedIso(e.to_string()))?;
            Some(seed_iso_path)
        } else {
            None
        };

        let disk_path = ctx
            .work_dir
            .join(format!("{vm_name}.{}", vb.disk_format.extension()));
        let ssh_host_port = allocate_nat_ssh_port()?;

        let setup_cmds = build_vbox_setup_commands(
            &vm_name,
            &vb,
            &vm_basefolder,
            &disk_path,
            seed_iso.as_deref(),
            ssh_host_port,
            ctx.config.ssh.port,
        );
        for cmd in &setup_cmds {
            if let Err(err) = self.runner.run(&vbox_bin, cmd).await {
                cleanup_vbox_vm(&self.runner, &vbox_bin, &vm_name).await;
                return Err(err.into());
            }
        }

        let res = self
            .run_lifecycle(
                &vbox_bin,
                &vm_name,
                &vb,
                &disk_path,
                &out_dir,
                ssh_host_port,
                identity,
                ctx,
            )
            .await;

        cleanup_vbox_vm(&self.runner, &vbox_bin, &vm_name).await;
        res
    }
}

impl<R: VBoxRunner> VirtualboxDriver<R> {
    #[allow(clippy::too_many_arguments)]
    async fn run_lifecycle(
        &self,
        vbox_bin: &str,
        vm_name: &str,
        vb: &VirtualboxBuilderConfig,
        disk_path: &Path,
        out_dir: &Path,
        ssh_host_port: u16,
        identity: EphemeralBuildIdentity,
        ctx: &mut BuildContext,
    ) -> Result<BuildResult> {
        let target = SshTarget {
            host: "127.0.0.1".to_owned(),
            port: ssh_host_port,
            username: ctx.config.ssh.username.clone(),
            host_principal: "127.0.0.1".to_owned(),
            os: ctx.config.os,
            identity,
            config: ctx.config.ssh.clone(),
        };
        let ssh = SshCommunicator::new(target, ctx.redactor.clone());
        ssh.wait_ready()
            .await
            .map_err(|e| VirtualboxError::Ssh(e.to_string()))?;

        let profile_digest = builder_profile_digest_redacted(&ctx.config, &ctx.redactor)?;
        let mut parent_key = format!(
            "base:{}:{}:{}",
            ctx.config.name,
            ctx.config.os.as_str(),
            ctx.config.arch.as_str()
        );
        let mut runtime_mgr = GuestRuntimeManager::new();
        let mut created_snapshots = Vec::new();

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
            .map_err(|e| VirtualboxError::StepFailed(ctx.redactor.redact(&e.to_string())))?;

            let step_key = compute_step_cache_key_redacted(
                &parent_key,
                step,
                &ctx.config,
                &profile_digest,
                &ctx.redactor,
            )?;
            if step.cache != CachePolicy::Never {
                let snap_name = format!("vimg-step-{idx}");
                let snap_cmd = argv_snapshot_take(vm_name, &snap_name);
                if self.runner.run(vbox_bin, &snap_cmd).await.is_ok() {
                    created_snapshots.push(snap_name.clone());
                    ctx.cache.record(CacheEntry {
                        key: step_key.clone(),
                        image_name: ctx.config.name.clone(),
                        step_id: step.id.clone(),
                        builder: "virtualbox".to_owned(),
                        checkpoint_ref: format!("{vm_name}:{snap_name}"),
                        created_unix: now_unix_secs(),
                        size_bytes: None,
                    });
                }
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
            .map_err(|e| VirtualboxError::SealFailed(ctx.redactor.redact(&e.to_string())))?;
            true
        } else {
            false
        };

        if ctx.config.os != GuestOs::Windows {
            let _ = self
                .runner
                .run(vbox_bin, &argv_acpipowerbutton(vm_name))
                .await;
        }
        wait_for_poweroff(&self.runner, vbox_bin, vm_name, Duration::from_secs(120)).await?;

        // Detach ephemeral ISOs before export.
        for port in [1, 2] {
            let _ = self
                .runner
                .run(
                    vbox_bin,
                    &argv_attach_medium(vm_name, "SATA", port, 0, "dvddrive", "emptydrive"),
                )
                .await;
        }

        // Flatten snapshots before export so the base disk holds final state.
        for snap_name in created_snapshots.into_iter().rev() {
            let _ = self
                .runner
                .run(vbox_bin, &argv_snapshot_delete(vm_name, &snap_name))
                .await;
        }

        let export_path = out_dir.join(format!(
            "{}-{}.{}",
            ctx.config.name,
            ctx.config.version,
            vb.export_format.extension()
        ));
        let export_cmd =
            build_vbox_export_command(vm_name, disk_path, &export_path, vb.export_format);
        info!(vm = vm_name, dest = %export_path.display(), "exporting VirtualBox artifact");
        self.runner.run(vbox_bin, &export_cmd).await?;

        let size_bytes = std::fs::metadata(&export_path).map_or(0, |m| m.len());
        Ok(BuildResult {
            artifacts: vec![BuiltArtifact {
                path: export_path,
                format: vb.export_format.extension().to_owned(),
                size_bytes,
            }],
            sealed,
            target_ref: Some(json!({ "driver": "virtualbox", "vmName": vm_name })),
            packages: Vec::new(),
        })
    }
}

async fn cleanup_vbox_vm<R: VBoxRunner>(runner: &R, vbox_bin: &str, vm_name: &str) {
    let _ = runner.run(vbox_bin, &argv_poweroff(vm_name)).await;
    if let Err(err) = runner.run(vbox_bin, &argv_unregister_delete(vm_name)).await {
        warn!(vm = vm_name, err = %err, "VirtualBox unregistervm cleanup warning");
    }
}
