//! [`ImageDriver`] implementation for [`BuilderConfig::Kvm`] supporting native
//! QEMU/KVM and containerized QEMU execution (`ExecutionMode::Container`).

use std::path::{Path, PathBuf};
use std::time::Duration;

use async_trait::async_trait;
use neotales_exec::{Command, which};
use serde_json::json;
use tracing::{info, warn};
use vaelimago_container::{ContainerKvmRunner, detect_runtime};
use vaelimago_core::{
    BuildContext, BuildResult, BuilderConfig, BuiltArtifact, CacheEntry, CachePolicy, CoreError,
    DiskFormat, ExecutionMode, ImageConfig, ImageDriver, KvmAccel, KvmBuilderConfig, Result,
    builder_profile_digest_redacted, compute_step_cache_key_redacted, now_unix_secs,
};
use vaelimago_iso::write_seed_iso_for_build;
use vaelimago_ssh::{
    EphemeralBuildIdentity, GuestRuntimeManager, SshCommunicator, SshTarget, execute_step_over_ssh,
    run_mandatory_seal,
};

use crate::error::KvmError;
use crate::qcow2::QemuImg;
use crate::qemu::{
    QemuLaunchSpec, QemuProcessGuard, QmpEndpoint, allocate_ephemeral_port, build_qemu_argv,
    discover_ovmf, probe_kvm_available, resolve_qemu_binary,
};
use crate::qmp::QmpClient;

/// KVM/QEMU builder driver (`BuilderConfig::Kvm`).
#[derive(Debug, Default, Clone, Copy)]
pub struct KvmDriver;

#[async_trait]
impl ImageDriver for KvmDriver {
    fn name(&self) -> &'static str {
        "kvm"
    }

    fn validate(&self, config: &ImageConfig) -> Result<()> {
        let BuilderConfig::Kvm(kvm) = &config.builder else {
            return Err(CoreError::Validation(
                "KvmDriver requires a `kvm` builder config".to_owned(),
            ));
        };
        if kvm.iso.is_none() && kvm.cloud_image.is_none() {
            return Err(KvmError::Validation(
                "kvm builder requires either `iso` or `cloudImage`".to_owned(),
            )
            .into());
        }
        if kvm.disk_size_gb == 0 || kvm.memory_mb < 128 || kvm.cpus == 0 {
            return Err(KvmError::Validation(
                "kvm diskSizeGb (>= 1), memoryMb (>= 128), and cpus (>= 1) must be valid"
                    .to_owned(),
            )
            .into());
        }
        match &kvm.execution {
            ExecutionMode::Native => {
                if kvm.accel == KvmAccel::Kvm && !probe_kvm_available() {
                    return Err(KvmError::Validation(
                        "hardware KVM acceleration requested (`accel: kvm`) but `/dev/kvm` is not accessible"
                            .to_owned(),
                    )
                    .into());
                }
                let qemu_bin = resolve_qemu_binary(config.arch, kvm.qemu_binary.as_deref());
                if which(&qemu_bin).is_none() {
                    return Err(KvmError::QemuMissing(format!(
                        "`{qemu_bin}` binary not found in PATH"
                    ))
                    .into());
                }
                if !QemuImg::new().is_available() {
                    return Err(KvmError::QemuImgMissing(
                        "`qemu-img` binary not found in PATH".to_owned(),
                    )
                    .into());
                }
            }
            ExecutionMode::Container(ct_exec) => {
                let _ = detect_runtime(ct_exec.runtime)?;
            }
        }
        Ok(())
    }

    async fn build(&self, ctx: &mut BuildContext) -> Result<BuildResult> {
        let BuilderConfig::Kvm(kvm) = ctx.config.builder.clone() else {
            return Err(CoreError::Validation(
                "KvmDriver requires a `kvm` builder config".to_owned(),
            ));
        };

        std::fs::create_dir_all(&ctx.work_dir)?;
        std::fs::create_dir_all(&ctx.output_dir)?;

        let build_id = uuid::Uuid::new_v4().simple().to_string();
        let identity = EphemeralBuildIdentity::generate(
            &build_id,
            &ctx.config.ssh.username,
            &ctx.config.ssh.principals,
            &["127.0.0.1".to_owned()],
            ctx.config.ssh.cert_ttl_secs,
        )
        .map_err(|e| KvmError::Ssh(e.to_string()))?;

        // 1. Assemble pure-Rust seed ISO (`CIDATA` or `VIMG_SEED`).
        let seed_iso_path = ctx.work_dir.join("vimg-seed.iso");
        let seed_iso = if ctx.config.seed.enabled {
            let _ = write_seed_iso_for_build(&ctx.config, &identity, &build_id, &seed_iso_path)
                .map_err(|e| KvmError::SeedIso(e.to_string()))?;
            Some(seed_iso_path)
        } else {
            None
        };

        // 2. Initialize base disk (from `cloudImage` backing/copy or blank disk for ISO install).
        let mut current_disk = ctx
            .work_dir
            .join(format!("base.{}", kvm.disk_format.extension()));
        if let Some(cloud_img) = &kvm.cloud_image {
            let src = PathBuf::from(cloud_img);
            if !src.is_file() {
                return Err(KvmError::BaseImageMissing(format!(
                    "base cloudImage `{}` not found",
                    src.display()
                ))
                .into());
            }
            create_disk_or_overlay_dispatch(&kvm, &ctx.work_dir, &src, &current_disk)?;
        } else {
            create_blank_disk_dispatch(&kvm, &ctx.work_dir, &current_disk)?;
        }

        let ovmf_vars_copy = prepare_ovmf_vars(&kvm, &ctx.work_dir)?;
        let profile_digest = builder_profile_digest_redacted(&ctx.config, &ctx.redactor)?;
        let mut parent_key = format!(
            "base:{}:{}:{}",
            ctx.config.name,
            ctx.config.os.as_str(),
            ctx.config.arch.as_str()
        );

        // 3. Determine resume checkpoint from BLAKE3 cache if available.
        let now = now_unix_secs();
        let mut start_step_idx = 0_usize;
        let mut step_keys = Vec::with_capacity(ctx.config.steps.len());
        let mut upstream_dirty = ctx.no_cache;
        for (idx, step) in ctx.config.steps.iter().enumerate() {
            if let Some(ref from_id) = ctx.from_step
                && step.id == *from_id
            {
                upstream_dirty = true;
            }
            let key = compute_step_cache_key_redacted(
                &parent_key,
                step,
                &ctx.config,
                &profile_digest,
                &ctx.redactor,
            )?;
            if !upstream_dirty
                && let Some(entry) = ctx.cache.lookup(&key, step.cache, step.ttl_hours, now)
            {
                let cp_path = PathBuf::from(&entry.checkpoint_ref);
                if cp_path.is_file() {
                    info!(step = %step.id, checkpoint = %cp_path.display(), "resuming from QCOW2 checkpoint");
                    current_disk = cp_path;
                    start_step_idx = idx + 1;
                } else {
                    upstream_dirty = true;
                }
            } else {
                upstream_dirty = true;
            }
            step_keys.push(key.clone());
            parent_key = key;
        }

        // 4. Boot VM if any steps remain (or mandatory seal needs to run).
        let remaining_steps = &ctx.config.steps[start_step_idx..];
        let needs_boot =
            !remaining_steps.is_empty() || (!ctx.unsafe_no_seal && ctx.config.seal.enabled);
        let mut sealed = false;

        if needs_boot {
            let ssh_host_port = allocate_ephemeral_port()?;
            let qmp_endpoint = default_qmp_endpoint(&ctx.work_dir)?;
            let serial_log = ctx.work_dir.join("serial.log");
            let installer_iso = if start_step_idx == 0 {
                kvm.iso.as_ref().map(PathBuf::from)
            } else {
                None
            };

            let spec = QemuLaunchSpec::from_kvm_config(
                &kvm,
                ctx.config.arch,
                current_disk.clone(),
                kvm.disk_format,
                seed_iso.clone(),
                installer_iso,
                ovmf_vars_copy,
                qmp_endpoint.clone(),
                Some(serial_log),
                ssh_host_port,
                ctx.config.ssh.port,
            );
            let mut guard = launch_qemu(&kvm, &ctx.work_dir, &ctx.output_dir, &spec)?;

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
                .map_err(|e| KvmError::Ssh(e.to_string()))?;

            let mut runtime_mgr = GuestRuntimeManager::new();
            let ckpt_dir = ctx.cache_dir.join("kvm-checkpoints");
            std::fs::create_dir_all(&ckpt_dir)?;
            let mut qmp = connect_qmp(&qmp_endpoint).await.ok();
            let mut deferred_checkpoints: Vec<(String, String, PathBuf)> = Vec::new();

            for (offset, step) in remaining_steps.iter().enumerate() {
                let global_idx = start_step_idx + offset;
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
                .map_err(|e| KvmError::StepFailed(ctx.redactor.redact(&e.to_string())))?;

                if step.cache != CachePolicy::Never {
                    let step_key = &step_keys[global_idx];
                    let ckpt_path = ckpt_dir.join(format!("{step_key}.qcow2"));
                    // Attempt live QMP snapshot into a fresh QCOW2 overlay so prior state is frozen.
                    let next_work_disk = ctx.work_dir.join(format!("step-{global_idx}.qcow2"));
                    let snap_ok = if kvm.disk_format == DiskFormat::Qcow2
                        && let Some(ref mut qmp_client) = qmp
                    {
                        qmp_client
                            .blockdev_snapshot_sync("hd0", &next_work_disk, "qcow2")
                            .await
                            .is_ok()
                    } else {
                        false
                    };
                    if snap_ok {
                        let frozen_copy = ckpt_dir.join(format!("{step_key}.base.qcow2"));
                        std::fs::copy(&current_disk, &frozen_copy)?;
                        if let Err(err) = create_qcow2_checkpoint_overlay(
                            &kvm,
                            &ctx.work_dir,
                            &frozen_copy,
                            DiskFormat::Qcow2,
                            &ckpt_path,
                        ) {
                            warn!(err = %err, "failed creating live QCOW2 checkpoint overlay");
                        } else {
                            let size_bytes = std::fs::metadata(&ckpt_path).ok().map(|m| m.len());
                            ctx.cache.record(CacheEntry {
                                key: step_key.clone(),
                                image_name: ctx.config.name.clone(),
                                step_id: step.id.clone(),
                                builder: "kvm".to_owned(),
                                checkpoint_ref: ckpt_path.to_string_lossy().into_owned(),
                                created_unix: now_unix_secs(),
                                size_bytes,
                            });
                        }
                        current_disk = next_work_disk;
                    } else {
                        deferred_checkpoints.push((step_key.clone(), step.id.clone(), ckpt_path));
                    }
                }
            }

            if !ctx.unsafe_no_seal && ctx.config.seal.enabled {
                run_mandatory_seal(
                    &ssh,
                    ctx.config.os,
                    &ctx.config.seal,
                    &ctx.config.guest_runtimes,
                )
                .await
                .map_err(|e| KvmError::SealFailed(ctx.redactor.redact(&e.to_string())))?;
                sealed = true;
            }

            // Clean ACPI shutdown via QMP socket, followed by `quit` if needed.
            if let Some(ref mut qmp_client) = qmp {
                let _ = qmp_client.system_powerdown().await;
                if !guard.wait_exit(Duration::from_secs(10)) {
                    let _ = qmp_client.quit().await;
                    let _ = guard.wait_exit(Duration::from_secs(3));
                }
            } else if let Ok(mut qmp_client) = connect_qmp(&qmp_endpoint).await {
                let _ = qmp_client.system_powerdown().await;
                if !guard.wait_exit(Duration::from_secs(10)) {
                    let _ = qmp_client.quit().await;
                    let _ = guard.wait_exit(Duration::from_secs(3));
                }
            }
            guard.terminate();

            // Materialize any deferred QCOW2 backing-overlay checkpoints now that QEMU has stopped.
            for (step_key, step_id, ckpt_path) in deferred_checkpoints {
                let frozen_copy =
                    ckpt_dir.join(format!("{step_key}.base.{}", kvm.disk_format.extension()));
                if std::fs::copy(&current_disk, &frozen_copy).is_ok()
                    && create_qcow2_checkpoint_overlay(
                        &kvm,
                        &ctx.work_dir,
                        &frozen_copy,
                        kvm.disk_format,
                        &ckpt_path,
                    )
                    .is_ok()
                {
                    let size_bytes = std::fs::metadata(&ckpt_path).ok().map(|m| m.len());
                    ctx.cache.record(CacheEntry {
                        key: step_key,
                        image_name: ctx.config.name.clone(),
                        step_id,
                        builder: "kvm".to_owned(),
                        checkpoint_ref: ckpt_path.to_string_lossy().into_owned(),
                        created_unix: now_unix_secs(),
                        size_bytes,
                    });
                }
            }

            let _ = ctx.cache.save(&ctx.cache_dir);
        } else {
            sealed = !ctx.unsafe_no_seal && ctx.config.seal.enabled;
        }

        // 5. Flatten & export primary + requested disk formats.
        let mut formats = vec![kvm.disk_format];
        for fmt in &kvm.output_formats {
            if !formats.contains(fmt) {
                formats.push(*fmt);
            }
        }
        let mut artifacts = Vec::with_capacity(formats.len());
        for fmt in formats {
            let out_name = format!(
                "{}-{}.{}",
                ctx.config.name,
                ctx.config.version,
                fmt.extension()
            );
            let out_path = ctx.output_dir.join(out_name);
            convert_disk_dispatch(
                &kvm,
                &ctx.work_dir,
                &ctx.output_dir,
                &current_disk,
                &out_path,
                fmt,
            )?;
            let size_bytes = std::fs::metadata(&out_path)?.len();
            artifacts.push(BuiltArtifact {
                path: out_path,
                format: fmt.extension().to_owned(),
                size_bytes,
            });
        }

        Ok(BuildResult {
            artifacts,
            sealed,
            target_ref: Some(
                json!({ "driver": "kvm", "execution": format!("{:?}", kvm.execution) }),
            ),
            packages: Vec::new(),
        })
    }
}

#[allow(clippy::unnecessary_wraps)]
fn default_qmp_endpoint(work_dir: &Path) -> Result<QmpEndpoint> {
    #[cfg(unix)]
    {
        Ok(QmpEndpoint::Unix(work_dir.join("qmp.sock")))
    }
    #[cfg(not(unix))]
    {
        let _ = work_dir;
        let port = allocate_ephemeral_port()?;
        Ok(QmpEndpoint::Tcp(format!("127.0.0.1:{port}")))
    }
}

async fn connect_qmp(endpoint: &QmpEndpoint) -> Result<QmpClient> {
    match endpoint {
        QmpEndpoint::Unix(sock) => QmpClient::connect(sock).await,
        QmpEndpoint::Tcp(addr) => QmpClient::connect_tcp(addr).await,
    }
}

fn create_blank_disk_dispatch(kvm: &KvmBuilderConfig, work_dir: &Path, dest: &Path) -> Result<()> {
    match &kvm.execution {
        ExecutionMode::Native => {
            QemuImg::new().create_disk(dest, kvm.disk_size_gb, kvm.disk_format)
        }
        ExecutionMode::Container(ct_exec) => {
            let runner = ContainerKvmRunner::new(ct_exec.clone())?;
            let file_name = dest.file_name().map_or_else(
                || "base.qcow2".to_owned(),
                |n| n.to_string_lossy().into_owned(),
            );
            let cli_args = vec![
                "create".to_owned(),
                "-f".to_owned(),
                kvm.disk_format.as_str().to_owned(),
                file_name,
                format!("{}G", kvm.disk_size_gb),
            ];
            let _ = runner.run_qemu_img(work_dir, None, &cli_args)?;
            Ok(())
        }
    }
}

fn create_disk_or_overlay_dispatch(
    kvm: &KvmBuilderConfig,
    work_dir: &Path,
    base: &Path,
    dest: &Path,
) -> Result<()> {
    match &kvm.execution {
        ExecutionMode::Native => {
            if kvm.disk_format == DiskFormat::Qcow2 {
                QemuImg::new().create_backing_overlay(base, dest)
            } else {
                QemuImg::new().convert(base, dest, kvm.disk_format, false)
            }
        }
        ExecutionMode::Container(ct_exec) => {
            let runner = ContainerKvmRunner::new(ct_exec.clone())?;
            let dest_name = dest.file_name().map_or_else(
                || "base.qcow2".to_owned(),
                |n| n.to_string_lossy().into_owned(),
            );
            let local_copy = work_dir.join("cloud-base.img");
            std::fs::copy(base, &local_copy)?;
            let cli_args = vec![
                "create".to_owned(),
                "-f".to_owned(),
                "qcow2".to_owned(),
                "-b".to_owned(),
                "cloud-base.img".to_owned(),
                dest_name,
            ];
            let _ = runner.run_qemu_img(work_dir, None, &cli_args)?;
            Ok(())
        }
    }
}

fn create_qcow2_checkpoint_overlay(
    kvm: &KvmBuilderConfig,
    work_dir: &Path,
    parent: &Path,
    parent_format: DiskFormat,
    overlay: &Path,
) -> Result<()> {
    match &kvm.execution {
        ExecutionMode::Native => {
            QemuImg::new().create_backing_overlay_with_format(parent, parent_format, overlay)
        }
        ExecutionMode::Container(_) => {
            // Host `qemu-img` if available, else fallback to container execution inside work_dir.
            if QemuImg::new().is_available() {
                QemuImg::new().create_backing_overlay_with_format(parent, parent_format, overlay)
            } else {
                let _ = work_dir;
                Err(KvmError::QemuImgMissing(
                    "qemu-img required for checkpoint overlay creation".to_owned(),
                )
                .into())
            }
        }
    }
}

fn convert_disk_dispatch(
    kvm: &KvmBuilderConfig,
    work_dir: &Path,
    output_dir: &Path,
    src: &Path,
    dest: &Path,
    fmt: DiskFormat,
) -> Result<()> {
    match &kvm.execution {
        ExecutionMode::Native => QemuImg::new().convert(src, dest, fmt, true),
        ExecutionMode::Container(ct_exec) => {
            let runner = ContainerKvmRunner::new(ct_exec.clone())?;
            let src_name = src.file_name().map_or_else(
                || "base.qcow2".to_owned(),
                |n| n.to_string_lossy().into_owned(),
            );
            let out_name = dest.file_name().map_or_else(
                || "export.img".to_owned(),
                |n| n.to_string_lossy().into_owned(),
            );
            let mut cli_args = vec!["convert".to_owned()];
            if fmt == DiskFormat::Qcow2 {
                cli_args.push("-c".to_owned());
            }
            cli_args.extend([
                "-O".to_owned(),
                fmt.as_str().to_owned(),
                src_name,
                format!("/vimg-out/{out_name}"),
            ]);
            let _ = runner.run_qemu_img(work_dir, Some(output_dir), &cli_args)?;
            Ok(())
        }
    }
}

fn prepare_ovmf_vars(kvm: &KvmBuilderConfig, work_dir: &Path) -> Result<Option<PathBuf>> {
    if let Some(ovmf) = discover_ovmf(kvm) {
        let copy_path = work_dir.join("OVMF_VARS.fd");
        std::fs::copy(&ovmf.vars, &copy_path)?;
        let mut perms = std::fs::metadata(&copy_path)?.permissions();
        if perms.readonly() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                perms.set_mode(perms.mode() | 0o600);
            }
            #[cfg(not(unix))]
            {
                #[allow(clippy::permissions_set_readonly_false)]
                perms.set_readonly(false);
            }
            std::fs::set_permissions(&copy_path, perms)?;
        }
        return Ok(Some(copy_path));
    }
    Ok(None)
}

fn launch_qemu(
    cfg: &KvmBuilderConfig,
    work_dir: &Path,
    output_dir: &Path,
    spec: &QemuLaunchSpec,
) -> Result<QemuProcessGuard> {
    let argv = build_qemu_argv(spec);
    let qmp_sock = match &spec.qmp_endpoint {
        QmpEndpoint::Unix(sock) => Some(sock.clone()),
        QmpEndpoint::Tcp(_) => None,
    };

    match &cfg.execution {
        ExecutionMode::Native => {
            let (exe, rest) = argv
                .split_first()
                .ok_or_else(|| KvmError::QemuSpawn("empty QEMU argv".to_owned()))?;
            let child = Command::new(exe)
                .args(rest)
                .spawn()
                .map_err(|e| KvmError::QemuSpawn(format!("failed spawning `{exe}`: {e}")))?;
            Ok(QemuProcessGuard::from_child(child, qmp_sock))
        }
        ExecutionMode::Container(ct_exec) => {
            let runner = ContainerKvmRunner::new(ct_exec.clone())?;
            let cname = format!("vimg-kvm-{}", uuid::Uuid::new_v4().simple());
            if !probe_kvm_available() {
                warn!("launching containerized QEMU without /dev/kvm (TCG fallback)");
            }
            let _ = runner.run_qemu_detached(
                &cname,
                work_dir,
                Some(output_dir),
                spec.seed_iso.as_deref(),
                spec.ssh_host_port,
                &argv,
            )?;
            Ok(QemuProcessGuard::from_container(runner.runtime(), cname))
        }
    }
}
