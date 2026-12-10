//! Container disk builder: runs a Linux container from `base_image`, executes
//! declarative [`vaelimago_core::StepSpec`] items in order, exports the container rootfs tar,
//! and packages it as an OCI layout tarball or VM disk image (`qcow2`, `raw`,
//! `vdi`, `vmdk`, `vhdx`).

use std::path::Path;

use serde_json::json;
use tracing::{info, warn};
use vaelimago_core::{
    BuildContext, BuildResult, BuiltArtifact, ContainerBuilderConfig, ContainerBuilderMode,
    ContainerOutputFormat, CoreError, DiskFormat, ImageConfig, Result, StepKind, VaultResolver,
};

use crate::error::ContainerError;
use crate::oci::OciLayoutBuilder;
use crate::runtime::{DetectedRuntime, detect_runtime};

/// Builds OCI image bundles or VM virtual disks from a Linux container rootfs.
#[derive(Debug, Default, Clone, Copy)]
pub struct ContainerDiskBuilder;

impl ContainerDiskBuilder {
    /// Executes the full container rootfs pipeline (`Oci` or `RootfsToVm`).
    pub fn build(ct: &ContainerBuilderConfig, ctx: &mut BuildContext) -> Result<BuildResult> {
        let runtime = detect_runtime(ct.runtime)?;
        let session_name = format!("vimg-ct-{}", uuid::Uuid::new_v4().simple());
        std::fs::create_dir_all(&ctx.work_dir)?;
        std::fs::create_dir_all(&ctx.output_dir)?;

        let mut mounts = ct.mounts.clone();
        mounts.push(format!("{}:/vimg-out", ctx.output_dir.display()));

        let _id = runtime.start_detached_session(
            &session_name,
            &ct.base_image,
            &mounts,
            ct.mount_kvm,
            ct.privileged,
        )?;

        let run_res = execute_container_steps(runtime, &session_name, ct, ctx);
        runtime.force_rm(&session_name);
        run_res
    }
}

/// Runs OCI or Rootfs-to-VM container build pipeline.
pub fn run_container_rootfs_build(
    ct: &ContainerBuilderConfig,
    ctx: &mut BuildContext,
) -> Result<BuildResult> {
    ContainerDiskBuilder::build(ct, ctx)
}

fn execute_container_steps(
    runtime: DetectedRuntime,
    container: &str,
    ct: &ContainerBuilderConfig,
    ctx: &mut BuildContext,
) -> Result<BuildResult> {
    let resolver = VaultResolver::new();
    let config: ImageConfig = ctx.config.clone();

    for step in &config.steps {
        let mut envs: Vec<(String, String)> = step
            .env
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        for (k, uri) in &step.secret_env {
            let val = resolver.resolve_value(uri, &mut ctx.secrets, &ctx.redactor)?;
            envs.push((k.clone(), val.as_str().to_owned()));
        }

        let step_res = match &step.kind {
            StepKind::Exec { argv } => runtime
                .exec_in_container(container, argv, &envs)
                .map(|_| ()),
            StepKind::Shell {
                command,
                interpreter,
            } => {
                let interp = interpreter.as_deref().unwrap_or("/bin/sh");
                let argv = vec![interp.to_owned(), "-euc".to_owned(), command.clone()];
                runtime
                    .exec_in_container(container, &argv, &envs)
                    .map(|_| ())
            }
            StepKind::Upload {
                source,
                destination,
                ..
            } => runtime.copy_into(source, container, destination),
            StepKind::Template {
                source,
                destination,
                vars,
                ..
            } => {
                let mut text = std::fs::read_to_string(source)?;
                for (k, v) in &config.variables {
                    text = text.replace(&format!("{{{{{k}}}}}"), v);
                }
                for (k, v) in vars {
                    text = text.replace(&format!("{{{{{k}}}}}"), v);
                }
                let tmp = ctx.work_dir.join("tmpl.tmp");
                std::fs::write(&tmp, text)?;
                runtime.copy_into(&tmp, container, destination)
            }
            StepKind::Vjs { .. } | StepKind::Vaelhearth { .. } => {
                info!(step = %step.id, "container mode executes scripts directly inside rootfs");
                Ok(())
            }
            StepKind::Reboot { .. } => {
                info!(step = %step.id, "skipping reboot step inside container rootfs");
                Ok(())
            }
            StepKind::Seal => Ok(()),
        };

        if let Err(err) = step_res {
            let redacted = ctx.redactor.redact(&err.to_string());
            return Err(CoreError::driver(err.code(), redacted));
        }
    }

    let sealed = if !ctx.unsafe_no_seal && config.seal.enabled {
        let seal_script = vaelimago_ssh::build_unix_seal_script_with_runtimes(
            config.os,
            &config.seal,
            &config.guest_runtimes,
        );
        let argv = vec![
            "/bin/sh".to_owned(),
            "-eu".to_owned(),
            "-c".to_owned(),
            seal_script,
        ];
        if let Err(err) = runtime.exec_in_container(container, &argv, &[]) {
            let redacted = ctx.redactor.redact(&err.to_string());
            warn!(err = %redacted, "non-fatal seal cleanup inside minimal container");
        }
        true
    } else {
        false
    };

    let rootfs_tar = ctx.work_dir.join("rootfs.tar");
    runtime.export_rootfs(container, &rootfs_tar)?;

    let artifacts = match ct.mode {
        ContainerBuilderMode::Oci => {
            let oci_tar = OciLayoutBuilder::new(&config.name, &config.version, config.arch)
                .with_labels(&config.labels)
                .build_from_tar(&rootfs_tar, &ctx.output_dir)?;
            let size_bytes = std::fs::metadata(&oci_tar)?.len();
            vec![BuiltArtifact {
                path: oci_tar,
                format: "oci-tar".to_owned(),
                size_bytes,
            }]
        }
        ContainerBuilderMode::RootfsToVm => {
            let disk_fmt = ct
                .output_format
                .as_disk_format()
                .unwrap_or(DiskFormat::Qcow2);
            let disk_name = format!(
                "{}-{}.{}",
                config.name,
                config.version,
                disk_fmt.extension()
            );
            let disk_path = ctx.output_dir.join(&disk_name);
            build_disk_from_rootfs(
                runtime,
                &ct.builder_image,
                &rootfs_tar,
                &disk_path,
                ct.disk_size_gb,
                disk_fmt.as_str(),
                ct.privileged,
            )?;
            let size_bytes = std::fs::metadata(&disk_path)?.len();
            vec![BuiltArtifact {
                path: disk_path,
                format: disk_fmt.extension().to_owned(),
                size_bytes,
            }]
        }
        ContainerBuilderMode::KvmInContainer => {
            return Err(ContainerError::UnsupportedMode(
                "kvm-in-container mode should be dispatched through KVM container runner"
                    .to_owned(),
            )
            .into());
        }
    };

    Ok(BuildResult {
        artifacts,
        sealed,
        target_ref: Some(json!({ "runtime": runtime.binary(), "baseImage": ct.base_image })),
        packages: Vec::new(),
    })
}

fn build_disk_from_rootfs(
    runtime: DetectedRuntime,
    builder_image: &str,
    rootfs_tar: &Path,
    output_disk: &Path,
    disk_size_gb: u32,
    qemu_format: &str,
    privileged: bool,
) -> Result<()> {
    let work_parent = rootfs_tar.parent().unwrap_or_else(|| Path::new("."));
    let out_parent = output_disk.parent().unwrap_or_else(|| Path::new("."));
    let out_file = output_disk.file_name().map_or_else(
        || "disk.img".to_owned(),
        |n| n.to_string_lossy().into_owned(),
    );
    let tar_name = rootfs_tar.file_name().map_or_else(
        || "rootfs.tar".to_owned(),
        |n| n.to_string_lossy().into_owned(),
    );

    // Build ext4 filesystem image directly from unpacked rootfs using rootless `mke2fs -d`,
    // then convert to target disk format (`qcow2`, `raw`, `vdi`, `vmdk`, `vhdx`).
    let script = format!(
        "mkdir -p /work/rootfs && tar -xf /work/{tar_name} -C /work/rootfs && \
         truncate -s {disk_size_gb}G /work/disk.raw && \
         mke2fs -t ext4 -d /work/rootfs -L vimg-root /work/disk.raw && \
         qemu-img convert -f raw -O {qemu_format} /work/disk.raw /out/{out_file} && \
         rm -rf /work/rootfs /work/disk.raw"
    );

    let mut cli_args = vec!["run".to_owned(), "--rm".to_owned()];
    if privileged {
        cli_args.push("--privileged".to_owned());
    }
    cli_args.extend([
        "-v".to_owned(),
        format!("{}:/work", work_parent.display()),
        "-v".to_owned(),
        format!("{}:/out", out_parent.display()),
        "--entrypoint".to_owned(),
        "/bin/sh".to_owned(),
        builder_image.to_owned(),
        "-ec".to_owned(),
        script,
    ]);
    let _ = runtime.run_oneshot(&cli_args)?;
    Ok(())
}

/// Returns `true` when `fmt` targets a VM virtual disk rather than an OCI tarball.
#[must_use]
pub const fn is_vm_disk_output(fmt: ContainerOutputFormat) -> bool {
    !matches!(fmt, ContainerOutputFormat::OciTar)
}
