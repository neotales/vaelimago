//! Container disk builder: runs a Linux container from `base_image`, executes
//! declarative [`vaelimago_core::StepSpec`] items in order, exports the container rootfs tar,
//! and packages it as an OCI layout tarball or VM disk image (`qcow2`, `raw`,
//! `vdi`, `vmdk`, `vhdx`).

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::path::Path;

use serde_json::json;
use sha2::{Digest, Sha256};
use tracing::info;
use vaelimago_core::{
    BuildContext, BuildResult, BuiltArtifact, ContainerBuilderConfig, ContainerBuilderMode,
    ContainerOutputFormat, CoreError, DiskFormat, GuestOs, GuestRuntimeSpec, GuestScriptEntry,
    GuestToolKind, ImageConfig, Result, ScriptInterpreter, StepKind, VaelhearthAction,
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

/// Container runtime operations required to stage payloads and execute steps inside a container.
pub trait ContainerOps {
    /// Executes a literal command inside `container` with environment bindings.
    fn exec_in_container(
        &self,
        container: &str,
        argv: &[String],
        env: &[(String, String)],
    ) -> crate::error::Result<Vec<u8>>;

    /// Copies a host file at `local` into `container` at `remote_path`.
    fn copy_into(
        &self,
        local: &Path,
        container: &str,
        remote_path: &str,
    ) -> crate::error::Result<()>;
}

impl ContainerOps for DetectedRuntime {
    fn exec_in_container(
        &self,
        container: &str,
        argv: &[String],
        env: &[(String, String)],
    ) -> crate::error::Result<Vec<u8>> {
        (*self).exec_in_container(container, argv, env)
    }

    fn copy_into(
        &self,
        local: &Path,
        container: &str,
        remote_path: &str,
    ) -> crate::error::Result<()> {
        (*self).copy_into(local, container, remote_path)
    }
}

fn execute_container_steps(
    runtime: DetectedRuntime,
    container: &str,
    ct: &ContainerBuilderConfig,
    ctx: &mut BuildContext,
) -> Result<BuildResult> {
    let sealed = execute_container_steps_with(&runtime, container, ctx)?;
    let config = &ctx.config;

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

/// Executes all declarative [`vaelimago_core::StepSpec`] items and mandatory sealing
/// inside `container` using `ops`, returning whether sealing completed cleanly.
pub fn execute_container_steps_with<C: ContainerOps>(
    ops: &C,
    container: &str,
    ctx: &mut BuildContext,
) -> Result<bool> {
    std::fs::create_dir_all(&ctx.work_dir)?;
    let config: ImageConfig = ctx.config.clone();
    let mut pushed_tools = BTreeSet::new();
    let mut script_seq = 0_u64;

    for step in &config.steps {
        let mut envs: Vec<(String, String)> = step
            .env
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        for (k, uri) in &step.secret_env {
            let val = ctx
                .resolver
                .resolve_value(uri, &mut ctx.secrets, &ctx.redactor)?;
            envs.push((k.clone(), val.as_str().to_owned()));
        }

        let step_res: crate::error::Result<()> = match &step.kind {
            StepKind::Exec { argv } => ops.exec_in_container(container, argv, &envs).map(|_| ()),
            StepKind::Shell {
                command,
                interpreter,
            } => {
                let argv = build_container_shell_argv(command, interpreter.as_deref());
                ops.exec_in_container(container, &argv, &envs).map(|_| ())
            }
            StepKind::Script {
                interpreter,
                path,
                inline,
                args,
                cwd,
            } => {
                let bytes = match (path.as_deref(), inline.as_deref()) {
                    (Some(local_path), None) => {
                        std::fs::read(local_path).map_err(ContainerError::Io)
                    }
                    (None, Some(code)) => Ok(code.as_bytes().to_vec()),
                    (Some(_), Some(_)) => Err(ContainerError::Validation(format!(
                        "step `{}` script cannot specify both `path` and `inline`",
                        step.id
                    ))),
                    (None, None) => Err(ContainerError::Validation(format!(
                        "step `{}` script must specify either `path` or `inline`",
                        step.id
                    ))),
                }?;
                let remote_script = vaelimago_ssh::staged_script_path(
                    GuestOs::Linux,
                    &step.id,
                    interpreter,
                    path.as_deref(),
                );
                let file_name = remote_script.rsplit('/').next().unwrap_or("step.sh");
                let local_tmp = ctx.work_dir.join(format!("script-{file_name}"));
                std::fs::write(&local_tmp, bytes).map_err(ContainerError::Io)?;
                ops.exec_in_container(
                    container,
                    &[
                        "mkdir".to_owned(),
                        "-p".to_owned(),
                        vaelimago_ssh::UNIX_SCRIPTS_STAGING_DIR.to_owned(),
                    ],
                    &[],
                )?;
                let copy_res = ops.copy_into(&local_tmp, container, &remote_script);
                let _ = std::fs::remove_file(&local_tmp);
                copy_res?;
                ops.exec_in_container(
                    container,
                    &["chmod".to_owned(), "0700".to_owned(), remote_script.clone()],
                    &[],
                )?;
                let argv =
                    build_container_script_argv(interpreter, &remote_script, args, cwd.as_deref());
                ops.exec_in_container(container, &argv, &envs).map(|_| ())
            }
            StepKind::Upload {
                source,
                destination,
                ..
            } => ops.copy_into(source, container, destination),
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
                let copy_res = ops.copy_into(&tmp, container, destination);
                let _ = std::fs::remove_file(&tmp);
                copy_res
            }
            StepKind::Vjs {
                engine,
                scripts,
                cwd,
            } => {
                let tool = engine.unwrap_or(GuestToolKind::VjsLite);
                let remote_bin =
                    ensure_container_tool_pushed(ops, container, &config, tool, &mut pushed_tools)?;
                for entry in scripts {
                    let (target_arg, script_args) = match entry {
                        GuestScriptEntry::Local { path, args } => {
                            let filename = path
                                .file_name()
                                .and_then(|n| n.to_str())
                                .unwrap_or("script.ts");
                            let remote_script =
                                next_container_script_path(&mut script_seq, filename);
                            copy_container_file(ops, path, container, &remote_script)?;
                            (remote_script, args.as_slice())
                        }
                        GuestScriptEntry::Inline {
                            filename,
                            code,
                            args,
                        } => {
                            let remote_script =
                                next_container_script_path(&mut script_seq, filename);
                            copy_container_bytes(
                                ops,
                                &ctx.work_dir,
                                code.as_bytes(),
                                container,
                                &remote_script,
                            )?;
                            (remote_script, args.as_slice())
                        }
                        GuestScriptEntry::Remote { specifier, args } => {
                            (specifier.clone(), args.as_slice())
                        }
                    };
                    let cmd = vaelimago_ssh::build_vjs_command(
                        GuestOs::Linux,
                        &remote_bin,
                        &target_arg,
                        script_args,
                        cwd.as_deref(),
                    );
                    ops.exec_in_container(
                        container,
                        &["/bin/sh".to_owned(), "-eu".to_owned(), "-c".to_owned(), cmd],
                        &envs,
                    )?;
                }
                Ok(())
            }
            StepKind::Vaelhearth { actions, cwd } => {
                let remote_bin = ensure_container_tool_pushed(
                    ops,
                    container,
                    &config,
                    GuestToolKind::Vaelhearth,
                    &mut pushed_tools,
                )?;
                for action in actions {
                    let staged = match action {
                        VaelhearthAction::Script { filename, code, .. } => {
                            script_seq = script_seq.saturating_add(1);
                            let safe = sanitize_script_filename(filename);
                            let remote_script = format!(
                                "{}/scripts/vh_{}_{safe}",
                                vaelimago_ssh::UNIX_RT_STAGING_DIR,
                                script_seq
                            );
                            copy_container_bytes(
                                ops,
                                &ctx.work_dir,
                                code.as_bytes(),
                                container,
                                &remote_script,
                            )?;
                            Some(remote_script)
                        }
                        _ => None,
                    };
                    let cmd = vaelimago_ssh::build_vaelhearth_command(
                        GuestOs::Linux,
                        &remote_bin,
                        action,
                        staged.as_deref(),
                        cwd.as_deref(),
                    );
                    ops.exec_in_container(
                        container,
                        &["/bin/sh".to_owned(), "-eu".to_owned(), "-c".to_owned(), cmd],
                        &envs,
                    )?;
                }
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
        ops.exec_in_container(container, &argv, &[])
            .map_err(|err| {
                let redacted = ctx.redactor.redact(&err.to_string());
                CoreError::driver(err.code(), redacted)
            })?;
        true
    } else {
        false
    };

    Ok(sealed)
}

fn ensure_container_tool_pushed<C: ContainerOps>(
    ops: &C,
    container: &str,
    config: &ImageConfig,
    tool: GuestToolKind,
    pushed: &mut BTreeSet<GuestToolKind>,
) -> crate::error::Result<String> {
    let remote_bin = vaelimago_ssh::GuestRuntimeManager::remote_binary_path(config, tool);
    if pushed.contains(&tool) {
        return Ok(remote_bin);
    }

    let spec = config
        .guest_runtimes
        .iter()
        .find(|r| r.tool == tool)
        .cloned()
        .unwrap_or(GuestRuntimeSpec {
            tool,
            ..GuestRuntimeSpec::default()
        });

    let local_path = vaelimago_ssh::resolve_local_tool_binary(&spec, GuestOs::Linux, config.arch)
        .map_err(|e| ContainerError::Validation(e.to_string()))?;

    if let Some(expected) = &spec.sha256 {
        let bytes = std::fs::read(&local_path)?;
        let digest = Sha256::digest(&bytes);
        let mut actual = String::with_capacity(64);
        for b in digest {
            let _ = write!(actual, "{b:02x}");
        }
        if !actual.eq_ignore_ascii_case(expected) {
            return Err(ContainerError::Validation(format!(
                "SHA-256 mismatch for guest tool `{}` ({}): expected {expected}, got {actual}",
                local_path.display(),
                tool.unix_binary_name()
            )));
        }
    }

    let remote_dir = remote_bin
        .rsplit_once('/')
        .map_or("/tmp", |(d, _)| if d.is_empty() { "/" } else { d });
    ops.exec_in_container(
        container,
        &["mkdir".to_owned(), "-p".to_owned(), remote_dir.to_owned()],
        &[],
    )?;
    ops.copy_into(&local_path, container, &remote_bin)?;
    ops.exec_in_container(
        container,
        &["chmod".to_owned(), "0755".to_owned(), remote_bin.clone()],
        &[],
    )?;
    pushed.insert(tool);
    Ok(remote_bin)
}

fn copy_container_file<C: ContainerOps>(
    ops: &C,
    local_path: &Path,
    container: &str,
    remote_path: &str,
) -> crate::error::Result<()> {
    let remote_dir = remote_path
        .rsplit_once('/')
        .map_or("/tmp", |(d, _)| if d.is_empty() { "/" } else { d });
    ops.exec_in_container(
        container,
        &["mkdir".to_owned(), "-p".to_owned(), remote_dir.to_owned()],
        &[],
    )?;
    ops.copy_into(local_path, container, remote_path)?;
    ops.exec_in_container(
        container,
        &[
            "chmod".to_owned(),
            "0644".to_owned(),
            remote_path.to_owned(),
        ],
        &[],
    )?;
    Ok(())
}

fn copy_container_bytes<C: ContainerOps>(
    ops: &C,
    work_dir: &Path,
    bytes: &[u8],
    container: &str,
    remote_path: &str,
) -> crate::error::Result<()> {
    let file_name = remote_path.rsplit('/').next().unwrap_or("payload.ts");
    let local_tmp = work_dir.join(format!("rt-{file_name}"));
    std::fs::write(&local_tmp, bytes)?;
    let copy_res = copy_container_file(ops, &local_tmp, container, remote_path);
    let _ = std::fs::remove_file(&local_tmp);
    copy_res
}

fn next_container_script_path(seq: &mut u64, filename: &str) -> String {
    *seq = seq.saturating_add(1);
    let safe_name = sanitize_script_filename(filename);
    format!(
        "{}/scripts/{}_{safe_name}",
        vaelimago_ssh::UNIX_RT_STAGING_DIR,
        *seq
    )
}

fn sanitize_script_filename(filename: &str) -> String {
    filename
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect()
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

/// Builds literal `exec_in_container` argv for [`StepKind::Shell`] inside a Linux container.
#[must_use]
pub fn build_container_shell_argv(command: &str, interpreter: Option<&str>) -> Vec<String> {
    let interp = interpreter.map(str::trim).filter(|s| !s.is_empty());
    let Some(interp) = interp else {
        return vec!["/bin/sh".to_owned(), "-euc".to_owned(), command.to_owned()];
    };

    match interp.to_ascii_lowercase().as_str() {
        "sh" | "/bin/sh" => vec!["/bin/sh".to_owned(), "-euc".to_owned(), command.to_owned()],
        "bash" | "/bin/bash" | "/usr/bin/bash" => vec![
            interp.to_owned(),
            "-euo".to_owned(),
            "pipefail".to_owned(),
            "-c".to_owned(),
            command.to_owned(),
        ],
        "pwsh" | "pwsh.exe" => vec![
            "pwsh".to_owned(),
            "-NoProfile".to_owned(),
            "-NonInteractive".to_owned(),
            "-Command".to_owned(),
            command.to_owned(),
        ],
        "powershell" | "powershell.exe" => vec![
            "powershell".to_owned(),
            "-NoProfile".to_owned(),
            "-NonInteractive".to_owned(),
            "-ExecutionPolicy".to_owned(),
            "Bypass".to_owned(),
            "-Command".to_owned(),
            command.to_owned(),
        ],
        "python3" | "/usr/bin/python3" | "/usr/local/bin/python3" => {
            vec![interp.to_owned(), "-c".to_owned(), command.to_owned()]
        }
        "python" => vec![
            "/bin/sh".to_owned(),
            "-eu".to_owned(),
            "-c".to_owned(),
            "if command -v python3 >/dev/null 2>&1; then exec python3 -c \"$1\"; \
             elif command -v python >/dev/null 2>&1; then exec python -c \"$1\"; \
             else echo 'python/python3 is not installed on guest' >&2; exit 127; fi"
                .to_owned(),
            "vimg-python".to_owned(),
            command.to_owned(),
        ],
        "cmd" | "cmd.exe" => vec!["cmd.exe".to_owned(), "/C".to_owned(), command.to_owned()],
        _ => vec![interp.to_owned(), "-c".to_owned(), command.to_owned()],
    }
}

/// Builds literal `exec_in_container` argv for a staged [`StepKind::Script`] inside a Linux container.
#[must_use]
pub fn build_container_script_argv(
    interpreter: &ScriptInterpreter,
    staged_path: &str,
    args: &[String],
    cwd: Option<&str>,
) -> Vec<String> {
    if cwd.is_some() || matches!(interpreter, ScriptInterpreter::Python) {
        let cmd = vaelimago_ssh::build_script_file_command(
            GuestOs::Linux,
            interpreter,
            staged_path,
            args,
            cwd,
        );
        return vec!["/bin/sh".to_owned(), "-eu".to_owned(), "-c".to_owned(), cmd];
    }

    let mut cmd_vec = match interpreter {
        ScriptInterpreter::Sh => vec!["/bin/sh".to_owned(), "-eu".to_owned()],
        ScriptInterpreter::Bash => {
            vec!["bash".to_owned(), "-euo".to_owned(), "pipefail".to_owned()]
        }
        ScriptInterpreter::Pwsh => vec![
            "pwsh".to_owned(),
            "-NoProfile".to_owned(),
            "-NonInteractive".to_owned(),
            "-File".to_owned(),
        ],
        ScriptInterpreter::Powershell => vec![
            "powershell".to_owned(),
            "-NoProfile".to_owned(),
            "-NonInteractive".to_owned(),
            "-ExecutionPolicy".to_owned(),
            "Bypass".to_owned(),
            "-File".to_owned(),
        ],
        ScriptInterpreter::Python3 => vec!["python3".to_owned()],
        ScriptInterpreter::Cmd => vec!["cmd.exe".to_owned(), "/C".to_owned()],
        ScriptInterpreter::Custom(bin) => vec![bin.clone()],
        ScriptInterpreter::Python => unreachable!(),
    };
    cmd_vec.push(staged_path.to_owned());
    cmd_vec.extend(args.iter().cloned());
    cmd_vec
}

/// Returns `true` when `fmt` targets a VM virtual disk rather than an OCI tarball.
#[must_use]
pub const fn is_vm_disk_output(fmt: ContainerOutputFormat) -> bool {
    !matches!(fmt, ContainerOutputFormat::OciTar)
}
