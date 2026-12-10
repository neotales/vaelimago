//! Container runtime detection and literal-argv execution (`docker` / `podman`)
//! backed by `neotales-exec` and `neotales-docker`.

use std::path::Path;

use neotales_docker::{ContextResolver, EngineKind, EngineProfile};
use neotales_exec::{Command, which};
use tracing::{debug, info};
use vaelimago_core::{ContainerExecConfig, ContainerRuntimeKind};

use crate::error::{ContainerError, Result};

/// Detected host container runtime (`docker` or `podman`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DetectedRuntime {
    /// Docker CLI / Docker Engine.
    Docker,
    /// Podman CLI / Podman service.
    Podman,
}

impl DetectedRuntime {
    /// Returns the CLI executable name (`"docker"` or `"podman"`).
    #[must_use]
    pub const fn binary(self) -> &'static str {
        match self {
            Self::Docker => "docker",
            Self::Podman => "podman",
        }
    }

    /// Returns the matching `neotales_docker::EngineKind`.
    #[must_use]
    pub const fn engine(self) -> EngineKind {
        match self {
            Self::Docker => EngineKind::Docker,
            Self::Podman => EngineKind::Podman,
        }
    }

    /// Queries the container daemon for basic engine info (`<bin> info --format {{.OSType}}`).
    pub fn daemon_info(self) -> Result<String> {
        let cli_args = vec![
            "info".to_owned(),
            "--format".to_owned(),
            "{{.OSType}}".to_owned(),
        ];
        let out = run_cli(self.binary(), &cli_args)?;
        Ok(String::from_utf8_lossy(&out).trim().to_owned())
    }

    /// Starts a sleeping long-lived container and returns its container ID.
    pub fn start_detached_session(
        self,
        name: &str,
        image: &str,
        mounts: &[String],
        mount_kvm: bool,
        privileged: bool,
    ) -> Result<String> {
        let mut cli_args = vec![
            "run".to_owned(),
            "-d".to_owned(),
            "--rm".to_owned(),
            "--name".to_owned(),
            name.to_owned(),
            "--entrypoint".to_owned(),
            "/bin/sh".to_owned(),
        ];
        if privileged {
            cli_args.push("--privileged".to_owned());
        }
        if mount_kvm && Path::new("/dev/kvm").exists() {
            cli_args.push("--device".to_owned());
            cli_args.push("/dev/kvm:/dev/kvm".to_owned());
        }
        for mount in mounts {
            cli_args.push("-v".to_owned());
            cli_args.push(mount.clone());
        }
        cli_args.push(image.to_owned());
        cli_args.push("-c".to_owned());
        cli_args.push("while true; do sleep 60; done".to_owned());

        let out = run_cli(self.binary(), &cli_args)?;
        let id = String::from_utf8_lossy(&out).trim().to_owned();
        info!(runtime = self.binary(), container = %name, id = %id, "started container session");
        Ok(id)
    }

    /// Executes a literal command inside a running container without shell interpolation.
    pub fn exec_in_container(
        self,
        container: &str,
        argv: &[String],
        env: &[(String, String)],
    ) -> Result<Vec<u8>> {
        let mut cli_args = vec!["exec".to_owned()];
        for (key, value) in env {
            cli_args.push("-e".to_owned());
            cli_args.push(format!("{key}={value}"));
        }
        cli_args.push(container.to_owned());
        cli_args.extend(argv.iter().cloned());
        run_cli(self.binary(), &cli_args)
    }

    /// Copies a host file into a running container (`docker cp` / `podman cp`).
    pub fn copy_into(self, local: &Path, container: &str, remote_path: &str) -> Result<()> {
        let dest = format!("{container}:{remote_path}");
        let cli_args = vec!["cp".to_owned(), local.to_string_lossy().into_owned(), dest];
        let _ = run_cli(self.binary(), &cli_args)?;
        Ok(())
    }

    /// Exports a container's merged rootfs as a tar archive (`docker export -o ...`).
    pub fn export_rootfs(self, container: &str, out_tar: &Path) -> Result<()> {
        let cli_args = vec![
            "export".to_owned(),
            "-o".to_owned(),
            out_tar.to_string_lossy().into_owned(),
            container.to_owned(),
        ];
        let _ = run_cli(self.binary(), &cli_args)?;
        Ok(())
    }

    /// Force-removes a container, ignoring errors during cleanup.
    pub fn force_rm(self, container: &str) {
        let cli_args = vec!["rm".to_owned(), "-f".to_owned(), container.to_owned()];
        let _ = run_cli(self.binary(), &cli_args);
    }

    /// Runs a container with literal arguments.
    pub fn run_oneshot(self, cli_args: &[String]) -> Result<Vec<u8>> {
        run_cli(self.binary(), cli_args)
    }
}

/// Probes the host for the requested [`ContainerRuntimeKind`] without shell evaluation.
pub fn detect_runtime(pref: ContainerRuntimeKind) -> Result<DetectedRuntime> {
    match pref {
        ContainerRuntimeKind::Docker => {
            if which("docker").is_some() {
                return Ok(DetectedRuntime::Docker);
            }
            Err(ContainerError::RuntimeMissing(
                "`docker` binary not found in PATH".to_owned(),
            ))
        }
        ContainerRuntimeKind::Podman => {
            if which("podman").is_some() {
                return Ok(DetectedRuntime::Podman);
            }
            Err(ContainerError::RuntimeMissing(
                "`podman` binary not found in PATH".to_owned(),
            ))
        }
        ContainerRuntimeKind::Auto => {
            let docker_ctx_ok = ContextResolver::from_environment()
                .is_ok_and(|resolver| resolver.resolve_for(EngineProfile::docker()).is_ok());
            if which("docker").is_some() && (docker_ctx_ok || daemon_ok("docker")) {
                return Ok(DetectedRuntime::Docker);
            }
            let podman_ctx_ok = ContextResolver::from_environment().is_ok_and(|resolver| {
                resolver
                    .resolve_for(EngineProfile::explicit(EngineKind::Podman))
                    .is_ok()
            });
            if which("podman").is_some() && (podman_ctx_ok || daemon_ok("podman")) {
                return Ok(DetectedRuntime::Podman);
            }
            if which("docker").is_some() {
                return Ok(DetectedRuntime::Docker);
            }
            if which("podman").is_some() {
                return Ok(DetectedRuntime::Podman);
            }
            Err(ContainerError::RuntimeMissing(
                "neither `docker` nor `podman` found in PATH".to_owned(),
            ))
        }
    }
}

/// Resolved container CLI binary and engine profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DetectedContainerRuntime {
    /// Engine kind (`Docker` or `Podman`).
    pub engine: EngineKind,
    /// CLI executable name (`"docker"` or `"podman"`).
    pub binary: &'static str,
}

impl From<DetectedRuntime> for DetectedContainerRuntime {
    fn from(rt: DetectedRuntime) -> Self {
        Self {
            engine: rt.engine(),
            binary: rt.binary(),
        }
    }
}

impl From<DetectedContainerRuntime> for DetectedRuntime {
    fn from(rt: DetectedContainerRuntime) -> Self {
        match rt.engine {
            EngineKind::Podman => Self::Podman,
            EngineKind::Docker | EngineKind::Nerdctl => Self::Docker,
        }
    }
}

impl DetectedContainerRuntime {
    /// Probes the host for the requested [`ContainerRuntimeKind`] without shell evaluation.
    pub fn detect(kind: ContainerRuntimeKind) -> vaelimago_core::Result<Self> {
        detect_runtime(kind).map(Self::from).map_err(Into::into)
    }

    /// Returns the underlying [`DetectedRuntime`].
    #[must_use]
    pub fn runtime(self) -> DetectedRuntime {
        DetectedRuntime::from(self)
    }

    /// Starts a sleeping long-lived container and returns its container ID.
    pub fn start_detached_session(
        self,
        name: &str,
        image: &str,
        mounts: &[String],
        mount_kvm: bool,
        privileged: bool,
    ) -> vaelimago_core::Result<String> {
        self.runtime()
            .start_detached_session(name, image, mounts, mount_kvm, privileged)
            .map_err(Into::into)
    }

    /// Executes a literal command inside a running container.
    pub fn exec_in_container(
        self,
        container: &str,
        argv: &[String],
        env: &[(String, String)],
    ) -> vaelimago_core::Result<Vec<u8>> {
        self.runtime()
            .exec_in_container(container, argv, env)
            .map_err(Into::into)
    }

    /// Copies a host file into a running container (`docker cp` / `podman cp`).
    pub fn copy_into(
        self,
        local: &Path,
        container: &str,
        remote_path: &str,
    ) -> vaelimago_core::Result<()> {
        self.runtime()
            .copy_into(local, container, remote_path)
            .map_err(Into::into)
    }

    /// Exports a container's merged rootfs as a tar file (`docker export -o ...`).
    pub fn export_rootfs(self, container: &str, out_tar: &Path) -> vaelimago_core::Result<()> {
        self.runtime()
            .export_rootfs(container, out_tar)
            .map_err(Into::into)
    }

    /// Force-removes a container (ignoring missing container errors during cleanup).
    pub fn force_rm(self, container: &str) {
        self.runtime().force_rm(container);
    }

    /// Runs a one-shot container with literal arguments and removes it on exit.
    pub fn run_oneshot(self, cli_args: &[String]) -> vaelimago_core::Result<Vec<u8>> {
        self.runtime().run_oneshot(cli_args).map_err(Into::into)
    }
}

/// Builds literal `docker run` / `podman run` arguments for launching `qemu-system-*` inside
/// a Linux container with bind-mounted work/output/seed paths, optional `/dev/kvm`, and SLIRP SSH forwarding.
#[must_use]
pub fn build_kvm_container_argv(
    container_name: &str,
    exec_cfg: &ContainerExecConfig,
    work_dir: &Path,
    output_dir: Option<&Path>,
    seed_iso: Option<&Path>,
    ssh_port: u16,
    qemu_argv: &[String],
) -> Vec<String> {
    let mut cli_args = vec![
        "run".to_owned(),
        "-d".to_owned(),
        "--rm".to_owned(),
        "--name".to_owned(),
        container_name.to_owned(),
        "-v".to_owned(),
        format!("{}:/workspace", work_dir.display()),
        "-w".to_owned(),
        "/workspace".to_owned(),
    ];
    if let Some(out) = output_dir {
        cli_args.push("-v".to_owned());
        cli_args.push(format!("{}:/vimg-out", out.display()));
    }
    if let Some(seed) = seed_iso {
        cli_args.push("-v".to_owned());
        cli_args.push(format!("{}:/vimg-seed/seed.iso:ro", seed.display()));
    }
    cli_args.push("-p".to_owned());
    cli_args.push(format!("127.0.0.1:{ssh_port}:{ssh_port}"));
    if exec_cfg.privileged {
        cli_args.push("--privileged".to_owned());
    }
    if exec_cfg.mount_kvm && Path::new("/dev/kvm").exists() {
        cli_args.push("--device".to_owned());
        cli_args.push("/dev/kvm:/dev/kvm".to_owned());
    }
    cli_args.push("--entrypoint".to_owned());
    cli_args.push(
        qemu_argv
            .first()
            .cloned()
            .unwrap_or_else(|| "qemu-system-x86_64".to_owned()),
    );
    cli_args.push(exec_cfg.image.clone());
    if qemu_argv.len() > 1 {
        cli_args.extend(qemu_argv[1..].iter().cloned());
    }
    cli_args
}

/// Builds literal `docker run --rm` / `podman run --rm` arguments for running `qemu-img`
/// inside a Linux builder container against `/workspace` (and optional `/vimg-out`).
#[must_use]
pub fn build_qemu_img_container_argv(
    exec_cfg: &ContainerExecConfig,
    work_dir: &Path,
    output_dir: Option<&Path>,
    qemu_img_args: &[String],
) -> Vec<String> {
    let mut cli_args = vec![
        "run".to_owned(),
        "--rm".to_owned(),
        "-v".to_owned(),
        format!("{}:/workspace", work_dir.display()),
        "-w".to_owned(),
        "/workspace".to_owned(),
    ];
    if let Some(out) = output_dir {
        cli_args.push("-v".to_owned());
        cli_args.push(format!("{}:/vimg-out", out.display()));
    }
    if exec_cfg.privileged {
        cli_args.push("--privileged".to_owned());
    }
    cli_args.push("--entrypoint".to_owned());
    cli_args.push("qemu-img".to_owned());
    cli_args.push(exec_cfg.image.clone());
    cli_args.extend(qemu_img_args.iter().cloned());
    cli_args
}

/// Runner executing `qemu-system-*` and `qemu-img` inside a Linux builder container.
#[derive(Debug, Clone)]
pub struct ContainerKvmRunner {
    runtime: DetectedRuntime,
    exec_cfg: ContainerExecConfig,
}

impl ContainerKvmRunner {
    /// Detects the configured container runtime and constructs a [`ContainerKvmRunner`].
    pub fn new(exec_cfg: ContainerExecConfig) -> Result<Self> {
        let runtime = detect_runtime(exec_cfg.runtime)?;
        Ok(Self { runtime, exec_cfg })
    }

    /// Constructs a [`ContainerKvmRunner`] using an already-detected runtime.
    #[must_use]
    pub const fn with_runtime(runtime: DetectedRuntime, exec_cfg: ContainerExecConfig) -> Self {
        Self { runtime, exec_cfg }
    }

    /// Returns the detected host container runtime.
    #[must_use]
    pub const fn runtime(&self) -> DetectedRuntime {
        self.runtime
    }

    /// Returns the container execution configuration.
    #[must_use]
    pub const fn exec_config(&self) -> &ContainerExecConfig {
        &self.exec_cfg
    }

    /// Builds literal container CLI arguments for launching QEMU inside the container.
    #[must_use]
    pub fn build_kvm_argv(
        &self,
        container_name: &str,
        work_dir: &Path,
        output_dir: Option<&Path>,
        seed_iso: Option<&Path>,
        ssh_port: u16,
        qemu_argv: &[String],
    ) -> Vec<String> {
        build_kvm_container_argv(
            container_name,
            &self.exec_cfg,
            work_dir,
            output_dir,
            seed_iso,
            ssh_port,
            qemu_argv,
        )
    }

    /// Builds literal container CLI arguments for invoking `qemu-img` inside the container.
    #[must_use]
    pub fn build_qemu_img_argv(
        &self,
        work_dir: &Path,
        output_dir: Option<&Path>,
        qemu_img_args: &[String],
    ) -> Vec<String> {
        build_qemu_img_container_argv(&self.exec_cfg, work_dir, output_dir, qemu_img_args)
    }

    /// Launches QEMU detached inside a Linux container and returns the container ID.
    pub fn run_qemu_detached(
        &self,
        container_name: &str,
        work_dir: &Path,
        output_dir: Option<&Path>,
        seed_iso: Option<&Path>,
        ssh_port: u16,
        qemu_argv: &[String],
    ) -> Result<String> {
        let cli_args = self.build_kvm_argv(
            container_name,
            work_dir,
            output_dir,
            seed_iso,
            ssh_port,
            qemu_argv,
        );
        let out = self.runtime.run_oneshot(&cli_args)?;
        Ok(String::from_utf8_lossy(&out).trim().to_owned())
    }

    /// Runs `qemu-img` inside the Linux builder container and returns stdout bytes.
    pub fn run_qemu_img(
        &self,
        work_dir: &Path,
        output_dir: Option<&Path>,
        qemu_img_args: &[String],
    ) -> Result<Vec<u8>> {
        let cli_args = self.build_qemu_img_argv(work_dir, output_dir, qemu_img_args);
        self.runtime.run_oneshot(&cli_args)
    }

    /// Force-removes a running QEMU container.
    pub fn stop_container(&self, container_name: &str) {
        self.runtime.force_rm(container_name);
    }
}

fn daemon_ok(bin: &'static str) -> bool {
    Command::new(bin)
        .args(["info", "--format", "{{.OSType}}"])
        .output()
        .is_ok_and(|o| o.status.success())
}

fn run_cli(bin: &'static str, cli_args: &[String]) -> Result<Vec<u8>> {
    debug!(bin, ?cli_args, "invoking container CLI");
    let out = Command::new(bin)
        .args(cli_args)
        .output()
        .map_err(|e| ContainerError::Exec(format!("{bin} launch failed: {e}")))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        return Err(ContainerError::CommandFailed {
            binary: bin,
            exit_code: out.status.code(),
            output: format!("{stderr} {stdout}").trim().to_owned(),
        });
    }
    Ok(out.stdout)
}
