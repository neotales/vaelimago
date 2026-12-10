//! Containerized QEMU/KVM runner allowing Linux, macOS, and Windows hosts
//! to boot QEMU/KVM inside a Linux builder container with `/dev/kvm` passthrough.

use std::path::Path;

use vaelimago_core::{ContainerExecConfig, CoreError, GuestArch, KvmBuilderConfig, Result};

pub use crate::runtime::{
    ContainerKvmRunner, build_kvm_container_argv, build_qemu_img_container_argv,
};

/// Builds literal `docker run` / `podman run` arguments for launching QEMU inside
/// a Linux container with workspace bind-mount, `/dev/kvm` passthrough, and SLIRP SSH forwarding.
#[must_use]
pub fn build_container_qemu_args(
    container_name: &str,
    exec_cfg: &ContainerExecConfig,
    work_dir: &Path,
    ssh_port: u16,
    qemu_args: &[String],
) -> Vec<String> {
    build_kvm_container_argv(
        container_name,
        exec_cfg,
        work_dir,
        None,
        None,
        ssh_port,
        qemu_args,
    )
}

/// Runs `qemu-img` inside a Linux builder container against `/workspace` bind-mounted `work_dir`.
pub fn run_qemu_img_in_container(
    exec_cfg: &ContainerExecConfig,
    work_dir: &Path,
    qemu_img_args: &[String],
) -> Result<Vec<u8>> {
    let runner = ContainerKvmRunner::new(exec_cfg.clone())?;
    runner
        .run_qemu_img(work_dir, None, qemu_img_args)
        .map_err(Into::into)
}

/// Validates container KVM options before spawning.
pub fn validate_container_kvm(kvm: &KvmBuilderConfig, arch: GuestArch) -> Result<()> {
    if kvm.disk_size_gb == 0 {
        return Err(CoreError::Validation(
            "container KVM diskSizeGb must be > 0".to_owned(),
        ));
    }
    let _ = arch;
    Ok(())
}
