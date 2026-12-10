//! Container-based image builder (`docker` / `podman` + `neotales-docker` +
//! `neotales-oci-distribution`) supporting OCI layouts, rootfs-to-VM disk
//! packaging, and containerized QEMU/KVM execution.

#![forbid(unsafe_code)]

pub mod disk;
pub mod driver;
pub mod error;
pub mod kvm_runner;
pub mod oci;
pub mod runtime;

pub use disk::{
    ContainerDiskBuilder, ContainerOps, build_container_script_argv, build_container_shell_argv,
    execute_container_steps_with, is_vm_disk_output, run_container_rootfs_build,
};
pub use driver::ContainerDriver;
pub use error::{ContainerError, Result};
pub use kvm_runner::{
    build_container_qemu_args, run_qemu_img_in_container, validate_container_kvm,
};
pub use oci::{OciLayoutBuilder, package_oci_layout, verify_oci_layout};
pub use runtime::{
    ContainerKvmRunner, DetectedContainerRuntime, DetectedRuntime, build_kvm_container_argv,
    build_qemu_img_container_argv, detect_runtime,
};
