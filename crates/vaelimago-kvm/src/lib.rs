//! KVM/QEMU driver implementing [`vaelimago_core::ImageDriver`] with rootless
//! SLIRP SSH forwarding, QMP control, QCOW2 backing-overlay checkpoints,
//! container execution delegation, and mandatory pre-seal sanitization.

#![forbid(unsafe_code)]

pub mod driver;
pub mod error;
pub mod qcow2;
pub mod qemu;
pub mod qmp;

pub use driver::KvmDriver;
pub use error::{KvmError, Result};
pub use qcow2::{QemuImg, QemuImgInfo};
pub use qemu::{
    OvmfFirmware, QemuLaunchSpec, QemuProcessGuard, QmpEndpoint, allocate_ephemeral_port,
    build_qemu_argv, discover_ovmf, discover_ovmf_firmware, kvm_device_accessible,
    probe_kvm_available, qemu_img_convert, qemu_img_create, qemu_img_create_overlay,
    resolve_qemu_binary,
};
pub use qmp::QmpClient;
