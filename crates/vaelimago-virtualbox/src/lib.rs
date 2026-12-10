//! Oracle `VirtualBox` `VBoxManage` driver implementing [`vaelimago_core::ImageDriver`] with
//! headless NAT SSH port-forwarding, snapshot checkpoints, and OVA/OVF/VDI/VMDK export.

#![forbid(unsafe_code)]

pub mod driver;
pub mod error;
pub mod vbox;

pub use driver::VirtualboxDriver;
pub use error::{Result, VirtualboxError};
pub use vbox::{
    HostVBoxRunner, VBoxRunner, allocate_nat_ssh_port, argv_acpipowerbutton, argv_add_storage_ctl,
    argv_attach_medium, argv_clone_disk, argv_create_disk, argv_create_vm, argv_export_appliance,
    argv_modify_vm, argv_poweroff, argv_showvminfo, argv_snapshot_delete, argv_snapshot_restore,
    argv_snapshot_take, argv_start_vm, argv_unregister_delete, build_vbox_export_command,
    build_vbox_setup_commands, parse_machinereadable, parse_machinereadable_vmstate,
    resolve_vboxmanage, wait_for_poweroff,
};
