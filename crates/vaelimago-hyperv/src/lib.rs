//! Hyper-V Gen 2 VHDX driver implementing [`vaelimago_core::ImageDriver`] with SSH-only
//! provisioning, `.avhdx` checkpointing, and pure-Rust `vhdx` validation.

#![forbid(unsafe_code)]

pub mod driver;
pub mod error;
pub mod ps;

pub use driver::HypervDriver;
pub use error::{HypervError, Result};
pub use ps::{
    HostPowerShellRunner, PowerShellRunner, encode_powershell_command, parse_kvp_ipv4_json,
    poll_hyperv_ipv4, ps_quote, resolve_powershell_binary, script_checkpoint_vm, script_create_vm,
    script_export_vhdx, script_get_vm_ipv4, script_remove_vm, script_restore_checkpoint,
    script_start_vm, script_stop_vm,
};
