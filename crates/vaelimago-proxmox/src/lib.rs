//! Proxmox VE REST API driver implementing [`vaelimago_core::ImageDriver`].

#![forbid(unsafe_code)]

pub mod client;
pub mod driver;
pub mod error;

pub use client::{
    ProxmoxClient, QgaInterface, QgaIpAddress, build_create_vm_params, extract_guest_ipv4,
};
pub use driver::ProxmoxDriver;
pub use error::{ProxmoxError, Result};
