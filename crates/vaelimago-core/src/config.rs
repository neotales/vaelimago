//! Canonical declarative `ImageConfig` IR for Vaelimago (`vimg`).
//!
//! Any language or tool (including `vaelimago-js` evaluating `.vts`/`.ts` recipes)
//! produces this declarative configuration as JSON, YAML, or TOML. The Rust
//! build engine consumes `ImageConfig` without running user JS during builds.

use std::collections::BTreeMap;
use std::path::PathBuf;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Current canonical `ImageConfig` schema version.
pub const SCHEMA_VERSION_V1: &str = "v1";

/// Root declarative image configuration consumed by `vimg`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ImageConfig {
    /// Schema version identifier (currently `"v1"`).
    #[serde(default = "default_schema_version")]
    pub schema_version: String,
    /// Logical image name (used in output artifacts, templates, and cache keys).
    pub name: String,
    /// Semantic or date-based image version string.
    #[serde(default = "default_version")]
    pub version: String,
    /// Optional human-readable description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Target guest operating system family.
    pub os: GuestOs,
    /// Target CPU architecture.
    #[serde(default)]
    pub arch: GuestArch,
    /// Arbitrary metadata labels attached to manifests and templates.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub labels: BTreeMap<String, String>,
    /// Non-secret variables available for step templates and config overrides.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub variables: BTreeMap<String, String>,
    /// Hypervisor / container target builder configuration.
    pub builder: BuilderConfig,
    /// SSH-only guest communicator and ephemeral certificate settings.
    #[serde(default)]
    pub ssh: SshConfig,
    /// Automated seed ISO (`NoCloud` or Windows `Autounattend`) settings.
    #[serde(default)]
    pub seed: SeedConfig,
    /// Guest runtimes (`vjs-lite`, `vjs`, `vaelhearth`) pushed over SFTP for ordered step execution.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub guest_runtimes: Vec<GuestRuntimeSpec>,
    /// Ordered provisioning steps executed over SSH (or inside container rootfs).
    #[serde(default)]
    pub steps: Vec<StepSpec>,
    /// Mandatory pre-seal sanitization configuration.
    #[serde(default)]
    pub seal: SealConfig,
    /// Output bundle, SBOM, checksum, and Ed25519 signing settings.
    #[serde(default)]
    pub artifacts: ArtifactConfig,
}

fn default_schema_version() -> String {
    SCHEMA_VERSION_V1.to_owned()
}

fn default_version() -> String {
    "0.1.0".to_owned()
}

/// Guest OS family.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq, Eq, Hash)]
#[serde(rename_all = "kebab-case")]
pub enum GuestOs {
    /// Linux distribution guest.
    Linux,
    /// Windows desktop or server guest.
    Windows,
    /// FreeBSD guest.
    Freebsd,
    /// OpenBSD guest.
    Openbsd,
}

impl GuestOs {
    /// Canonical lowercase OS label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Linux => "linux",
            Self::Windows => "windows",
            Self::Freebsd => "freebsd",
            Self::Openbsd => "openbsd",
        }
    }
}

/// Guest CPU architecture.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum GuestArch {
    /// 64-bit x86 (`amd64` / `x86_64`).
    #[default]
    X86_64,
    /// 64-bit ARM (`arm64` / `aarch64`).
    Aarch64,
}

impl GuestArch {
    /// Canonical architecture identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::X86_64 => "x86_64",
            Self::Aarch64 => "aarch64",
        }
    }
}

/// Target hypervisor, container, or cloud builder configuration.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum BuilderConfig {
    /// Local or containerized QEMU/KVM virtual machine builder.
    Kvm(KvmBuilderConfig),
    /// Proxmox VE REST API builder.
    Proxmox(ProxmoxBuilderConfig),
    /// Microsoft Hyper-V Gen 2 builder.
    Hyperv(HypervBuilderConfig),
    /// Oracle `VirtualBox` `VBoxManage` builder.
    Virtualbox(VirtualboxBuilderConfig),
    /// Container-native OCI, rootfs-to-VM, or containerized KVM builder.
    Container(ContainerBuilderConfig),
    /// Wave 2 planned AWS EC2 AMI builder.
    Aws(CloudStubConfig),
    /// Wave 2 planned Azure Managed Image builder.
    Azure(CloudStubConfig),
    /// Wave 2 planned Google Cloud Image builder.
    Gcp(CloudStubConfig),
}

impl BuilderConfig {
    /// Canonical builder kind name.
    #[must_use]
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::Kvm(_) => "kvm",
            Self::Proxmox(_) => "proxmox",
            Self::Hyperv(_) => "hyperv",
            Self::Virtualbox(_) => "virtualbox",
            Self::Container(_) => "container",
            Self::Aws(_) => "aws",
            Self::Azure(_) => "azure",
            Self::Gcp(_) => "gcp",
        }
    }
}

/// Host vs containerized execution mode for hypervisor tooling (such as KVM/QEMU).
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(tag = "mode", rename_all = "kebab-case")]
pub enum ExecutionMode {
    /// Invoke host binaries directly.
    #[default]
    Native,
    /// Run QEMU/disk tooling inside a Linux container (with optional `/dev/kvm` passthrough).
    Container(ContainerExecConfig),
}

/// Container runtime selection for containerized KVM or rootfs builders.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum ContainerRuntimeKind {
    /// Probe Docker Engine API / `docker` CLI, falling back to `podman`.
    #[default]
    Auto,
    /// Force Docker Engine / `docker` CLI.
    Docker,
    /// Force Podman CLI.
    Podman,
}

/// Options for running hypervisor tools inside a Linux builder container.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ContainerExecConfig {
    /// Container image containing QEMU, `qemu-img`, and OVMF firmware.
    #[serde(default = "default_builder_container_image")]
    pub image: String,
    /// Container runtime (`auto`, `docker`, `podman`).
    #[serde(default)]
    pub runtime: ContainerRuntimeKind,
    /// Pass `/dev/kvm` into the container when available on the host.
    #[serde(default = "default_true")]
    pub mount_kvm: bool,
    /// Run container with `--privileged` (for loop/nbd mounts if needed).
    #[serde(default)]
    pub privileged: bool,
}

impl Default for ContainerExecConfig {
    fn default() -> Self {
        Self {
            image: default_builder_container_image(),
            runtime: ContainerRuntimeKind::Auto,
            mount_kvm: true,
            privileged: false,
        }
    }
}

fn default_builder_container_image() -> String {
    "ghcr.io/neotales/vaelimago-builder:latest".to_owned()
}

/// Disk image output format.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq, Hash)]
#[serde(rename_all = "kebab-case")]
pub enum DiskFormat {
    /// QEMU Copy-On-Write v2/v3 (`qcow2`).
    #[default]
    Qcow2,
    /// Raw flat disk image (`raw` / `img`).
    Raw,
    /// `VirtualBox` VDI (`vdi`).
    Vdi,
    /// VMware/VirtualBox VMDK (`vmdk`).
    Vmdk,
    /// Microsoft VHDX (`vhdx`).
    Vhdx,
    /// Legacy VHD (`vhd`).
    Vhd,
}

impl DiskFormat {
    /// File extension / `qemu-img -O` format identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Qcow2 => "qcow2",
            Self::Raw => "raw",
            Self::Vdi => "vdi",
            Self::Vmdk => "vmdk",
            Self::Vhdx => "vhdx",
            Self::Vhd => "vpc",
        }
    }

    /// Output file extension.
    #[must_use]
    pub const fn extension(self) -> &'static str {
        match self {
            Self::Qcow2 => "qcow2",
            Self::Raw => "raw",
            Self::Vdi => "vdi",
            Self::Vmdk => "vmdk",
            Self::Vhdx => "vhdx",
            Self::Vhd => "vhd",
        }
    }
}

/// Firmware mode for VMs.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum FirmwareKind {
    /// UEFI firmware (OVMF / Hyper-V Gen 2 / `VirtualBox` EFI).
    #[default]
    Uefi,
    /// Legacy BIOS firmware.
    Bios,
}

/// Acceleration selection for KVM/QEMU.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum KvmAccel {
    /// Use `/dev/kvm` when accessible, otherwise fall back to TCG software emulation.
    #[default]
    Auto,
    /// Require hardware KVM acceleration.
    Kvm,
    /// Force TCG software emulation.
    Tcg,
}

/// KVM/QEMU builder configuration.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct KvmBuilderConfig {
    /// Installer ISO path or URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iso: Option<String>,
    /// Pre-built base cloud/disk image path (copied as QCOW2 backing/clone).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cloud_image: Option<String>,
    /// Virtual disk size in GiB.
    #[serde(default = "default_disk_size_gb")]
    pub disk_size_gb: u32,
    /// Primary working disk format.
    #[serde(default)]
    pub disk_format: DiskFormat,
    /// Additional exported disk formats (converted via `qemu-img convert`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub output_formats: Vec<DiskFormat>,
    /// Guest RAM in MiB.
    #[serde(default = "default_memory_mb")]
    pub memory_mb: u32,
    /// Number of vCPUs.
    #[serde(default = "default_cpus")]
    pub cpus: u32,
    /// UEFI or legacy BIOS firmware.
    #[serde(default)]
    pub firmware: FirmwareKind,
    /// Optional explicit path to `OVMF_CODE` firmware.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ovmf_code: Option<PathBuf>,
    /// Optional explicit path to `OVMF_VARS` template.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ovmf_vars: Option<PathBuf>,
    /// Enable emulated TPM 2.0 (`swtpm`).
    #[serde(default)]
    pub tpm: bool,
    /// Acceleration preference (`auto`, `kvm`, `tcg`).
    #[serde(default)]
    pub accel: KvmAccel,
    /// Optional override path/name for `qemu-system-*`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qemu_binary: Option<String>,
    /// Extra literal arguments appended to QEMU invocation.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra_args: Vec<String>,
    /// Native host execution vs container-wrapped QEMU execution.
    #[serde(default)]
    pub execution: ExecutionMode,
}

impl Default for KvmBuilderConfig {
    fn default() -> Self {
        Self {
            iso: None,
            cloud_image: None,
            disk_size_gb: default_disk_size_gb(),
            disk_format: DiskFormat::Qcow2,
            output_formats: Vec::new(),
            memory_mb: default_memory_mb(),
            cpus: default_cpus(),
            firmware: FirmwareKind::Uefi,
            ovmf_code: None,
            ovmf_vars: None,
            tpm: false,
            accel: KvmAccel::Auto,
            qemu_binary: None,
            extra_args: Vec::new(),
            execution: ExecutionMode::Native,
        }
    }
}

/// Proxmox VE REST API builder configuration.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ProxmoxBuilderConfig {
    /// Proxmox VE API base URL (e.g. `https://pve.example.internal:8006`) or `nv://` URI.
    pub endpoint: String,
    /// API token identifier (`user@pam!token-name`) or `nv://` URI.
    pub token_id: String,
    /// API token secret or `nv://` URI.
    pub token_secret: String,
    /// Allow self-signed TLS certificates on the Proxmox endpoint.
    #[serde(default)]
    pub insecure_tls: bool,
    /// Target Proxmox node name.
    pub node: String,
    /// Explicit VMID to allocate (auto-discovered via `/cluster/nextid` if omitted).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vm_id: Option<u32>,
    /// VM disk storage pool (e.g. `local-zfs`, `local-lvm`, `ceph`).
    pub storage: String,
    /// Storage pool for uploaded ISOs / snippets (defaults to `"local"`).
    #[serde(default = "default_pve_iso_storage")]
    pub iso_storage: String,
    /// Existing Proxmox ISO volume ID (e.g. `local:iso/ubuntu-24.04.iso`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iso: Option<String>,
    /// Existing base cloud-init image path/volume to import (`import-from`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cloud_image: Option<String>,
    /// Optional `VirtIO` driver ISO volume ID for Windows guests.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub virtio_iso: Option<String>,
    /// Guest RAM in MiB.
    #[serde(default = "default_memory_mb")]
    pub memory_mb: u32,
    /// CPU cores per socket.
    #[serde(default = "default_cpus")]
    pub cores: u32,
    /// CPU sockets.
    #[serde(default = "default_one")]
    pub sockets: u32,
    /// OS disk size in GiB.
    #[serde(default = "default_disk_size_gb")]
    pub disk_size_gb: u32,
    /// Attach OVMF EFI disk (`efidisk0`).
    #[serde(default = "default_true")]
    pub efi_disk: bool,
    /// Attach emulated TPM state (`tpmstate0`).
    #[serde(default)]
    pub tpm: bool,
    /// Network bridge name (e.g. `vmbr0`).
    #[serde(default = "default_pve_bridge")]
    pub bridge: String,
    /// Optional VLAN tag.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vlan_tag: Option<u16>,
    /// Final Proxmox template name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub template_name: Option<String>,
    /// Tags applied to the created template.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub template_tags: Vec<String>,
    /// Optional Proxmox resource pool.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pool: Option<String>,
    /// Timeout waiting for QEMU Guest Agent IP reporting (seconds).
    #[serde(default = "default_agent_timeout_secs")]
    pub agent_timeout_secs: u64,
}

/// Microsoft Hyper-V Gen 2 builder configuration.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct HypervBuilderConfig {
    /// Installer ISO path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iso: Option<String>,
    /// Existing base `.vhdx` path to clone/differentiate from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_vhdx: Option<String>,
    /// Virtual disk size in GiB.
    #[serde(default = "default_windows_disk_size_gb")]
    pub disk_size_gb: u32,
    /// Guest RAM in MiB.
    #[serde(default = "default_windows_memory_mb")]
    pub memory_mb: u32,
    /// Virtual processor count.
    #[serde(default = "default_cpus")]
    pub cpus: u32,
    /// Hyper-V virtual switch name (default `"Default Switch"`).
    #[serde(default = "default_hyperv_switch")]
    pub switch_name: String,
    /// VM generation (1 or 2; default 2).
    #[serde(default = "default_hyperv_generation")]
    pub generation: u8,
    /// Enable Secure Boot on Gen 2 VMs.
    #[serde(default = "default_true")]
    pub secure_boot: bool,
    /// Secure Boot template (e.g. `MicrosoftWindows`, `MicrosoftUEFICertificateAuthority`).
    #[serde(default = "default_secure_boot_template")]
    pub secure_boot_template: String,
    /// Enable virtual TPM (`Enable-VMTPM`).
    #[serde(default)]
    pub enable_tpm: bool,
    /// Optional output directory override for exported `.vhdx`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_dir: Option<PathBuf>,
    /// PowerShell binary name (`powershell.exe` / `pwsh`).
    #[serde(default)]
    pub powershell_binary: Option<String>,
}

/// `VirtualBox` export format.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum VirtualboxExportFormat {
    /// Open Virtualization Archive (`.ova`).
    #[default]
    Ova,
    /// Open Virtualization Format (`.ovf` + disk).
    Ovf,
    /// `VirtualBox` native disk image (`.vdi`).
    Vdi,
    /// VMware/VirtualBox disk image (`.vmdk`).
    Vmdk,
}

impl VirtualboxExportFormat {
    /// File extension for this export format.
    #[must_use]
    pub const fn extension(self) -> &'static str {
        match self {
            Self::Ova => "ova",
            Self::Ovf => "ovf",
            Self::Vdi => "vdi",
            Self::Vmdk => "vmdk",
        }
    }
}

/// Oracle `VirtualBox` builder configuration.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct VirtualboxBuilderConfig {
    /// Installer ISO path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iso: Option<String>,
    /// Pre-existing disk image (`.vdi`/`.vmdk`/`.vhd`) to clone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_disk: Option<String>,
    /// `VirtualBox` guest OS ID (`Ubuntu_64`, `Debian_64`, `Windows11_64`, etc.).
    #[serde(default = "default_vbox_ostype")]
    pub guest_os_type: String,
    /// Virtual disk size in GiB.
    #[serde(default = "default_disk_size_gb")]
    pub disk_size_gb: u32,
    /// Internal disk format (`vdi`, `vmdk`, `vhd`).
    #[serde(default = "default_vbox_disk_format")]
    pub disk_format: DiskFormat,
    /// Guest RAM in MiB.
    #[serde(default = "default_memory_mb")]
    pub memory_mb: u32,
    /// Guest vCPU count.
    #[serde(default = "default_cpus")]
    pub cpus: u32,
    /// Firmware mode (`uefi` or `bios`).
    #[serde(default)]
    pub firmware: FirmwareKind,
    /// Optional path/name of `VBoxManage`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vboxmanage_binary: Option<String>,
    /// Output export format (`ova`, `ovf`, `vdi`, `vmdk`).
    #[serde(default)]
    pub export_format: VirtualboxExportFormat,
    /// Optional output directory override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_dir: Option<PathBuf>,
    /// Run `VirtualBox` headless (`--type headless`).
    #[serde(default = "default_true")]
    pub headless: bool,
}

/// Container builder operating mode.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum ContainerBuilderMode {
    /// Build a reproducible OCI image layout from a base container image + steps.
    #[default]
    Oci,
    /// Assemble a Linux rootfs inside a container and package it into a VM disk image.
    RootfsToVm,
    /// Run QEMU/KVM inside a Linux container with `/dev/kvm` mount support.
    KvmInContainer,
}

/// Container output format.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum ContainerOutputFormat {
    /// OCI image layout directory / tarball.
    #[default]
    OciTar,
    /// QCOW2 disk image.
    Qcow2,
    /// Raw disk image.
    Raw,
    /// `VirtualBox` VDI disk image.
    Vdi,
    /// VMDK disk image.
    Vmdk,
    /// Hyper-V VHDX disk image.
    Vhdx,
}

impl ContainerOutputFormat {
    /// Convert to `DiskFormat` if this output is a VM disk format.
    #[must_use]
    pub const fn as_disk_format(self) -> Option<DiskFormat> {
        match self {
            Self::OciTar => None,
            Self::Qcow2 => Some(DiskFormat::Qcow2),
            Self::Raw => Some(DiskFormat::Raw),
            Self::Vdi => Some(DiskFormat::Vdi),
            Self::Vmdk => Some(DiskFormat::Vmdk),
            Self::Vhdx => Some(DiskFormat::Vhdx),
        }
    }
}

/// Container-based builder configuration (Docker/Podman + OCI + Linux KVM/disk mount).
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ContainerBuilderConfig {
    /// Container runtime (`auto`, `docker`, `podman`).
    #[serde(default)]
    pub runtime: ContainerRuntimeKind,
    /// Base OCI image (e.g. `ubuntu:24.04`, `alpine:3.21`).
    pub base_image: String,
    /// Builder helper image for `kvm-in-container` / `rootfs-to-vm`.
    #[serde(default = "default_builder_container_image")]
    pub builder_image: String,
    /// Operating mode (`oci`, `rootfs-to-vm`, `kvm-in-container`).
    #[serde(default)]
    pub mode: ContainerBuilderMode,
    /// Run privileged container (needed only for `qemu-nbd` / kernel loop mounts).
    #[serde(default)]
    pub privileged: bool,
    /// Mount `/dev/kvm` into container when available.
    #[serde(default = "default_true")]
    pub mount_kvm: bool,
    /// Output format (`oci-tar`, `qcow2`, `raw`, `vdi`, `vmdk`, `vhdx`).
    #[serde(default)]
    pub output_format: ContainerOutputFormat,
    /// Disk size in GiB when emitting a VM disk image.
    #[serde(default = "default_disk_size_gb")]
    pub disk_size_gb: u32,
    /// Optional nested KVM configuration when `mode` is `kvm-in-container`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kvm: Option<KvmBuilderConfig>,
    /// Extra host:container bind mounts (`host_path:container_path[:ro]`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mounts: Vec<String>,
}

/// Forward-compatible configuration stub for Wave 2 cloud builders (`aws`, `azure`, `gcp`).
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CloudStubConfig {
    /// Cloud region or location.
    pub region: String,
    /// Source base image ID / URI.
    pub source_image: String,
    /// Instance / VM size.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance_type: Option<String>,
    /// Output image name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_name: Option<String>,
    /// Provider-specific options.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub options: BTreeMap<String, String>,
}

/// Ephemeral SSH authentication strategy.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum SshAuthMode {
    /// Authenticate exclusively via ephemeral per-build OpenSSH Ed25519 user & host certificates.
    #[default]
    EphemeralCert,
    /// Authenticate via ephemeral per-build raw Ed25519 keypair.
    EphemeralKey,
    /// Provision both ephemeral CA cert trust and raw ephemeral key fallback.
    Both,
}

/// Unified SSH-only communicator configuration (zero `WinRM`).
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SshConfig {
    /// SSH login username inside the guest.
    #[serde(default = "default_ssh_username")]
    pub username: String,
    /// Guest SSH port (inside the VM).
    #[serde(default = "default_ssh_port")]
    pub port: u16,
    /// Ephemeral SSH key/certificate mode.
    #[serde(default)]
    pub auth_mode: SshAuthMode,
    /// Lifetime of ephemeral OpenSSH certificates in seconds (default 7200 = 2 hours).
    #[serde(default = "default_cert_ttl_secs")]
    pub cert_ttl_secs: u64,
    /// Verify the guest's SSH host certificate against the ephemeral build Host CA.
    #[serde(default = "default_true")]
    pub host_cert_verification: bool,
    /// Total time to wait for initial SSH reachability after boot (seconds).
    #[serde(default = "default_connect_timeout_secs")]
    pub connect_timeout_secs: u64,
    /// Per-command execution timeout (seconds).
    #[serde(default = "default_command_timeout_secs")]
    pub command_timeout_secs: u64,
    /// Additional principals embedded in the ephemeral SSH user certificate.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub principals: Vec<String>,
}

impl Default for SshConfig {
    fn default() -> Self {
        Self {
            username: default_ssh_username(),
            port: default_ssh_port(),
            auth_mode: SshAuthMode::EphemeralCert,
            cert_ttl_secs: default_cert_ttl_secs(),
            host_cert_verification: true,
            connect_timeout_secs: default_connect_timeout_secs(),
            command_timeout_secs: default_command_timeout_secs(),
            principals: Vec::new(),
        }
    }
}

/// Automated seed ISO generation configuration.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SeedConfig {
    /// Whether to generate and attach a seed ISO (`CIDATA` / `VIMG_SEED`).
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Linux `cloud-init` `NoCloud` seed options.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub linux: Option<LinuxSeedConfig>,
    /// Windows `Autounattend.xml` + offline OpenSSH seed options.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub windows: Option<WindowsSeedConfig>,
}

impl Default for SeedConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            linux: None,
            windows: None,
        }
    }
}

/// Cloud-init user account specification.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SeedUserConfig {
    /// Linux username.
    pub name: String,
    /// Supplementary groups (e.g. `["sudo", "docker"]`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<String>,
    /// Sudoers rule (e.g. `"ALL=(ALL) NOPASSWD:ALL"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sudo: Option<String>,
    /// Login shell (e.g. `"/bin/bash"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shell: Option<String>,
    /// Lock password login (`true` by default).
    #[serde(default = "default_true")]
    pub lock_passwd: bool,
    /// Authorized SSH public keys for this user.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ssh_authorized_keys: Vec<String>,
}

/// Cloud-init `write_files` entry.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SeedWriteFile {
    /// Absolute guest file path.
    pub path: String,
    /// File text content.
    pub content: String,
    /// Octal permissions string (e.g. `"0644"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permissions: Option<String>,
    /// File owner (`"root:root"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
}

/// Linux `NoCloud` (`CIDATA`) seed configuration.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct LinuxSeedConfig {
    /// Guest hostname set during first boot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    /// Guest timezone (e.g. `"UTC"` or `"America/Chicago"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timezone: Option<String>,
    /// Guest locale (e.g. `"en_US.UTF-8"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locale: Option<String>,
    /// Run `package_update: true` during first boot.
    #[serde(default)]
    pub package_update: bool,
    /// Run `package_upgrade: true` during first boot.
    #[serde(default)]
    pub package_upgrade: bool,
    /// Expand root partition automatically via `cloud-init` `growpart`.
    #[serde(default)]
    pub growpart: bool,
    /// Ensure `qemu-guest-agent` is installed and enabled.
    #[serde(default)]
    pub enable_qemu_guest_agent: bool,
    /// Additional users provisioned via `cloud-init`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub users: Vec<SeedUserConfig>,
    /// Additional files written via `cloud-init` `write_files`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub write_files: Vec<SeedWriteFile>,
    /// Packages installed by `cloud-init` during initial boot.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub packages: Vec<String>,
    /// Additional `runcmd` entries appended after SSH CA provisioning.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub runcmd: Vec<String>,
    /// Optional additional SSH public keys (only if user explicitly desires non-ephemeral access during build).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra_ssh_authorized_keys: Vec<String>,
    /// Optional raw `network-config` v2 YAML content.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_config: Option<String>,
    /// Optional raw cloud-config YAML snippet merged into `user-data`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_data_extra: Option<String>,
}

/// Partition table layout generated inside Windows `Autounattend.xml`.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum WindowsDiskLayout {
    /// UEFI GPT layout (260 MiB EFI + 16 MiB MSR + NTFS Primary).
    #[default]
    UefiGpt,
    /// Legacy BIOS MBR layout (500 MiB System Reserved + NTFS Primary).
    BiosMbr,
}

/// Offline OpenSSH provisioning mode for Windows guests.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum WindowsOpensshMode {
    /// Try in-box capability first, falling back to embedded `OpenSSH-Win64.msi`.
    #[default]
    OfflineMsiFallback,
    /// Install exclusively from embedded `OpenSSH-Win64.msi`.
    OfflineMsiOnly,
    /// Use in-box Windows capability only.
    InboxOnly,
}

/// Windows `Autounattend.xml` + SSH-only bootstrap configuration.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct WindowsSeedConfig {
    /// Windows image index inside `install.wim` / `install.esd`.
    #[serde(default = "default_one")]
    pub edition_index: u32,
    /// Windows locale (e.g. `en-US`).
    #[serde(default = "default_windows_locale")]
    pub locale: String,
    /// Computer name set in `specialize` pass (defaults to truncated image name).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub computer_name: Option<String>,
    /// Windows timezone ID (e.g. `"UTC"`, `"Central Standard Time"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timezone: Option<String>,
    /// Disk partitioning layout (`uefi-gpt` or `bios-mbr`).
    #[serde(default)]
    pub disk_layout: WindowsDiskLayout,
    /// Optional KMS / setup product key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product_key: Option<String>,
    /// Inject `VirtIO` storage/network drivers from `VIMG_SEED` or `virtioIsoPath`.
    #[serde(default = "default_true")]
    pub virtio_drivers: bool,
    /// Offline OpenSSH Server installation strategy.
    #[serde(default)]
    pub openssh_mode: WindowsOpensshMode,
    /// Local host path to `OpenSSH-Win64.msi` bundled onto `VIMG_SEED`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub openssh_msi_path: Option<PathBuf>,
    /// Local host path to extracted `VirtIO` driver directory or ISO.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub virtio_iso_path: Option<PathBuf>,
    /// Default SSH login shell on Windows (`powershell` or `cmd`).
    #[serde(default = "default_windows_shell")]
    pub default_shell: String,
    /// Swap `efisys.bin` -> `efisys_noprompt.bin` when building UEFI Windows media.
    #[serde(default = "default_true")]
    pub bypass_press_any_key: bool,
    /// Disable UAC consent prompts (`EnableLUA = 0`) during build.
    #[serde(default)]
    pub disable_uac: bool,
    /// Disable Windows hibernation (`powercfg /hibernate off`) to keep disk compact.
    #[serde(default)]
    pub disable_hibernation: bool,
    /// Install `qemu-ga-x86_64.msi` from `VIMG_SEED` if present.
    #[serde(default)]
    pub install_qemu_guest_agent: bool,
    /// Extra `FirstLogonCommands` executed after SSH bootstrap completes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub first_logon_commands: Vec<String>,
    /// Additional host files copied onto `VIMG_SEED` under `vimg/extra/<key>`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra_files: BTreeMap<String, PathBuf>,
}

impl Default for WindowsSeedConfig {
    fn default() -> Self {
        Self {
            edition_index: 1,
            locale: default_windows_locale(),
            computer_name: None,
            timezone: None,
            disk_layout: WindowsDiskLayout::UefiGpt,
            product_key: None,
            virtio_drivers: true,
            openssh_mode: WindowsOpensshMode::OfflineMsiFallback,
            openssh_msi_path: None,
            virtio_iso_path: None,
            default_shell: default_windows_shell(),
            bypass_press_any_key: true,
            disable_uac: false,
            disable_hibernation: false,
            install_qemu_guest_agent: false,
            first_logon_commands: Vec::new(),
            extra_files: BTreeMap::new(),
        }
    }
}

/// Guest runtime/toolchain binary pushed over SFTP for ordered provisioning.
#[derive(
    Debug,
    Clone,
    Copy,
    Default,
    Serialize,
    Deserialize,
    JsonSchema,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
)]
#[serde(rename_all = "kebab-case")]
pub enum GuestToolKind {
    /// Lightweight static `VaelJS` Lite (`vjs-lite`).
    #[default]
    VjsLite,
    /// Full V8-backed `VaelJS` (`vjs`).
    Vjs,
    /// Vaelhearth (`vh` / `vhearth`) with built-in OS tools and remote GitHub script runner.
    Vaelhearth,
}

impl GuestToolKind {
    /// Default executable basename on Unix.
    #[must_use]
    pub const fn unix_binary_name(self) -> &'static str {
        match self {
            Self::VjsLite => "vjs-lite",
            Self::Vjs => "vjs",
            Self::Vaelhearth => "vh",
        }
    }

    /// Default executable basename on Windows.
    #[must_use]
    pub const fn windows_binary_name(self) -> &'static str {
        match self {
            Self::VjsLite => "vjs-lite.exe",
            Self::Vjs => "vjs.exe",
            Self::Vaelhearth => "vh.exe",
        }
    }
}

/// Specification for pushing and optionally retaining a guest tool (`vjs`, `vjs-lite`, or `vh`).
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct GuestRuntimeSpec {
    /// Tool binary kind (`vjs-lite`, `vjs`, or `vaelhearth`).
    #[serde(default)]
    pub tool: GuestToolKind,
    /// Explicit local host path to the target-OS/arch binary to push via SFTP.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binary_path: Option<PathBuf>,
    /// Optional HTTPS download URL if `binaryPath` is omitted and not cached locally.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub download_url: Option<String>,
    /// Expected lowercase hex SHA-256 checksum for binary verification.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// Override remote staging path inside the guest before sealing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_staging_path: Option<String>,
    /// Keep the tool installed after sealing (`false` = purge during seal; `true` = promote to `installPath`).
    #[serde(default)]
    pub keep: bool,
    /// System installation path used when `keep == true`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub install_path: Option<String>,
}

/// A single script executed in order by `vjs` or `vjs-lite` inside the guest.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(tag = "source", rename_all = "kebab-case")]
pub enum GuestScriptEntry {
    /// Local host `.ts`/`.vts`/`.js` script uploaded via SFTP and executed by `vjs`.
    Local {
        /// Local host path.
        path: PathBuf,
        /// Literal CLI arguments passed to the script.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        args: Vec<String>,
    },
    /// Inline script text uploaded to a temporary file via SFTP and executed by `vjs`.
    Inline {
        /// Staging filename (e.g. `setup.ts` or `setup.vts`).
        filename: String,
        /// Script source code.
        code: String,
        /// Literal CLI arguments passed to the script.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        args: Vec<String>,
    },
    /// Remote specifier (`gh:owner/repo@ref/script.ts`, `https://...`, `jsr:...`) run directly by `vjs`.
    Remote {
        /// Remote ESM/TS specifier.
        specifier: String,
        /// Literal CLI arguments passed to the script.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        args: Vec<String>,
    },
}

/// Ordered action executed by `vaelhearth` (`vh`) inside the guest over SSH.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(tag = "action", rename_all = "kebab-case")]
pub enum VaelhearthAction {
    /// Run a local or remote script (including `gh:owner/repo@ref/path.ts`) via `vh run`.
    Run {
        /// Local script path or remote specifier (`gh:...`, `https://...`).
        target: String,
        /// Literal arguments forwarded after `--`.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        args: Vec<String>,
    },
    /// Run a named Vaelhearth task (`vh task <name>`).
    Task {
        /// Task name.
        name: String,
        /// Literal task arguments.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        args: Vec<String>,
    },
    /// Run any built-in Vaelhearth OS tool subcommand (`vh <argv...>`).
    Args {
        /// Subcommand and arguments passed literally to `vh`.
        argv: Vec<String>,
    },
    /// Upload an inline script via SFTP and execute it with `vh run`.
    Script {
        /// Staging filename (e.g. `provision.ts`).
        filename: String,
        /// Script source code.
        code: String,
        /// Literal arguments forwarded to the script.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        args: Vec<String>,
    },
}

/// Step caching policy.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum CachePolicy {
    /// Cache by deterministic BLAKE3 key (respecting `ttlHours` if set).
    #[default]
    Auto,
    /// Pin cached checkpoint indefinitely until inputs change or cache is pruned.
    Pin,
    /// Never read or reuse cache for this step (always execute).
    Never,
}

/// Declarative provisioning step.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct StepSpec {
    /// Unique step identifier within the recipe.
    pub id: String,
    /// Optional human-readable summary.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Checkpoint caching policy.
    #[serde(default)]
    pub cache: CachePolicy,
    /// Optional cache TTL in hours for non-hermetic steps (e.g. OS package upgrades).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_hours: Option<u64>,
    /// Non-secret environment variables injected for this step.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
    /// Secret environment variables mapped to `nv://` vault URIs (never baked into cache keys).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub secret_env: BTreeMap<String, String>,
    /// Concrete step action.
    #[serde(flatten)]
    pub kind: StepKind,
}

/// Supported script interpreters for [`StepKind::Script`].
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum ScriptInterpreter {
    /// POSIX `/bin/sh` (`-eu`).
    Sh,
    /// GNU Bash (`bash -euo pipefail`).
    Bash,
    /// Cross-platform PowerShell (`pwsh`).
    Pwsh,
    /// Windows PowerShell (`powershell.exe`).
    Powershell,
    /// Python (auto-probes `python3` / `python` on Unix, `python` / `py -3` on Windows).
    Python,
    /// Python 3 (`python3`).
    Python3,
    /// Windows Command Prompt (`cmd.exe /C`).
    Cmd,
    /// Custom interpreter binary/command.
    Custom(String),
}

/// Supported declarative provisioning actions.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum StepKind {
    /// Execute a command with literal argv inside the guest (or container).
    Exec {
        /// Command and arguments (`argv[0]` is executable).
        argv: Vec<String>,
    },
    /// Execute a script/command string through an explicit interpreter.
    Shell {
        /// Script source to run.
        command: String,
        /// Interpreter binary (defaults to `/bin/sh` on Unix, `powershell` on Windows).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        interpreter: Option<String>,
    },
    /// Stage a local or inline script file and execute it via an explicit interpreter.
    Script {
        /// Target script interpreter.
        interpreter: ScriptInterpreter,
        /// Local host path to the script file (mutually exclusive with `inline`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        path: Option<PathBuf>,
        /// Inline script source text (mutually exclusive with `path`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        inline: Option<String>,
        /// Literal CLI arguments forwarded to the script.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        args: Vec<String>,
        /// Optional working directory inside the guest.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cwd: Option<String>,
    },
    /// Upload a local file to the guest over SFTP.
    Upload {
        /// Local host path.
        source: PathBuf,
        /// Remote guest path.
        destination: String,
        /// Optional POSIX file mode (e.g. `0o755`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mode: Option<u32>,
    },
    /// Render a template file with `variables` and upload to the guest.
    Template {
        /// Local host template path.
        source: PathBuf,
        /// Remote guest path.
        destination: String,
        /// Additional per-step template variables.
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        vars: BTreeMap<String, String>,
        /// Optional POSIX file mode.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mode: Option<u32>,
    },
    /// Push `vjs` / `vjs-lite` over SFTP and execute an ordered list of local, inline, or remote scripts.
    Vjs {
        /// Which JS runtime to use (`vjs-lite` default, or `vjs`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        engine: Option<GuestToolKind>,
        /// Scripts executed sequentially inside the guest.
        scripts: Vec<GuestScriptEntry>,
        /// Optional working directory inside the guest.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cwd: Option<String>,
    },
    /// Push `vaelhearth` (`vh`) over SFTP and run ordered OS tools, tasks, or remote GitHub scripts.
    Vaelhearth {
        /// Ordered actions executed via `vh`.
        actions: Vec<VaelhearthAction>,
        /// Optional working directory inside the guest.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cwd: Option<String>,
    },
    /// Reboot the guest and wait until boot ID changes and SSH reconnects.
    Reboot {
        /// Maximum time to wait for reboot completion (seconds).
        #[serde(default = "default_reboot_timeout_secs")]
        timeout_secs: u64,
    },
    /// Explicit seal checkpoint step (normally appended automatically at end).
    Seal,
}

/// Mandatory pre-seal sanitization configuration.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SealConfig {
    /// Enforce pre-seal sanitization before exporting artifacts (default `true`).
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Remove ephemeral build SSH keys, CA trust files, and drop-in sshd config.
    #[serde(default = "default_true")]
    pub purge_ephemeral_ssh: bool,
    /// Remove `/etc/ssh/ssh_host_*` or Windows `ssh_host_*` keys so clones regenerate unique keys.
    #[serde(default = "default_true")]
    pub remove_ssh_host_keys: bool,
    /// Truncate `/etc/machine-id` to 0 bytes on Linux guests.
    #[serde(default = "default_true")]
    pub truncate_machine_id: bool,
    /// Run `cloud-init clean --logs --seed` on Linux guests.
    #[serde(default = "default_true")]
    pub cloud_init_clean: bool,
    /// Run `sysprep.exe /generalize /oobe /shutdown /quiet` on Windows guests.
    #[serde(default = "default_true")]
    pub windows_sysprep: bool,
    /// Delete `C:\Windows\Panther\unattend.xml` and setup logs on Windows.
    #[serde(default = "default_true")]
    pub purge_windows_panther: bool,
    /// Run `fstrim` / `Optimize-Volume -ReTrim` before shutdown.
    #[serde(default = "default_true")]
    pub trim_disk: bool,
    /// Additional guest paths to remove during sealing.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra_cleanup_paths: Vec<String>,
}

impl Default for SealConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            purge_ephemeral_ssh: true,
            remove_ssh_host_keys: true,
            truncate_machine_id: true,
            cloud_init_clean: true,
            windows_sysprep: true,
            purge_windows_panther: true,
            trim_disk: true,
            extra_cleanup_paths: Vec::new(),
        }
    }
}

/// Output artifact, SBOM, and Ed25519 signing configuration.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ArtifactConfig {
    /// Directory where output images, `manifest.vimg.json`, SBOM, and `.sig` are written.
    #[serde(default = "default_output_dir")]
    pub output_dir: PathBuf,
    /// Emit `CycloneDX` 1.5 SBOM (`sbom.cdx.json`).
    #[serde(default = "default_true")]
    pub emit_sbom: bool,
    /// Optional path to raw 32-byte hex or base64 Ed25519 signing seed for `.sig`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sign_key_path: Option<PathBuf>,
    /// Emit `CHECKSUMS.txt` with SHA-256 and BLAKE3 digests.
    #[serde(default = "default_true")]
    pub checksums: bool,
}

impl Default for ArtifactConfig {
    fn default() -> Self {
        Self {
            output_dir: default_output_dir(),
            emit_sbom: true,
            sign_key_path: None,
            checksums: true,
        }
    }
}

const fn default_true() -> bool {
    true
}
const fn default_one() -> u32 {
    1
}
const fn default_disk_size_gb() -> u32 {
    20
}
const fn default_windows_disk_size_gb() -> u32 {
    40
}
const fn default_memory_mb() -> u32 {
    2048
}
const fn default_windows_memory_mb() -> u32 {
    4096
}
const fn default_cpus() -> u32 {
    2
}
const fn default_ssh_port() -> u16 {
    22
}
const fn default_cert_ttl_secs() -> u64 {
    7200
}
const fn default_connect_timeout_secs() -> u64 {
    600
}
const fn default_command_timeout_secs() -> u64 {
    1800
}
const fn default_reboot_timeout_secs() -> u64 {
    600
}
const fn default_agent_timeout_secs() -> u64 {
    600
}
const fn default_hyperv_generation() -> u8 {
    2
}
fn default_ssh_username() -> String {
    "vimg".to_owned()
}
fn default_pve_iso_storage() -> String {
    "local".to_owned()
}
fn default_pve_bridge() -> String {
    "vmbr0".to_owned()
}
fn default_hyperv_switch() -> String {
    "Default Switch".to_owned()
}
fn default_secure_boot_template() -> String {
    "MicrosoftWindows".to_owned()
}
fn default_vbox_ostype() -> String {
    "Ubuntu_64".to_owned()
}
const fn default_vbox_disk_format() -> DiskFormat {
    DiskFormat::Vdi
}
fn default_windows_locale() -> String {
    "en-US".to_owned()
}
fn default_windows_shell() -> String {
    "powershell".to_owned()
}
fn default_output_dir() -> PathBuf {
    PathBuf::from("dist")
}
