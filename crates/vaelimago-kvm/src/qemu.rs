//! QEMU/KVM command construction, `/dev/kvm` availability probing, OVMF
//! firmware discovery, SLIRP port allocation, and [`QemuProcessGuard`].

use std::net::{Ipv4Addr, TcpListener};
use std::path::{Path, PathBuf};

use vaelimago_container::DetectedRuntime;
use vaelimago_core::{
    DiskFormat, ExecutionMode, FirmwareKind, GuestArch, KvmAccel, KvmBuilderConfig, Result,
};

use crate::qcow2::QemuImg;

/// Discovered OVMF code/vars firmware pair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OvmfFirmware {
    /// Read-only UEFI code firmware file (`OVMF_CODE.fd`).
    pub code: PathBuf,
    /// Writable template NVRAM file (`OVMF_VARS.fd`).
    pub vars: PathBuf,
}

/// QMP control endpoint specification for QEMU launch argv.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QmpEndpoint {
    /// Unix domain socket path (`-qmp unix:<path>,server,nowait`).
    Unix(PathBuf),
    /// TCP loopback endpoint (`-qmp tcp:<host:port>,server,nowait`), cross-platform fallback.
    Tcp(String),
}

/// Complete launch specification used to construct deterministic literal QEMU argv.
#[derive(Debug, Clone)]
pub struct QemuLaunchSpec {
    /// `qemu-system-*` binary name or path.
    pub binary: String,
    /// Target guest architecture.
    pub arch: GuestArch,
    /// Acceleration preference (`Auto`, `Kvm`, `Tcg`).
    pub accel: KvmAccel,
    /// Whether QEMU will execute inside a Linux builder container.
    pub containerized: bool,
    /// Guest RAM in MiB.
    pub memory_mb: u32,
    /// Number of vCPUs.
    pub cpus: u32,
    /// Firmware mode (`Uefi` or `Bios`).
    pub firmware: FirmwareKind,
    /// Path to read-only `OVMF_CODE.fd` when using UEFI.
    pub ovmf_code: Option<PathBuf>,
    /// Path to writable per-build `OVMF_VARS.fd` copy when using UEFI.
    pub ovmf_vars: Option<PathBuf>,
    /// Primary virtual disk path.
    pub disk_path: PathBuf,
    /// Primary virtual disk format.
    pub disk_format: DiskFormat,
    /// Optional installer ISO attached as CD-ROM.
    pub installer_iso: Option<PathBuf>,
    /// Optional seed ISO (`CIDATA` / `VIMG_SEED`) attached as read-only CD-ROM.
    pub seed_iso: Option<PathBuf>,
    /// Host loopback port forwarded to `guest_ssh_port` via SLIRP.
    pub ssh_host_port: u16,
    /// Guest SSH port inside the VM.
    pub guest_ssh_port: u16,
    /// QMP socket or TCP control endpoint.
    pub qmp_endpoint: QmpEndpoint,
    /// Optional serial console log output file (`-serial file:<log>`).
    pub serial_log: Option<PathBuf>,
    /// Extra literal QEMU arguments appended at the end of argv.
    pub extra_args: Vec<String>,
}

impl QemuLaunchSpec {
    /// Builds a [`QemuLaunchSpec`] from [`KvmBuilderConfig`] and runtime build paths.
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn from_kvm_config(
        cfg: &KvmBuilderConfig,
        arch: GuestArch,
        disk_path: PathBuf,
        disk_format: DiskFormat,
        seed_iso: Option<PathBuf>,
        installer_iso: Option<PathBuf>,
        ovmf_vars_copy: Option<PathBuf>,
        qmp_endpoint: QmpEndpoint,
        serial_log: Option<PathBuf>,
        ssh_host_port: u16,
        guest_ssh_port: u16,
    ) -> Self {
        let ovmf_code = if cfg.firmware == FirmwareKind::Uefi {
            discover_ovmf(cfg).map(|fw| fw.code)
        } else {
            None
        };
        Self {
            binary: resolve_qemu_binary(arch, cfg.qemu_binary.as_deref()),
            arch,
            accel: cfg.accel,
            containerized: matches!(cfg.execution, ExecutionMode::Container(_)),
            memory_mb: cfg.memory_mb,
            cpus: cfg.cpus,
            firmware: cfg.firmware,
            ovmf_code,
            ovmf_vars: ovmf_vars_copy,
            disk_path,
            disk_format,
            installer_iso,
            seed_iso,
            ssh_host_port,
            guest_ssh_port,
            qmp_endpoint,
            serial_log,
            extra_args: cfg.extra_args.clone(),
        }
    }
}

/// Drop guard ensuring a spawned QEMU process or builder container is terminated cleanly.
pub struct QemuProcessGuard {
    child: Option<std::process::Child>,
    qmp_socket: Option<PathBuf>,
    container_name: Option<(DetectedRuntime, String)>,
}

impl QemuProcessGuard {
    /// Creates a [`QemuProcessGuard`] managing a native QEMU child process.
    #[must_use]
    pub const fn from_child(child: std::process::Child, qmp_socket: Option<PathBuf>) -> Self {
        Self {
            child: Some(child),
            qmp_socket,
            container_name: None,
        }
    }

    /// Creates a [`QemuProcessGuard`] managing a containerized QEMU instance.
    #[must_use]
    pub const fn from_container(runtime: DetectedRuntime, name: String) -> Self {
        Self {
            child: None,
            qmp_socket: None,
            container_name: Some((runtime, name)),
        }
    }

    /// Terminates the managed QEMU instance (attempting QMP `quit` before SIGKILL / `rm -f`).
    pub fn terminate(&mut self) {
        if let Some(ref mut child) = self.child {
            // Only send QMP quit if child has not exited yet.
            let already_exited = matches!(child.try_wait(), Ok(Some(_)));
            if !already_exited {
                if let Some(ref sock) = self.qmp_socket {
                    try_sync_qmp_quit(sock);
                }
                if !matches!(child.try_wait(), Ok(Some(_))) {
                    let _ = child.kill();
                }
            }
            let _ = child.wait();
        }
        if let Some((rt, ref name)) = self.container_name {
            rt.force_rm(name);
        }
    }

    /// Waits for a native QEMU child process up to `timeout`, returning whether it exited.
    pub fn wait_exit(&mut self, timeout: std::time::Duration) -> bool {
        let Some(ref mut child) = self.child else {
            return true;
        };
        let deadline = std::time::Instant::now() + timeout;
        loop {
            if matches!(child.try_wait(), Ok(Some(_))) {
                return true;
            }
            if std::time::Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
    }
}

impl Drop for QemuProcessGuard {
    fn drop(&mut self) {
        self.terminate();
    }
}

#[cfg(unix)]
fn try_sync_qmp_quit(socket_path: &Path) {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixStream;
    use std::time::Duration;

    let Ok(stream) = UnixStream::connect(socket_path) else {
        return;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_millis(300)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(300)));
    let Ok(mut writer) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    if reader.read_line(&mut line).is_err() {
        return;
    }
    let _ = writer.write_all(b"{\"execute\":\"qmp_capabilities\"}\n");
    let _ = writer.flush();
    line.clear();
    let _ = reader.read_line(&mut line);
    let _ = writer.write_all(b"{\"execute\":\"quit\"}\n");
    let _ = writer.flush();
}

#[cfg(not(unix))]
fn try_sync_qmp_quit(_socket_path: &Path) {}

/// Probes whether hardware `/dev/kvm` is accessible (readable and writable) on Linux.
#[must_use]
pub fn probe_kvm_available() -> bool {
    #[cfg(target_os = "linux")]
    {
        let kvm = Path::new("/dev/kvm");
        kvm.exists()
            && std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(kvm)
                .is_ok()
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

/// Alias for [`probe_kvm_available`].
#[must_use]
pub fn kvm_device_accessible() -> bool {
    probe_kvm_available()
}

/// Resolves the `qemu-system-*` executable name for `arch` and optional override.
#[must_use]
pub fn resolve_qemu_binary(arch: GuestArch, override_bin: Option<&str>) -> String {
    if let Some(bin) = override_bin {
        return bin.to_owned();
    }
    match arch {
        GuestArch::X86_64 => "qemu-system-x86_64".to_owned(),
        GuestArch::Aarch64 => "qemu-system-aarch64".to_owned(),
    }
}

/// Discovers OVMF UEFI firmware paths on Fedora/RHEL, Debian/Ubuntu, or QEMU standard paths.
#[must_use]
pub fn discover_ovmf_firmware() -> Option<OvmfFirmware> {
    let candidates = [
        (
            "/usr/share/edk2/ovmf/OVMF_CODE.fd",
            "/usr/share/edk2/ovmf/OVMF_VARS.fd",
        ),
        (
            "/usr/share/OVMF/OVMF_CODE.fd",
            "/usr/share/OVMF/OVMF_VARS.fd",
        ),
        (
            "/usr/share/OVMF/OVMF_CODE_4M.fd",
            "/usr/share/OVMF/OVMF_VARS_4M.fd",
        ),
        (
            "/usr/share/qemu/OVMF_CODE.fd",
            "/usr/share/qemu/OVMF_VARS.fd",
        ),
    ];

    for (code, vars) in candidates {
        let cp = PathBuf::from(code);
        let vp = PathBuf::from(vars);
        if cp.is_file() && vp.is_file() {
            return Some(OvmfFirmware { code: cp, vars: vp });
        }
    }
    None
}

/// Discovers OVMF UEFI firmware paths honoring explicit `ovmf_code`/`ovmf_vars` overrides.
#[must_use]
pub fn discover_ovmf(cfg: &KvmBuilderConfig) -> Option<OvmfFirmware> {
    if let (Some(code), Some(vars)) = (&cfg.ovmf_code, &cfg.ovmf_vars) {
        return Some(OvmfFirmware {
            code: code.clone(),
            vars: vars.clone(),
        });
    }
    discover_ovmf_firmware()
}

/// Reserves an ephemeral loopback TCP port (`127.0.0.1:0`) for QEMU SLIRP SSH forwarding.
pub fn allocate_ephemeral_port() -> Result<u16> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    Ok(listener.local_addr()?.port())
}

/// Creates a base QCOW2/RAW virtual disk using [`QemuImg`].
pub fn qemu_img_create(path: &Path, format: DiskFormat, size_gb: u32) -> Result<()> {
    QemuImg::new().create_disk(path, size_gb, format)
}

/// Creates an external QCOW2 backing overlay checkpoint using [`QemuImg`].
pub fn qemu_img_create_overlay(
    parent_disk: &Path,
    parent_format: DiskFormat,
    child_disk: &Path,
) -> Result<()> {
    QemuImg::new().create_backing_overlay_with_format(parent_disk, parent_format, child_disk)
}

/// Flattens/converts `src_disk` into `dest_disk` with optional compression for QCOW2.
pub fn qemu_img_convert(
    src_disk: &Path,
    dest_disk: &Path,
    target_format: DiskFormat,
    compress: bool,
) -> Result<()> {
    QemuImg::new().convert(src_disk, dest_disk, target_format, compress)
}

/// Builds literal `qemu-system-*` arguments (zero shell interpolation) from [`QemuLaunchSpec`].
#[must_use]
pub fn build_qemu_argv(spec: &QemuLaunchSpec) -> Vec<String> {
    let mut cli_args = vec![spec.binary.clone()];

    let accel = match spec.accel {
        KvmAccel::Kvm => "kvm",
        KvmAccel::Tcg => "tcg",
        KvmAccel::Auto => {
            if spec.containerized || probe_kvm_available() {
                "kvm"
            } else {
                "tcg"
            }
        }
    };

    match spec.arch {
        GuestArch::X86_64 => {
            cli_args.extend(["-machine".to_owned(), "q35".to_owned()]);
            cli_args.extend(["-accel".to_owned(), accel.to_owned()]);
            cli_args.extend([
                "-cpu".to_owned(),
                if accel == "kvm" { "host" } else { "max" }.to_owned(),
            ]);
        }
        GuestArch::Aarch64 => {
            cli_args.extend(["-machine".to_owned(), "virt".to_owned()]);
            cli_args.extend(["-accel".to_owned(), accel.to_owned()]);
            cli_args.extend(["-cpu".to_owned(), "max".to_owned()]);
        }
    }

    cli_args.extend(["-m".to_owned(), spec.memory_mb.to_string()]);
    cli_args.extend(["-smp".to_owned(), spec.cpus.to_string()]);
    cli_args.extend(["-display".to_owned(), "none".to_owned()]);

    if spec.firmware == FirmwareKind::Uefi
        && let (Some(code), Some(vars)) = (&spec.ovmf_code, &spec.ovmf_vars)
    {
        cli_args.extend([
            "-drive".to_owned(),
            format!("if=pflash,format=raw,readonly=on,file={}", code.display()),
            "-drive".to_owned(),
            format!("if=pflash,format=raw,file={}", vars.display()),
        ]);
    }

    // Primary guest disk attached via virtio-blk-pci.
    cli_args.extend([
        "-drive".to_owned(),
        format!(
            "id=hd0,if=none,file={},format={}",
            spec.disk_path.display(),
            spec.disk_format.as_str()
        ),
        "-device".to_owned(),
        "virtio-blk-pci,drive=hd0".to_owned(),
    ]);

    // Installer + seed ISO CD-ROMs via virtio-scsi-pci (portable across x86_64 q35 and aarch64 virt).
    if spec.installer_iso.is_some() || spec.seed_iso.is_some() {
        cli_args.extend(["-device".to_owned(), "virtio-scsi-pci,id=scsi0".to_owned()]);
        if let Some(iso) = &spec.installer_iso {
            cli_args.extend([
                "-drive".to_owned(),
                format!(
                    "id=cd_install,if=none,media=cdrom,readonly=on,file={}",
                    iso.display()
                ),
                "-device".to_owned(),
                "scsi-cd,bus=scsi0.0,drive=cd_install".to_owned(),
            ]);
        }
        if let Some(seed) = &spec.seed_iso {
            cli_args.extend([
                "-drive".to_owned(),
                format!(
                    "id=cd_seed,if=none,media=cdrom,readonly=on,file={}",
                    seed.display()
                ),
                "-device".to_owned(),
                "scsi-cd,bus=scsi0.0,drive=cd_seed".to_owned(),
            ]);
        }
    }

    // Rootless SLIRP user-mode networking forwarding host loopback port -> guest SSH port.
    cli_args.extend([
        "-netdev".to_owned(),
        format!(
            "user,id=net0,hostfwd=tcp:127.0.0.1:{}-:{}",
            spec.ssh_host_port, spec.guest_ssh_port
        ),
        "-device".to_owned(),
        "virtio-net-pci,netdev=net0".to_owned(),
    ]);

    match &spec.qmp_endpoint {
        QmpEndpoint::Unix(sock) => {
            cli_args.extend([
                "-qmp".to_owned(),
                format!("unix:{},server,nowait", sock.display()),
            ]);
        }
        QmpEndpoint::Tcp(addr) => {
            cli_args.extend(["-qmp".to_owned(), format!("tcp:{addr},server,nowait")]);
        }
    }

    if let Some(serial_log) = &spec.serial_log {
        cli_args.extend([
            "-serial".to_owned(),
            format!("file:{}", serial_log.display()),
        ]);
    }

    cli_args.extend(spec.extra_args.iter().cloned());
    cli_args
}
