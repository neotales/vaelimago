//! Tests for `vaelimago-kvm`: `build_qemu_argv` (KVM vs TCG, UEFI vs BIOS,
//! `x86_64` vs `aarch64`, SLIRP, seed ISO, QMP socket), live QMP Unix socket
//! handshake (`#[cfg(unix)]`), and real `qemu-img` + `imago` QCOW2 overlay inspection.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use imago::file::File as ImagoFile;
use imago::qcow2::Qcow2;
use imago::{FormatAccess, FormatDriverBuilder, PermissiveImplicitOpenGate};
use tempfile::TempDir;
use vaelimago_core::{
    ArtifactConfig, BuilderConfig, DiskFormat, FirmwareKind, GuestArch, GuestOs, ImageConfig,
    ImageDriver, KvmAccel, KvmBuilderConfig, SealConfig, SeedConfig, SshConfig,
};
use vaelimago_kvm::{
    KvmDriver, QemuImg, QemuLaunchSpec, QmpEndpoint, allocate_ephemeral_port, build_qemu_argv,
};

#[test]
fn build_qemu_argv_covers_kvm_tcg_uefi_bios_and_arches() {
    let uefi_x86_spec = QemuLaunchSpec {
        binary: "qemu-system-x86_64".to_owned(),
        arch: GuestArch::X86_64,
        accel: KvmAccel::Kvm,
        containerized: false,
        memory_mb: 2048,
        cpus: 2,
        firmware: FirmwareKind::Uefi,
        ovmf_code: Some(PathBuf::from("/usr/share/edk2/ovmf/OVMF_CODE.fd")),
        ovmf_vars: Some(PathBuf::from("/tmp/OVMF_VARS.fd")),
        disk_path: PathBuf::from("/tmp/disk.qcow2"),
        disk_format: DiskFormat::Qcow2,
        installer_iso: Some(PathBuf::from("/tmp/ubuntu.iso")),
        seed_iso: Some(PathBuf::from("/tmp/seed.iso")),
        ssh_host_port: 22222,
        guest_ssh_port: 22,
        qmp_endpoint: QmpEndpoint::Unix(PathBuf::from("/tmp/qmp.sock")),
        serial_log: Some(PathBuf::from("/tmp/serial.log")),
        extra_args: vec!["-no-reboot".to_owned()],
    };

    let argv = build_qemu_argv(&uefi_x86_spec);
    assert_eq!(argv[0], "qemu-system-x86_64");
    assert!(argv.windows(2).any(|w| w == ["-machine", "q35"]));
    assert!(argv.windows(2).any(|w| w == ["-accel", "kvm"]));
    assert!(argv.windows(2).any(|w| w == ["-cpu", "host"]));
    assert!(argv.windows(2).any(|w| w == ["-m", "2048"]));
    assert!(argv.windows(2).any(|w| w == ["-smp", "2"]));
    assert!(argv.windows(2).any(|w| w == ["-display", "none"]));
    assert!(argv.iter().any(|a| {
        a.contains("if=pflash,format=raw,readonly=on,file=/usr/share/edk2/ovmf/OVMF_CODE.fd")
    }));
    assert!(
        argv.iter()
            .any(|a| a.contains("if=pflash,format=raw,file=/tmp/OVMF_VARS.fd"))
    );
    assert!(argv.iter().any(|a| a.contains("virtio-blk-pci,drive=hd0")));
    assert!(argv.iter().any(|a| a.contains("virtio-scsi-pci,id=scsi0")));
    assert!(argv.iter().any(|a| a.contains("file=/tmp/ubuntu.iso")));
    assert!(argv.iter().any(|a| a.contains("file=/tmp/seed.iso")));
    assert!(
        argv.iter()
            .any(|a| a.contains("user,id=net0,hostfwd=tcp:127.0.0.1:22222-:22"))
    );
    assert!(
        argv.iter()
            .any(|a| a.contains("virtio-net-pci,netdev=net0"))
    );
    assert!(
        argv.iter()
            .any(|a| a.contains("unix:/tmp/qmp.sock,server,nowait"))
    );
    assert!(
        argv.windows(2)
            .any(|w| w == ["-serial", "file:/tmp/serial.log"])
    );
    assert_eq!(argv.last().map(String::as_str), Some("-no-reboot"));

    // BIOS + TCG + aarch64 check.
    let bios_arm_spec = QemuLaunchSpec {
        binary: "qemu-system-aarch64".to_owned(),
        arch: GuestArch::Aarch64,
        accel: KvmAccel::Tcg,
        firmware: FirmwareKind::Bios,
        ovmf_code: Some(PathBuf::from("/ignored")),
        ovmf_vars: Some(PathBuf::from("/ignored")),
        installer_iso: None,
        ..uefi_x86_spec
    };
    let arm_argv = build_qemu_argv(&bios_arm_spec);
    assert_eq!(arm_argv[0], "qemu-system-aarch64");
    assert!(arm_argv.windows(2).any(|w| w == ["-machine", "virt"]));
    assert!(arm_argv.windows(2).any(|w| w == ["-accel", "tcg"]));
    assert!(arm_argv.windows(2).any(|w| w == ["-cpu", "max"]));
    assert!(!arm_argv.iter().any(|a| a.contains("if=pflash")));
    assert!(!arm_argv.iter().any(|a| a.contains("ubuntu.iso")));
    assert!(arm_argv.iter().any(|a| a.contains("seed.iso")));
}

#[test]
fn allocate_ephemeral_port_returns_nonzero_loopback_port() {
    let port = allocate_ephemeral_port().unwrap();
    assert_ne!(port, 0);
}

#[test]
fn kvm_driver_validate_rejects_missing_iso_and_cloud_image() {
    let cfg = ImageConfig {
        schema_version: "v1".to_owned(),
        name: "test-vm".to_owned(),
        version: "0.1.0".to_owned(),
        description: None,
        os: GuestOs::Linux,
        arch: GuestArch::X86_64,
        labels: BTreeMap::default(),
        variables: BTreeMap::default(),
        builder: BuilderConfig::Kvm(KvmBuilderConfig::default()),
        ssh: SshConfig::default(),
        seed: SeedConfig::default(),
        guest_runtimes: Vec::new(),
        steps: Vec::new(),
        seal: SealConfig::default(),
        artifacts: ArtifactConfig::default(),
    };
    let err = KvmDriver.validate(&cfg).unwrap_err();
    assert_eq!(err.code(), "VIMG_VALIDATION_ERROR");
}

#[cfg(unix)]
#[tokio::test]
async fn qmp_client_completes_capabilities_status_powerdown_and_quit_over_unix_socket() {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::UnixListener;
    use vaelimago_kvm::QmpClient;

    let dir = TempDir::new().unwrap();
    let sock_path = dir.path().join("qmp.sock");
    let listener = UnixListener::bind(&sock_path).unwrap();

    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let (read_half, mut write_half) = stream.into_split();
        write_half
            .write_all(b"{\"QMP\":{\"version\":{\"qemu\":{\"major\":9}}}}\n")
            .await
            .unwrap();
        let mut reader = BufReader::new(read_half);
        let mut line = String::new();
        while reader.read_line(&mut line).await.unwrap() > 0 {
            if line.contains("query-status") {
                write_half
                    .write_all(b"{\"return\":{\"status\":\"running\"}}\n")
                    .await
                    .unwrap();
            } else {
                write_half.write_all(b"{\"return\":{}}\n").await.unwrap();
                if line.contains("\"quit\"") {
                    break;
                }
            }
            line.clear();
        }
    });

    let mut client = QmpClient::connect(&sock_path).await.unwrap();
    assert_eq!(client.query_status().await.unwrap(), "running");
    client.system_powerdown().await.unwrap();
    client.quit().await.unwrap();
    server.await.unwrap();
}

#[tokio::test]
async fn qmp_client_completes_handshake_over_tcp_fallback() {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;
    use vaelimago_kvm::QmpClient;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();

    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let (read_half, mut write_half) = stream.into_split();
        write_half
            .write_all(b"{\"QMP\":{\"version\":{\"qemu\":{\"major\":9}}}}\n")
            .await
            .unwrap();
        let mut reader = BufReader::new(read_half);
        let mut line = String::new();
        while reader.read_line(&mut line).await.unwrap() > 0 {
            if line.contains("query-status") {
                write_half
                    .write_all(b"{\"return\":{\"status\":\"paused\"}}\n")
                    .await
                    .unwrap();
            } else {
                write_half.write_all(b"{\"return\":{}}\n").await.unwrap();
                if line.contains("\"quit\"") {
                    break;
                }
            }
            line.clear();
        }
    });

    let mut client = QmpClient::connect_tcp(&addr).await.unwrap();
    assert_eq!(client.query_status().await.unwrap(), "paused");
    client.quit().await.unwrap();
    server.await.unwrap();
}

#[tokio::test]
async fn real_qemu_img_creates_16mib_overlay_checks_info_flattens_and_opens_with_imago() {
    let qemu_img = QemuImg::new();
    if !qemu_img.is_available() {
        return;
    }

    let dir = TempDir::new().unwrap();
    let base = dir.path().join("base.qcow2");
    let overlay = dir.path().join("step1.qcow2");
    let flattened = dir.path().join("final.qcow2");

    let sixteen_mib: u64 = 16 * 1024 * 1024;
    qemu_img
        .create_disk_with_size(&base, "16M", DiskFormat::Qcow2)
        .unwrap();
    qemu_img.create_backing_overlay(&base, &overlay).unwrap();

    let overlay_info = qemu_img.info(&overlay).unwrap();
    assert_eq!(overlay_info.format, "qcow2");
    assert_eq!(overlay_info.virtual_size, sixteen_mib);
    assert_eq!(
        overlay_info.backing_filename.as_deref().map(Path::new),
        Some(base.as_path())
    );

    qemu_img
        .convert(&overlay, &flattened, DiskFormat::Qcow2, true)
        .unwrap();

    let final_info = qemu_img.info(&flattened).unwrap();
    assert_eq!(final_info.format, "qcow2");
    assert_eq!(final_info.virtual_size, sixteen_mib);
    assert!(final_info.backing_filename.is_none());

    // Open final flattened QCOW2 with pure-Rust `imago` and verify FormatAccess::size() == 16 MiB.
    let qcow2 = Qcow2::<ImagoFile>::builder_path(&flattened)
        .open(PermissiveImplicitOpenGate::default())
        .await
        .unwrap();
    let access = FormatAccess::new(qcow2);
    assert_eq!(access.size(), sixteen_mib);
}
