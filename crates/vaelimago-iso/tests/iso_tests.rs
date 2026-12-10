//! Tests for `vaelimago-iso`: deterministic NoCloud/Windows seed ISO creation and offline inspection.

use std::collections::BTreeMap;
use std::io::Read as _;

use hadris_fs::{MountOptions, OpenOptions};
use hadris_iso::sync::IsoFs;
use hadris_storage::{BlockSize, MemDevice};
use tempfile::TempDir;
use vaelimago_core::{
    ArtifactConfig, BuilderConfig, GuestArch, GuestOs, ImageConfig, KvmBuilderConfig,
    LinuxSeedConfig, SealConfig, SeedConfig, SeedUserConfig, SeedWriteFile, SshConfig,
    WindowsDiskLayout, WindowsSeedConfig,
};
use vaelimago_iso::{
    NOCLOUD_VOLUME_LABEL, SeedFileKind, WINDOWS_SEED_VOLUME_LABEL, build_iso_bytes,
    collect_seed_files_for_build, inspect_image, render_seed_to_dir, validate_seed_file,
    write_seed_iso_for_build,
};
use vaelimago_ssh::EphemeralBuildIdentity;

fn sample_linux_config() -> ImageConfig {
    ImageConfig {
        schema_version: "v1".to_owned(),
        name: "ubuntu-test".to_owned(),
        version: "0.1.0".to_owned(),
        description: None,
        os: GuestOs::Linux,
        arch: GuestArch::X86_64,
        labels: BTreeMap::new(),
        variables: BTreeMap::new(),
        builder: BuilderConfig::Kvm(KvmBuilderConfig {
            iso: Some("ubuntu.iso".to_owned()),
            ..KvmBuilderConfig::default()
        }),
        ssh: SshConfig::default(),
        seed: SeedConfig::default(),
        guest_runtimes: Vec::new(),
        steps: Vec::new(),
        seal: SealConfig::default(),
        artifacts: ArtifactConfig::default(),
    }
}

#[tokio::test]
async fn linux_nocloud_iso_is_deterministic_and_readable() {
    let dir = TempDir::new().unwrap();
    let cfg = sample_linux_config();
    let id = EphemeralBuildIdentity::generate("iso-test", "vimg", &[], &[], 3600).unwrap();

    let p1 = dir.path().join("seed1.iso");
    let p2 = dir.path().join("seed2.iso");
    let b1 = write_seed_iso_for_build(&cfg, &id, "iso-test", &p1).unwrap();
    let b2 = write_seed_iso_for_build(&cfg, &id, "iso-test", &p2).unwrap();
    assert_eq!(b1.volume_id, NOCLOUD_VOLUME_LABEL);
    assert_eq!(b1.sha256, b2.sha256);

    // Mount with hadris-iso and verify user-data injects ephemeral SSH CA & Host Cert!
    let dev = MemDevice::new(b1.bytes, BlockSize::new(2048).unwrap());
    let iso = IsoFs::mount(dev, MountOptions::new()).unwrap();
    let vol = hadris_fs::sync::Volume::new(iso);
    let mut ud = String::new();
    vol.open("/user-data", OpenOptions::new().read())
        .unwrap()
        .read_to_string(&mut ud)
        .unwrap();
    assert!(ud.contains("TrustedUserCAKeys /etc/ssh/vimg_user_ca.pub"));
    assert!(ud.contains("HostCertificate /etc/ssh/vimg_host_ed25519_key-cert.pub"));

    let inspected = inspect_image(&p1).await.unwrap();
    assert_eq!(inspected.format, "iso9660");
    assert_eq!(inspected.volume_id.as_deref(), Some("CIDATA"));
}

#[tokio::test]
async fn windows_seed_iso_contains_autounattend_bootstrap_and_sysprep() {
    let dir = TempDir::new().unwrap();
    let mut cfg = sample_linux_config();
    cfg.os = GuestOs::Windows;
    let id = EphemeralBuildIdentity::generate("win-test", "vimg", &[], &[], 3600).unwrap();

    let p = dir.path().join("win_seed.iso");
    let built = write_seed_iso_for_build(&cfg, &id, "win-test", &p).unwrap();
    assert_eq!(built.volume_id, WINDOWS_SEED_VOLUME_LABEL);

    let dev = MemDevice::new(built.bytes, BlockSize::new(2048).unwrap());
    let iso = IsoFs::mount(dev, MountOptions::new()).unwrap();
    let vol = hadris_fs::sync::Volume::new(iso);

    let mut xml = String::new();
    vol.open("/Autounattend.xml", OpenOptions::new().read())
        .unwrap()
        .read_to_string(&mut xml)
        .unwrap();
    assert!(xml.contains("VIMG_SEED"));
    assert!(xml.contains("AutoLogon"));

    let mut ps1 = String::new();
    vol.open("/vimg/bootstrap.ps1", OpenOptions::new().read())
        .unwrap()
        .read_to_string(&mut ps1)
        .unwrap();
    assert!(ps1.contains("OpenSSH-Win64.msi"));
    assert!(ps1.contains("icacls.exe"));
    assert!(ps1.contains("TrustedUserCAKeys"));
    assert!(
        !ps1.contains("Add-Content"),
        "bootstrap.ps1 must prepend sshd_config directives, not Add-Content at EOF"
    );
    assert!(ps1.contains("Get-Content"));
    assert!(ps1.contains("Set-Content"));
    assert!(ps1.contains("$extraCfg + \"`n\""));
}

#[test]
fn windows_extra_files_rejects_backslash_traversal_and_empty_keys() {
    let dir = TempDir::new().unwrap();
    let payload = dir.path().join("payload.ps1");
    std::fs::write(&payload, b"Write-Host 'ok'\n").unwrap();
    let id = EphemeralBuildIdentity::generate("extra-check", "vimg", &[], &[], 3600).unwrap();

    for bad_key in [r"sub\file.ps1", "../escape.ps1", "", "/"] {
        let mut cfg = sample_linux_config();
        cfg.os = GuestOs::Windows;
        cfg.seed.windows = Some(WindowsSeedConfig {
            extra_files: BTreeMap::from([(bad_key.to_owned(), payload.clone())]),
            ..WindowsSeedConfig::default()
        });
        assert!(
            collect_seed_files_for_build(&cfg, &id, "extra-check").is_err(),
            "expected extra_files key `{bad_key}` to be rejected"
        );
    }
}

#[test]
fn raw_build_iso_bytes_works_with_nested_paths() {
    let files = BTreeMap::from([
        ("a/b/c.txt".to_owned(), b"hello".to_vec()),
        ("root.txt".to_owned(), b"world".to_vec()),
    ]);
    let built = build_iso_bytes("TEST_VOL", &files).unwrap();
    assert_eq!(built.volume_id, "TEST_VOL");
    assert_ne!(built.bytes, [] as [u8; 0]);
}

#[test]
fn render_seed_to_dir_and_validate_cloud_init_and_windows() {
    let dir = TempDir::new().unwrap();
    let id = EphemeralBuildIdentity::generate("seed-val", "vimg", &[], &[], 3600).unwrap();

    let mut linux_cfg = sample_linux_config();
    linux_cfg.seed.linux = Some(LinuxSeedConfig {
        hostname: Some("web-golden".to_owned()),
        timezone: Some("UTC".to_owned()),
        locale: Some("en_US.UTF-8".to_owned()),
        package_update: true,
        growpart: true,
        enable_qemu_guest_agent: true,
        users: vec![SeedUserConfig {
            name: "deploy".to_owned(),
            groups: vec!["sudo".to_owned()],
            sudo: Some("ALL=(ALL) NOPASSWD:ALL".to_owned()),
            shell: Some("/bin/bash".to_owned()),
            lock_passwd: true,
            ssh_authorized_keys: Vec::new(),
        }],
        write_files: vec![SeedWriteFile {
            path: "/etc/motd".to_owned(),
            content: "golden\n".to_owned(),
            permissions: Some("0644".to_owned()),
            owner: Some("root:root".to_owned()),
        }],
        ..LinuxSeedConfig::default()
    });

    let linux_dir = dir.path().join("linux-seed");
    let files = render_seed_to_dir(&linux_cfg, &id, "seed-val", &linux_dir).unwrap();
    assert!(files.contains(&"user-data".to_owned()));
    let ud_report = validate_seed_file(&linux_dir.join("user-data")).unwrap();
    assert_eq!(ud_report.kind, SeedFileKind::CloudInit);
    assert_eq!(ud_report.warnings, Vec::<String>::new());

    let mut win_cfg = sample_linux_config();
    win_cfg.os = GuestOs::Windows;
    let extra_script = dir.path().join("custom.ps1");
    std::fs::write(&extra_script, b"Write-Host 'extra'\n").unwrap();
    win_cfg.seed.windows = Some(WindowsSeedConfig {
        computer_name: Some("WIN-GOLDEN".to_owned()),
        timezone: Some("UTC".to_owned()),
        disk_layout: WindowsDiskLayout::BiosMbr,
        disable_uac: true,
        disable_hibernation: true,
        install_qemu_guest_agent: true,
        first_logon_commands: vec!["echo hello".to_owned()],
        extra_files: BTreeMap::from([("custom.ps1".to_owned(), extra_script)]),
        ..WindowsSeedConfig::default()
    });

    let win_dir = dir.path().join("win-seed");
    let win_files = render_seed_to_dir(&win_cfg, &id, "seed-val", &win_dir).unwrap();
    assert!(win_files.contains(&"vimg/extra/custom.ps1".to_owned()));
    assert!(win_dir.join("vimg/extra/custom.ps1").is_file());
    let xml_report = validate_seed_file(&win_dir.join("Autounattend.xml")).unwrap();
    assert_eq!(xml_report.kind, SeedFileKind::WindowsAutounattend);
    assert_ne!(xml_report.warnings, Vec::<String>::new());
    let xml_text = std::fs::read_to_string(win_dir.join("Autounattend.xml")).unwrap();
    assert!(xml_text.contains("<TimeZone>UTC</TimeZone>"));
    assert!(xml_text.contains("<ComputerName>WIN-GOLDEN</ComputerName>"));
    assert!(xml_text.contains("System Reserved"));
    assert!(xml_text.contains("echo hello"));
    let ps1 = std::fs::read_to_string(win_dir.join("vimg/bootstrap.ps1")).unwrap();
    assert!(ps1.contains("EnableLUA"));
    assert!(ps1.contains("powercfg.exe /hibernate off"));
    assert!(ps1.contains("qemu-ga-x86_64.msi"));

    // Reject plaintext cloud-init passwords and malformed/unbalanced XML
    let bad_ud = dir.path().join("user-data");
    std::fs::write(&bad_ud, "#cloud-config\npassword: secret\n").unwrap();
    assert!(validate_seed_file(&bad_ud).is_err());

    let missing_hdr = dir.path().join("bad-user-data");
    std::fs::write(&missing_hdr, "hostname: oops\n").unwrap();
    assert!(validate_seed_file(&missing_hdr).is_err());

    let bad_xml = dir.path().join("Autounattend.xml");
    std::fs::write(
        &bad_xml,
        "<unattend><settings pass=\"windowsPE\"><settings pass=\"oobeSystem\"></unattend>",
    )
    .unwrap();
    assert!(validate_seed_file(&bad_xml).is_err());
}
