//! Tests for `vaelimago-virtualbox`: literal-argv `VBoxManage` builders, `showvminfo` parsing,
//! mock runner lifecycle, and cleanup-on-failure.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use tempfile::TempDir;
use vaelimago_core::{
    ArtifactConfig, BuildContext, BuilderConfig, CacheIndex, DiskFormat, FirmwareKind, GuestArch,
    GuestOs, ImageConfig, ImageDriver, SealConfig, SecretRedactor, SecretStore, SeedConfig,
    SshConfig, VaultResolver, VirtualboxBuilderConfig, VirtualboxExportFormat,
};
use vaelimago_virtualbox::{
    Result, VBoxRunner, VirtualboxDriver, VirtualboxError, argv_acpipowerbutton,
    argv_add_storage_ctl, argv_attach_medium, argv_clone_disk, argv_create_disk, argv_create_vm,
    argv_export_appliance, argv_modify_vm, argv_poweroff, argv_showvminfo, argv_snapshot_delete,
    argv_snapshot_restore, argv_snapshot_take, argv_start_vm, argv_unregister_delete,
    build_vbox_export_command, build_vbox_setup_commands, parse_machinereadable_vmstate,
    wait_for_poweroff,
};

#[derive(Default)]
struct MockVBox {
    calls: Mutex<Vec<Vec<String>>>,
    fail_on_subcmd: Option<String>,
    poweroff_after_polls: usize,
    polls: AtomicUsize,
}

#[async_trait]
impl VBoxRunner for MockVBox {
    async fn run(&self, _binary: &str, args: &[String]) -> Result<String> {
        self.calls.lock().unwrap().push(args.to_vec());
        let subcmd = args.first().map_or("", String::as_str);
        if let Some(fail) = &self.fail_on_subcmd
            && subcmd == fail
        {
            return Err(VirtualboxError::CommandFailed {
                binary: "VBoxManage".to_owned(),
                exit_code: Some(1),
                output: format!("simulated `{subcmd}` failure"),
            });
        }
        if subcmd == "showvminfo" {
            let n = self.polls.fetch_add(1, Ordering::SeqCst);
            if n < self.poweroff_after_polls {
                Ok("name=\"vimg-test\"\nVMState=\"running\"\n".to_owned())
            } else {
                Ok("name=\"vimg-test\"\nVMState=\"poweroff\"\n".to_owned())
            }
        } else {
            Ok(String::new())
        }
    }
}

fn sample_vb_config() -> VirtualboxBuilderConfig {
    VirtualboxBuilderConfig {
        iso: Some("debian-12.iso".to_owned()),
        base_disk: None,
        guest_os_type: "Debian_64".to_owned(),
        disk_size_gb: 20,
        disk_format: DiskFormat::Vdi,
        memory_mb: 2048,
        cpus: 2,
        firmware: FirmwareKind::Uefi,
        vboxmanage_binary: Some("VBoxManage".to_owned()),
        export_format: VirtualboxExportFormat::Ova,
        output_dir: None,
        headless: true,
    }
}

fn sample_image_config(vb: VirtualboxBuilderConfig) -> ImageConfig {
    ImageConfig {
        schema_version: "v1".to_owned(),
        name: "debian".to_owned(),
        version: "1.0.0".to_owned(),
        description: None,
        os: GuestOs::Linux,
        arch: GuestArch::X86_64,
        labels: BTreeMap::new(),
        variables: BTreeMap::new(),
        builder: BuilderConfig::Virtualbox(vb),
        ssh: SshConfig {
            connect_timeout_secs: 1,
            ..SshConfig::default()
        },
        seed: SeedConfig::default(),
        guest_runtimes: Vec::new(),
        steps: Vec::new(),
        seal: SealConfig::default(),
        artifacts: ArtifactConfig::default(),
    }
}

#[test]
fn literal_argv_builders_cover_efi_bios_nat_disk_snapshots_and_export() {
    let mut cfg = sample_vb_config();

    let create = argv_create_vm("vimg-deb", "Debian_64", Path::new("/tmp/vms"));
    assert_eq!(
        create,
        vec![
            "createvm",
            "--name",
            "vimg-deb",
            "--ostype",
            "Debian_64",
            "--basefolder",
            "/tmp/vms",
            "--register"
        ]
    );

    let mod_efi = argv_modify_vm("vimg-deb", &cfg, 22223, 22);
    assert!(mod_efi.windows(2).any(|w| w == ["--firmware", "efi"]));
    assert!(mod_efi.windows(2).any(|w| w == ["--acpi", "on"]));
    assert!(mod_efi.windows(2).any(|w| w == ["--audio-enabled", "off"]));
    assert!(
        mod_efi
            .windows(2)
            .any(|w| w == ["--natpf1", "vimg-ssh,tcp,127.0.0.1,22223,,22"])
    );

    cfg.firmware = FirmwareKind::Bios;
    let mod_bios = argv_modify_vm("vimg-deb", &cfg, 22224, 22);
    assert!(mod_bios.windows(2).any(|w| w == ["--firmware", "bios"]));

    let disk = argv_create_disk(Path::new("/tmp/deb.vdi"), 20480, DiskFormat::Vdi);
    assert_eq!(
        disk,
        vec![
            "createmedium",
            "disk",
            "--filename",
            "/tmp/deb.vdi",
            "--size",
            "20480",
            "--format",
            "VDI"
        ]
    );

    let ctl = argv_add_storage_ctl("vimg-deb", "SATA", "sata");
    assert_eq!(
        ctl,
        vec![
            "storagectl",
            "vimg-deb",
            "--name",
            "SATA",
            "--add",
            "sata",
            "--controller",
            "IntelAhci"
        ]
    );

    let attach = argv_attach_medium("vimg-deb", "SATA", 1, 0, "dvddrive", "debian-12.iso");
    assert_eq!(
        attach,
        vec![
            "storageattach",
            "vimg-deb",
            "--storagectl",
            "SATA",
            "--port",
            "1",
            "--device",
            "0",
            "--type",
            "dvddrive",
            "--medium",
            "debian-12.iso"
        ]
    );

    assert_eq!(
        argv_start_vm("vimg-deb", true),
        vec!["startvm", "vimg-deb", "--type", "headless"]
    );
    assert_eq!(
        argv_start_vm("vimg-deb", false),
        vec!["startvm", "vimg-deb", "--type", "gui"]
    );
    assert_eq!(
        argv_snapshot_take("vimg-deb", "s0"),
        vec!["snapshot", "vimg-deb", "take", "s0"]
    );
    assert_eq!(
        argv_snapshot_restore("vimg-deb", "s0"),
        vec!["snapshot", "vimg-deb", "restore", "s0"]
    );
    assert_eq!(
        argv_snapshot_delete("vimg-deb", "s0"),
        vec!["snapshot", "vimg-deb", "delete", "s0"]
    );
    assert_eq!(
        argv_acpipowerbutton("vimg-deb"),
        vec!["controlvm", "vimg-deb", "acpipowerbutton"]
    );
    assert_eq!(
        argv_poweroff("vimg-deb"),
        vec!["controlvm", "vimg-deb", "poweroff"]
    );
    assert_eq!(
        argv_showvminfo("vimg-deb"),
        vec!["showvminfo", "vimg-deb", "--machinereadable"]
    );
    assert_eq!(
        argv_export_appliance("vimg-deb", Path::new("/tmp/out.ova")),
        vec!["export", "vimg-deb", "-o", "/tmp/out.ova", "--ovf20"]
    );
    assert_eq!(
        argv_clone_disk(Path::new("/tmp/a.vdi"), Path::new("/tmp/b.vdi"), "VDI"),
        vec![
            "clonemedium",
            "disk",
            "/tmp/a.vdi",
            "/tmp/b.vdi",
            "--format",
            "VDI"
        ]
    );
    assert_eq!(
        argv_unregister_delete("vimg-deb"),
        vec!["unregistervm", "vimg-deb", "--delete"]
    );

    let ova_cmd = build_vbox_export_command(
        "vimg-deb",
        Path::new("/tmp/deb.vdi"),
        Path::new("/tmp/out.ova"),
        VirtualboxExportFormat::Ova,
    );
    assert_eq!(
        ova_cmd,
        vec!["export", "vimg-deb", "-o", "/tmp/out.ova", "--ovf20"]
    );

    let vdi_cmd = build_vbox_export_command(
        "vimg-deb",
        Path::new("/tmp/deb.vdi"),
        Path::new("/tmp/out.vdi"),
        VirtualboxExportFormat::Vdi,
    );
    assert_eq!(
        vdi_cmd,
        vec![
            "clonemedium",
            "disk",
            "/tmp/deb.vdi",
            "/tmp/out.vdi",
            "--format",
            "VDI"
        ]
    );
}

#[test]
fn parse_machinereadable_vmstate_extracts_state() {
    assert_eq!(
        parse_machinereadable_vmstate(
            "name=\"vm1\"\nVMState=\"running\"\nVMStateChangeTime=\"2026\"\n"
        )
        .as_deref(),
        Some("running")
    );
    assert_eq!(
        parse_machinereadable_vmstate("VMState=poweroff\n").as_deref(),
        Some("poweroff")
    );
    assert_eq!(parse_machinereadable_vmstate("name=\"vm1\"\n"), None);
}

#[tokio::test]
async fn virtualbox_mock_runner_executes_complete_lifecycle_sequence() {
    let mock = Arc::new(MockVBox {
        poweroff_after_polls: 1,
        ..MockVBox::default()
    });
    let cfg = sample_vb_config();
    let vm = "vimg-test";
    let disk = Path::new("/tmp/deb.vdi");
    let seed = Path::new("/tmp/seed.iso");

    for cmd in
        build_vbox_setup_commands(vm, &cfg, Path::new("/tmp/vms"), disk, Some(seed), 22225, 22)
    {
        mock.run("VBoxManage", &cmd).await.unwrap();
    }
    mock.run("VBoxManage", &argv_snapshot_take(vm, "vimg-step-0"))
        .await
        .unwrap();
    mock.run("VBoxManage", &argv_acpipowerbutton(vm))
        .await
        .unwrap();
    wait_for_poweroff(&*mock, "VBoxManage", vm, Duration::from_secs(10))
        .await
        .unwrap();
    mock.run(
        "VBoxManage",
        &argv_attach_medium(vm, "SATA", 2, 0, "dvddrive", "emptydrive"),
    )
    .await
    .unwrap();
    mock.run("VBoxManage", &argv_snapshot_delete(vm, "vimg-step-0"))
        .await
        .unwrap();
    mock.run(
        "VBoxManage",
        &build_vbox_export_command(
            vm,
            disk,
            Path::new("/tmp/out.ova"),
            VirtualboxExportFormat::Ova,
        ),
    )
    .await
    .unwrap();
    mock.run("VBoxManage", &argv_unregister_delete(vm))
        .await
        .unwrap();

    let calls = mock.calls.lock().unwrap();
    let subcmds: Vec<&str> = calls.iter().map(|c| c[0].as_str()).collect();
    assert_eq!(
        subcmds,
        vec![
            "createvm",
            "modifyvm",
            "createmedium",
            "storagectl",
            "storageattach",
            "storageattach",
            "storageattach",
            "startvm",
            "snapshot",
            "controlvm",
            "showvminfo",
            "showvminfo",
            "storageattach",
            "snapshot",
            "export",
            "unregistervm",
        ]
    );
}

#[tokio::test]
async fn virtualbox_driver_build_cleans_up_vm_on_failure() {
    let tmp = TempDir::new().unwrap();
    let mock = Arc::new(MockVBox {
        fail_on_subcmd: Some("startvm".to_owned()),
        ..MockVBox::default()
    });
    let driver = VirtualboxDriver::with_runner(Arc::clone(&mock));

    let mut cfg = sample_image_config(sample_vb_config());
    cfg.seed.enabled = false;

    let mut ctx = BuildContext {
        config: cfg,
        secrets: SecretStore::new(),
        redactor: SecretRedactor::new(),
        resolver: Arc::new(VaultResolver::new()),
        cache_dir: tmp.path().join("cache"),
        cache: CacheIndex::default(),
        work_dir: tmp.path().join("work"),
        output_dir: tmp.path().join("out"),
        no_cache: true,
        from_step: None,
        unsafe_no_seal: true,
    };

    let err = driver.build(&mut ctx).await.unwrap_err();
    assert_eq!(err.code(), "VIMG_VBOX_FAILED");

    let calls = mock.calls.lock().unwrap();
    assert!(calls.iter().any(|c| c[0] == "createvm"));
    assert!(calls.iter().any(|c| c[0] == "startvm"));
    assert!(
        calls
            .iter()
            .any(|c| c[0] == "controlvm" && c[2] == "poweroff")
    );
    assert!(
        calls
            .iter()
            .any(|c| c[0] == "unregistervm" && c[2] == "--delete")
    );
}
