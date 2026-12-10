//! `VirtualBox` `VBoxManage` literal-argv command builders, runner trait, and
//! `showvminfo --machinereadable` parser.

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, TcpListener};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use neotales_exec::{Command, which};
use tracing::{debug, info};
use vaelimago_core::{DiskFormat, FirmwareKind, VirtualboxBuilderConfig, VirtualboxExportFormat};

use crate::error::{Result, VirtualboxError};

/// Trait abstracting `VBoxManage` invocations for unit/integration testing without `VirtualBox` installed.
#[async_trait]
pub trait VBoxRunner: Send + Sync {
    /// Invokes `VBoxManage` with literal argv and returns stdout.
    async fn run(&self, binary: &str, args: &[String]) -> Result<String>;
}

#[async_trait]
impl<T: VBoxRunner + ?Sized> VBoxRunner for Arc<T> {
    async fn run(&self, binary: &str, args: &[String]) -> Result<String> {
        (**self).run(binary, args).await
    }
}

/// Default host runner executing `VBoxManage` directly via `neotales-exec`.
#[derive(Debug, Default, Clone, Copy)]
pub struct HostVBoxRunner;

#[async_trait]
impl VBoxRunner for HostVBoxRunner {
    async fn run(&self, binary: &str, args: &[String]) -> Result<String> {
        let bin = binary.to_owned();
        let owned_args = args.to_vec();
        debug!(binary, ?args, "invoking VBoxManage");

        let out = tokio::task::spawn_blocking(move || {
            Command::new(&bin)
                .args(&owned_args)
                .output()
                .map_err(|e| VirtualboxError::Exec(format!("{bin} failed: {e}")))
        })
        .await
        .map_err(|e| VirtualboxError::Exec(format!("VBoxManage worker panicked: {e}")))??;

        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            return Err(VirtualboxError::CommandFailed {
                binary: binary.to_owned(),
                exit_code: out.status.code(),
                output: format!("{stderr} {stdout}").trim().to_owned(),
            });
        }
        Ok(stdout)
    }
}

/// Resolves the `VBoxManage` binary path.
#[must_use]
pub fn resolve_vboxmanage(cfg: &VirtualboxBuilderConfig) -> String {
    if let Some(bin) = &cfg.vboxmanage_binary {
        return bin.clone();
    }
    if which("VBoxManage").is_some() {
        "VBoxManage".to_owned()
    } else if which("vboxmanage").is_some() {
        "vboxmanage".to_owned()
    } else {
        "VBoxManage".to_owned()
    }
}

/// Allocates a free host loopback TCP port for `VirtualBox` NAT SSH port forwarding.
pub fn allocate_nat_ssh_port() -> Result<u16> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    Ok(listener.local_addr()?.port())
}

/// Parses `VBoxManage showvminfo <vm> --machinereadable` key=value output.
#[must_use]
pub fn parse_machinereadable(stdout: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=') {
            let key = k.trim().trim_matches('"').to_owned();
            let val = v.trim().trim_matches('"').to_owned();
            map.insert(key, val);
        }
    }
    map
}

/// Extracts `VMState` from `VBoxManage showvminfo <vm> --machinereadable` output.
#[must_use]
pub fn parse_machinereadable_vmstate(output: &str) -> Option<String> {
    parse_machinereadable(output).remove("VMState")
}

/// Builds literal argv for `VBoxManage createvm`.
#[must_use]
pub fn argv_create_vm(name: &str, ostype: &str, basefolder: &Path) -> Vec<String> {
    vec![
        "createvm".to_owned(),
        "--name".to_owned(),
        name.to_owned(),
        "--ostype".to_owned(),
        ostype.to_owned(),
        "--basefolder".to_owned(),
        basefolder.to_string_lossy().into_owned(),
        "--register".to_owned(),
    ]
}

/// Builds literal argv for `VBoxManage modifyvm` (CPU, RAM, ACPI, firmware, NAT SSH forward, audio off).
#[must_use]
pub fn argv_modify_vm(
    name: &str,
    vb: &VirtualboxBuilderConfig,
    ssh_host_port: u16,
    guest_ssh_port: u16,
) -> Vec<String> {
    let firmware = match vb.firmware {
        FirmwareKind::Uefi => "efi",
        FirmwareKind::Bios => "bios",
    };
    vec![
        "modifyvm".to_owned(),
        name.to_owned(),
        "--memory".to_owned(),
        vb.memory_mb.to_string(),
        "--cpus".to_owned(),
        vb.cpus.to_string(),
        "--acpi".to_owned(),
        "on".to_owned(),
        "--firmware".to_owned(),
        firmware.to_owned(),
        "--nic1".to_owned(),
        "nat".to_owned(),
        "--natpf1".to_owned(),
        format!("vimg-ssh,tcp,127.0.0.1,{ssh_host_port},,{guest_ssh_port}"),
        "--audio-enabled".to_owned(),
        "off".to_owned(),
        "--boot1".to_owned(),
        "dvd".to_owned(),
        "--boot2".to_owned(),
        "disk".to_owned(),
    ]
}

/// Builds literal argv for `VBoxManage createmedium disk`.
#[must_use]
pub fn argv_create_disk(path: &Path, size_mb: u64, format: DiskFormat) -> Vec<String> {
    vec![
        "createmedium".to_owned(),
        "disk".to_owned(),
        "--filename".to_owned(),
        path.to_string_lossy().into_owned(),
        "--size".to_owned(),
        size_mb.to_string(),
        "--format".to_owned(),
        format.extension().to_uppercase(),
    ]
}

/// Builds literal argv for `VBoxManage storagectl`.
#[must_use]
pub fn argv_add_storage_ctl(name: &str, ctl_name: &str, ctl_type: &str) -> Vec<String> {
    let controller = match ctl_type.to_ascii_lowercase().as_str() {
        "ide" => "PIIX4",
        "scsi" => "LsiLogic",
        "sas" => "LSILogicSAS",
        "nvme" => "NVMe",
        _ => "IntelAhci",
    };
    vec![
        "storagectl".to_owned(),
        name.to_owned(),
        "--name".to_owned(),
        ctl_name.to_owned(),
        "--add".to_owned(),
        ctl_type.to_owned(),
        "--controller".to_owned(),
        controller.to_owned(),
    ]
}

/// Builds literal argv for `VBoxManage storageattach`.
#[must_use]
pub fn argv_attach_medium(
    name: &str,
    ctl_name: &str,
    port: u32,
    device: u32,
    medium_type: &str,
    medium: &str,
) -> Vec<String> {
    vec![
        "storageattach".to_owned(),
        name.to_owned(),
        "--storagectl".to_owned(),
        ctl_name.to_owned(),
        "--port".to_owned(),
        port.to_string(),
        "--device".to_owned(),
        device.to_string(),
        "--type".to_owned(),
        medium_type.to_owned(),
        "--medium".to_owned(),
        medium.to_owned(),
    ]
}

/// Builds literal argv for `VBoxManage startvm`.
#[must_use]
pub fn argv_start_vm(name: &str, headless: bool) -> Vec<String> {
    let vm_type = if headless { "headless" } else { "gui" };
    vec![
        "startvm".to_owned(),
        name.to_owned(),
        "--type".to_owned(),
        vm_type.to_owned(),
    ]
}

/// Builds literal argv for `VBoxManage snapshot <name> take <snap_name>`.
#[must_use]
pub fn argv_snapshot_take(name: &str, snap_name: &str) -> Vec<String> {
    vec![
        "snapshot".to_owned(),
        name.to_owned(),
        "take".to_owned(),
        snap_name.to_owned(),
    ]
}

/// Builds literal argv for `VBoxManage snapshot <name> restore <snap_name>`.
#[must_use]
pub fn argv_snapshot_restore(name: &str, snap_name: &str) -> Vec<String> {
    vec![
        "snapshot".to_owned(),
        name.to_owned(),
        "restore".to_owned(),
        snap_name.to_owned(),
    ]
}

/// Builds literal argv for `VBoxManage snapshot <name> delete <snap_name>`.
#[must_use]
pub fn argv_snapshot_delete(name: &str, snap_name: &str) -> Vec<String> {
    vec![
        "snapshot".to_owned(),
        name.to_owned(),
        "delete".to_owned(),
        snap_name.to_owned(),
    ]
}

/// Builds literal argv for `VBoxManage controlvm <name> acpipowerbutton`.
#[must_use]
pub fn argv_acpipowerbutton(name: &str) -> Vec<String> {
    vec![
        "controlvm".to_owned(),
        name.to_owned(),
        "acpipowerbutton".to_owned(),
    ]
}

/// Builds literal argv for `VBoxManage controlvm <name> poweroff`.
#[must_use]
pub fn argv_poweroff(name: &str) -> Vec<String> {
    vec![
        "controlvm".to_owned(),
        name.to_owned(),
        "poweroff".to_owned(),
    ]
}

/// Builds literal argv for `VBoxManage showvminfo <name> --machinereadable`.
#[must_use]
pub fn argv_showvminfo(name: &str) -> Vec<String> {
    vec![
        "showvminfo".to_owned(),
        name.to_owned(),
        "--machinereadable".to_owned(),
    ]
}

/// Builds literal argv for `VBoxManage export <name> -o <out_path> --ovf20`.
#[must_use]
pub fn argv_export_appliance(name: &str, out_path: &Path) -> Vec<String> {
    vec![
        "export".to_owned(),
        name.to_owned(),
        "-o".to_owned(),
        out_path.to_string_lossy().into_owned(),
        "--ovf20".to_owned(),
    ]
}

/// Builds literal argv for `VBoxManage clonemedium disk <src> <dst> --format <format>`.
#[must_use]
pub fn argv_clone_disk(src: &Path, dst: &Path, format: &str) -> Vec<String> {
    vec![
        "clonemedium".to_owned(),
        "disk".to_owned(),
        src.to_string_lossy().into_owned(),
        dst.to_string_lossy().into_owned(),
        "--format".to_owned(),
        format.to_owned(),
    ]
}

/// Builds literal argv for `VBoxManage unregistervm <name> --delete`.
#[must_use]
pub fn argv_unregister_delete(name: &str) -> Vec<String> {
    vec![
        "unregistervm".to_owned(),
        name.to_owned(),
        "--delete".to_owned(),
    ]
}

/// Builds literal argv batches to create, configure, attach storage/ISOs, and boot a `VirtualBox` VM.
#[must_use]
pub fn build_vbox_setup_commands(
    vm_name: &str,
    cfg: &VirtualboxBuilderConfig,
    basefolder: &Path,
    disk_path: &Path,
    seed_iso: Option<&Path>,
    ssh_host_port: u16,
    guest_ssh_port: u16,
) -> Vec<Vec<String>> {
    let mut cmds = Vec::new();
    cmds.push(argv_create_vm(vm_name, &cfg.guest_os_type, basefolder));
    cmds.push(argv_modify_vm(vm_name, cfg, ssh_host_port, guest_ssh_port));

    if let Some(base) = &cfg.base_disk {
        cmds.push(argv_clone_disk(
            Path::new(base),
            disk_path,
            &cfg.disk_format.extension().to_uppercase(),
        ));
    } else {
        let size_mb = u64::from(cfg.disk_size_gb) * 1024;
        cmds.push(argv_create_disk(disk_path, size_mb, cfg.disk_format));
    }

    cmds.push(argv_add_storage_ctl(vm_name, "SATA", "sata"));
    cmds.push(argv_attach_medium(
        vm_name,
        "SATA",
        0,
        0,
        "hdd",
        &disk_path.to_string_lossy(),
    ));

    if let Some(iso) = &cfg.iso {
        cmds.push(argv_attach_medium(vm_name, "SATA", 1, 0, "dvddrive", iso));
    }
    if let Some(seed) = seed_iso {
        cmds.push(argv_attach_medium(
            vm_name,
            "SATA",
            2,
            0,
            "dvddrive",
            &seed.to_string_lossy(),
        ));
    }

    cmds.push(argv_start_vm(vm_name, cfg.headless));
    cmds
}

/// Builds export argv (`export --ovf20` for OVA/OVF or `clonemedium` for VDI/VMDK).
#[must_use]
pub fn build_vbox_export_command(
    vm_name: &str,
    disk_path: &Path,
    export_path: &Path,
    format: VirtualboxExportFormat,
) -> Vec<String> {
    match format {
        VirtualboxExportFormat::Ova | VirtualboxExportFormat::Ovf => {
            argv_export_appliance(vm_name, export_path)
        }
        VirtualboxExportFormat::Vdi | VirtualboxExportFormat::Vmdk => {
            argv_clone_disk(disk_path, export_path, &format.extension().to_uppercase())
        }
    }
}

/// Polls `VBoxManage showvminfo <vm> --machinereadable` until `VMState == "poweroff"`.
pub async fn wait_for_poweroff<R: VBoxRunner + ?Sized>(
    runner: &R,
    vbox: &str,
    vm_name: &str,
    timeout: Duration,
) -> Result<()> {
    let args = argv_showvminfo(vm_name);
    let deadline = Instant::now() + timeout;
    loop {
        if let Ok(out) = runner.run(vbox, &args).await
            && parse_machinereadable_vmstate(&out).as_deref() == Some("poweroff")
        {
            info!(vm = vm_name, "VirtualBox VM powered off");
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(VirtualboxError::PoweroffTimeout(format!(
                "timed out after {}s waiting for VirtualBox VM `{vm_name}` poweroff",
                timeout.as_secs()
            )));
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}
