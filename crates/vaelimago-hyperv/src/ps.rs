//! Cross-platform-compiling PowerShell/Hyper-V Gen 2 command builder and runner
//! (`neotales-exec`, `-EncodedCommand` UTF-16LE, KVP IP JSON parsing, `.avhdx` checkpoints).

use std::fmt::Write as _;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use neotales_exec::{Command, which};
use serde_json::Value;
use tracing::{debug, info};
use vaelimago_core::HypervBuilderConfig;

use crate::error::{HypervError, Result};

/// Trait abstracting PowerShell execution for Hyper-V cmdlets (enables mock testing on Linux/macOS/Windows).
#[async_trait]
pub trait PowerShellRunner: Send + Sync {
    /// Executes a PowerShell script string and returns its stdout.
    async fn run_script(&self, binary: &str, script: &str) -> Result<String>;
}

#[async_trait]
impl<T: PowerShellRunner + ?Sized> PowerShellRunner for Arc<T> {
    async fn run_script(&self, binary: &str, script: &str) -> Result<String> {
        (**self).run_script(binary, script).await
    }
}

/// Default host PowerShell runner invoking `powershell.exe` / `pwsh` with `-EncodedCommand`.
#[derive(Debug, Default, Clone, Copy)]
pub struct HostPowerShellRunner;

#[async_trait]
impl PowerShellRunner for HostPowerShellRunner {
    async fn run_script(&self, binary: &str, script: &str) -> Result<String> {
        let encoded = encode_powershell_command(script);
        let bin = binary.to_owned();

        debug!(binary, "invoking Hyper-V PowerShell command");
        let out = tokio::task::spawn_blocking(move || {
            let args = [
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-EncodedCommand",
                &encoded,
            ];
            Command::new(&bin)
                .args(args)
                .output()
                .map_err(|e| HypervError::Exec(format!("failed spawning `{bin}`: {e}")))
        })
        .await
        .map_err(|e| HypervError::Exec(format!("PowerShell worker panicked: {e}")))??;

        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            return Err(HypervError::CommandFailed {
                binary: binary.to_owned(),
                exit_code: out.status.code(),
                output: format!("{stderr} {stdout}").trim().to_owned(),
            });
        }
        Ok(stdout)
    }
}

/// Encodes a PowerShell script into UTF-16LE base64 for `-EncodedCommand`.
#[must_use]
pub fn encode_powershell_command(script: &str) -> String {
    let utf16_bytes: Vec<u8> = script.encode_utf16().flat_map(u16::to_le_bytes).collect();
    BASE64_STD.encode(utf16_bytes)
}

/// Resolves the PowerShell executable (`powershell.exe` on Windows or `pwsh`).
#[must_use]
pub fn resolve_powershell_binary(cfg: &HypervBuilderConfig) -> String {
    if let Some(bin) = &cfg.powershell_binary {
        return bin.clone();
    }
    if cfg!(windows) {
        "powershell.exe".to_owned()
    } else if which("pwsh").is_some() {
        "pwsh".to_owned()
    } else {
        "powershell.exe".to_owned()
    }
}

/// Escapes a string literal safely for single-quoted PowerShell strings.
#[must_use]
pub fn ps_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "''"))
}

/// Builds the PowerShell script that provisions a Gen 1/Gen 2 Hyper-V VM,
/// creates/clones its `.vhdx`, configures memory/CPU/Secure Boot/vTPM,
/// attaches OS ISO + `VIMG_SEED`, and enables KVP & Shutdown integration services.
#[must_use]
pub fn script_create_vm(
    vm_name: &str,
    cfg: &HypervBuilderConfig,
    vhdx_path: &Path,
    seed_iso: Option<&Path>,
) -> String {
    let mut s = String::from("$ErrorActionPreference = 'Stop'\n");
    let vm_q = ps_quote(vm_name);
    let vhdx_q = ps_quote(&vhdx_path.to_string_lossy());
    let switch_q = ps_quote(&cfg.switch_name);
    let mem_bytes = u64::from(cfg.memory_mb) * 1024 * 1024;
    let disk_bytes = u64::from(cfg.disk_size_gb) * 1024 * 1024 * 1024;

    if let Some(base) = &cfg.base_vhdx {
        let base_q = ps_quote(base);
        let _ = writeln!(s, "Copy-Item -Force {base_q} {vhdx_q}");
    } else {
        let _ = writeln!(
            s,
            "New-VHD -Path {vhdx_q} -SizeBytes {disk_bytes} -Dynamic | Out-Null"
        );
    }

    let _ = writeln!(
        s,
        "New-VM -Name {vm_q} -Generation {} -MemoryStartupBytes {mem_bytes} -VHDPath {vhdx_q} -SwitchName {switch_q} | Out-Null",
        cfg.generation
    );
    let _ = writeln!(s, "Set-VMProcessor -VMName {vm_q} -Count {}", cfg.cpus);
    let _ = writeln!(
        s,
        "Set-VMMemory -VMName {vm_q} -DynamicMemoryEnabled $false -StartupBytes {mem_bytes}"
    );

    if cfg.generation == 2 {
        if cfg.secure_boot {
            let tpl_q = ps_quote(&cfg.secure_boot_template);
            let _ = writeln!(
                s,
                "Set-VMFirmware -VMName {vm_q} -EnableSecureBoot On -SecureBootTemplate {tpl_q}"
            );
        } else {
            let _ = writeln!(s, "Set-VMFirmware -VMName {vm_q} -EnableSecureBoot Off");
        }
        if cfg.enable_tpm {
            let _ = writeln!(
                s,
                "Set-VMKeyProtector -VMName {vm_q} -NewLocalKeyProtector; Enable-VMTPM -VMName {vm_q}"
            );
        }
    }

    if let Some(iso) = &cfg.iso {
        let iso_q = ps_quote(iso);
        let _ = writeln!(
            s,
            "$dvdOs = Add-VMDvdDrive -VMName {vm_q} -Path {iso_q} -Passthru"
        );
        if cfg.generation == 2 {
            let _ = writeln!(s, "Set-VMFirmware -VMName {vm_q} -FirstBootDevice $dvdOs");
        }
    }
    if let Some(seed) = seed_iso {
        let seed_q = ps_quote(&seed.to_string_lossy());
        let _ = writeln!(s, "Add-VMDvdDrive -VMName {vm_q} -Path {seed_q} | Out-Null");
    }

    let _ = writeln!(
        s,
        "Enable-VMIntegrationService -VMName {vm_q} -Name 'Key-Value Pair Exchange' -ErrorAction SilentlyContinue"
    );
    let _ = writeln!(
        s,
        "Enable-VMIntegrationService -VMName {vm_q} -Name 'Shutdown' -ErrorAction SilentlyContinue"
    );
    s
}

/// Builds the PowerShell script starting the Hyper-V VM (`Start-VM`).
#[must_use]
pub fn script_start_vm(vm_name: &str) -> String {
    format!(
        "$ErrorActionPreference = 'Stop'\nStart-VM -Name {}\n",
        ps_quote(vm_name)
    )
}

/// Builds PowerShell query script returning Hyper-V network adapter IP addresses as JSON.
#[must_use]
pub fn script_get_vm_ipv4(vm_name: &str) -> String {
    let vm_q = ps_quote(vm_name);
    format!(
        "$ErrorActionPreference = 'Stop'\nGet-VMNetworkAdapter -VMName {vm_q} | Select-Object Name,IPAddresses | ConvertTo-Json -Compress\n"
    )
}

/// Extracts the first non-loopback, non-link-local IPv4 address from `Get-VMNetworkAdapter` JSON.
///
/// Accepts a single JSON string, a JSON array of IP strings, a single adapter object
/// (`{"IPAddresses": [...]}`), or an array of adapter objects (`[{"IPAddresses": [...]}]`).
#[must_use]
pub fn parse_kvp_ipv4_json(json: &str) -> Option<String> {
    let trimmed = json.trim();
    if trimmed.is_empty() {
        return None;
    }
    let val: Value = serde_json::from_str(trimmed).ok()?;
    let mut candidates = Vec::new();
    collect_ip_strings(&val, &mut candidates);

    for ip in candidates {
        if ip.contains('.')
            && !ip.starts_with("127.")
            && !ip.starts_with("169.254.")
            && ip.parse::<std::net::Ipv4Addr>().is_ok()
        {
            return Some(ip.to_owned());
        }
    }
    None
}

fn collect_ip_strings<'a>(val: &'a Value, out: &mut Vec<&'a str>) {
    match val {
        Value::String(s) => out.push(s.as_str()),
        Value::Array(arr) => {
            for item in arr {
                collect_ip_strings(item, out);
            }
        }
        Value::Object(map) => {
            if let Some(ips) = map.get("IPAddresses") {
                collect_ip_strings(ips, out);
            }
        }
        _ => {}
    }
}

/// Polls Hyper-V KVP IP reporting until an IPv4 address appears.
pub async fn poll_hyperv_ipv4<R: PowerShellRunner + ?Sized>(
    runner: &R,
    ps_bin: &str,
    vm_name: &str,
    timeout: Duration,
) -> Result<String> {
    let script = script_get_vm_ipv4(vm_name);
    let deadline = Instant::now() + timeout;
    loop {
        if let Ok(out) = runner.run_script(ps_bin, &script).await
            && let Some(ip) = parse_kvp_ipv4_json(&out)
        {
            info!(vm = vm_name, ip = %ip, "discovered Hyper-V guest IP via KVP");
            return Ok(ip);
        }
        if Instant::now() >= deadline {
            return Err(HypervError::IpTimeout(format!(
                "timed out after {}s waiting for Hyper-V KVP IPv4 on `{vm_name}` \
                 (ensure the guest OS has Hyper-V KVP/LIS integration services running and DHCP is active)",
                timeout.as_secs()
            )));
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

/// Builds script creating a `.avhdx` checkpoint (`Checkpoint-VM`).
#[must_use]
pub fn script_checkpoint_vm(vm_name: &str, snap_name: &str) -> String {
    format!(
        "$ErrorActionPreference = 'Stop'\nCheckpoint-VM -Name {} -SnapshotName {}\n",
        ps_quote(vm_name),
        ps_quote(snap_name)
    )
}

/// Builds script restoring a named `.avhdx` checkpoint (`Restore-VMSnapshot -Confirm:$false`).
#[must_use]
pub fn script_restore_checkpoint(vm_name: &str, snap_name: &str) -> String {
    format!(
        "$ErrorActionPreference = 'Stop'\nRestore-VMSnapshot -VMName {} -Name {} -Confirm:$false\n",
        ps_quote(vm_name),
        ps_quote(snap_name)
    )
}

/// Builds script stopping a Hyper-V VM gracefully or forcefully (`Stop-VM`).
#[must_use]
pub fn script_stop_vm(vm_name: &str, force: bool) -> String {
    let vm_q = ps_quote(vm_name);
    if force {
        format!("$ErrorActionPreference = 'Stop'\nStop-VM -Name {vm_q} -TurnOff -Force\n")
    } else {
        format!("$ErrorActionPreference = 'Stop'\nStop-VM -Name {vm_q} -Confirm:$false\n")
    }
}

/// Builds script cleanly removing DVD drives, merging `.avhdx` checkpoints, optimizing,
/// and exporting a dynamic `.vhdx` image.
#[must_use]
pub fn script_export_vhdx(vm_name: &str, src_vhdx: &Path, dst_vhdx: &Path) -> String {
    let vm_q = ps_quote(vm_name);
    let src_q = ps_quote(&src_vhdx.to_string_lossy());
    let dst_q = ps_quote(&dst_vhdx.to_string_lossy());
    format!(
        "$ErrorActionPreference = 'Stop'\n\
         Get-VMDvdDrive -VMName {vm_q} -ErrorAction SilentlyContinue | Remove-VMDvdDrive\n\
         Get-VMSnapshot -VMName {vm_q} -ErrorAction SilentlyContinue | Remove-VMSnapshot -IncludeAllChildSnapshots -Confirm:$false\n\
         Optimize-VHD -Path {src_q} -Mode Full -ErrorAction SilentlyContinue\n\
         Convert-VHD -Path {src_q} -DestinationPath {dst_q} -VHDType Dynamic\n"
    )
}

/// Builds cleanup script forcefully stopping and removing the temporary Hyper-V VM.
#[must_use]
pub fn script_remove_vm(vm_name: &str) -> String {
    let vm_q = ps_quote(vm_name);
    format!(
        "$vm = Get-VM -Name {vm_q} -ErrorAction SilentlyContinue\n\
         if ($vm) {{\n\
           Stop-VM -Name {vm_q} -TurnOff -Force -ErrorAction SilentlyContinue\n\
           Remove-VM -Name {vm_q} -Force -ErrorAction SilentlyContinue\n\
         }}\n"
    )
}
