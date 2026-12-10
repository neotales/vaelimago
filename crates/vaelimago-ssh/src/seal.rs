//! Mandatory pre-seal guest sanitization over SSH (`neotales-ssh`),
//! plus shared declarative step runner (including `vjs` & `vaelhearth` SFTP execution).

use std::collections::BTreeMap;
use std::fmt::Write as _;

use tracing::{info, warn};
use vaelimago_core::{
    GuestOs, GuestRuntimeSpec, GuestToolKind, ImageConfig, SealConfig, SecretRedactor, SecretStore,
    StepKind, StepSpec, VaultResolver,
};
use zeroize::Zeroizing;

use crate::client::SshCommunicator;
use crate::error::{Result, SshError};
use crate::guest_runtime::{GuestRuntimeManager, UNIX_RT_STAGING_DIR, WINDOWS_RT_STAGING_DIR};
use crate::reboot::reboot_and_wait;

/// Executes a single declarative [`StepSpec`] against a live guest over [`SshCommunicator`].
pub async fn execute_step_over_ssh(
    ssh: &SshCommunicator,
    config: &ImageConfig,
    step: &StepSpec,
    secrets: &mut SecretStore,
    redactor: &SecretRedactor,
    runtime_mgr: &mut GuestRuntimeManager,
    unsafe_no_seal: bool,
) -> Result<()> {
    let resolver = VaultResolver::new();
    let mut resolved_secrets: BTreeMap<String, Zeroizing<String>> = BTreeMap::new();
    for (env_name, uri) in &step.secret_env {
        let val = resolver
            .resolve_value(uri, secrets, redactor)
            .map_err(|e| SshError::Connect(e.to_string()))?;
        resolved_secrets.insert(env_name.clone(), val);
    }

    match &step.kind {
        StepKind::Exec { argv } => {
            let cmd = argv
                .iter()
                .map(|arg| posix_quote(arg))
                .collect::<Vec<_>>()
                .join(" ");
            ssh.exec_checked(&cmd, &step.env, &resolved_secrets).await?;
        }
        StepKind::Shell {
            command,
            interpreter,
        } => {
            let cmd = match (config.os, interpreter.as_deref()) {
                (GuestOs::Windows, None | Some("powershell")) => {
                    format!(
                        "powershell -NoProfile -NonInteractive -Command {}",
                        powershell_quote(command)
                    )
                }
                (_, Some(interp)) => format!("{interp} -c {}", posix_quote(command)),
                (_, None) => format!("/bin/sh -euc {}", posix_quote(command)),
            };
            ssh.exec_checked(&cmd, &step.env, &resolved_secrets).await?;
        }
        StepKind::Upload {
            source,
            destination,
            mode,
        } => {
            ssh.upload_file(source, destination, *mode).await?;
        }
        StepKind::Template {
            source,
            destination,
            vars,
            mode,
        } => {
            let raw = tokio::fs::read_to_string(source).await?;
            let mut rendered = raw;
            for (k, v) in &config.variables {
                rendered = rendered.replace(&format!("{{{{{k}}}}}"), v);
            }
            for (k, v) in vars {
                rendered = rendered.replace(&format!("{{{{{k}}}}}"), v);
            }
            ssh.upload_bytes(destination, rendered.as_bytes(), *mode)
                .await?;
        }
        StepKind::Vjs {
            engine,
            scripts,
            cwd,
        } => {
            let tool = engine.unwrap_or(GuestToolKind::VjsLite);
            runtime_mgr
                .run_vjs_step(
                    ssh,
                    config,
                    tool,
                    scripts,
                    cwd.as_deref(),
                    &step.env,
                    &resolved_secrets,
                    redactor,
                )
                .await?;
        }
        StepKind::Vaelhearth { actions, cwd } => {
            runtime_mgr
                .run_vaelhearth_step(
                    ssh,
                    config,
                    actions,
                    cwd.as_deref(),
                    &step.env,
                    &resolved_secrets,
                    redactor,
                )
                .await?;
        }
        StepKind::Reboot { timeout_secs } => {
            reboot_and_wait(ssh, config.os, *timeout_secs).await?;
        }
        StepKind::Seal => {
            if !unsafe_no_seal && config.seal.enabled {
                run_mandatory_seal(ssh, config.os, &config.seal, &config.guest_runtimes).await?;
            }
        }
    }
    Ok(())
}

/// Runs mandatory pre-seal sanitization inside the guest before image export/templating.
pub async fn run_mandatory_seal(
    ssh: &SshCommunicator,
    os: GuestOs,
    seal: &SealConfig,
    guest_runtimes: &[GuestRuntimeSpec],
) -> Result<()> {
    if !seal.enabled {
        warn!("seal stage disabled in configuration; image will be marked sealed=false");
        return Ok(());
    }

    info!(
        os = os.as_str(),
        "running mandatory guest seal sanitization"
    );
    let script = match os {
        GuestOs::Linux | GuestOs::Freebsd | GuestOs::Openbsd => {
            build_unix_seal_script_with_runtimes(os, seal, guest_runtimes)
        }
        GuestOs::Windows => build_windows_seal_script_with_runtimes(seal, guest_runtimes),
    };

    let cmd = match os {
        GuestOs::Windows => format!(
            "powershell -NoProfile -NonInteractive -Command {}",
            powershell_quote(&script)
        ),
        _ => format!("/bin/sh -eu -c {}", posix_quote(&script)),
    };

    let out = ssh.exec(&cmd, &BTreeMap::new(), &BTreeMap::new()).await?;
    if out.exit_code != 0 && os != GuestOs::Windows {
        return Err(SshError::Seal(format!(
            "guest seal failed with exit {}: {}",
            out.exit_code, out.stdout
        )));
    }
    Ok(())
}

/// Builds the deterministic Unix/Linux pre-seal sanitization shell script (default runtime cleanup).
#[must_use]
pub fn build_unix_seal_script(os: GuestOs, seal: &SealConfig) -> String {
    build_unix_seal_script_with_runtimes(os, seal, &[])
}

/// Builds the deterministic Unix/Linux pre-seal sanitization shell script honoring `guestRuntime.keep`.
#[must_use]
pub fn build_unix_seal_script_with_runtimes(
    os: GuestOs,
    seal: &SealConfig,
    guest_runtimes: &[GuestRuntimeSpec],
) -> String {
    let mut s = String::from("set -eu\n");
    for rt in guest_runtimes {
        let bin = rt.tool.unix_binary_name();
        let staged = rt
            .remote_staging_path
            .clone()
            .unwrap_or_else(|| format!("{UNIX_RT_STAGING_DIR}/{bin}"));
        if rt.keep {
            let dest = rt
                .install_path
                .clone()
                .unwrap_or_else(|| format!("/usr/local/bin/{bin}"));
            let _ = writeln!(
                s,
                "if [ -f {} ]; then install -m 0755 {} {}; fi",
                posix_quote(&staged),
                posix_quote(&staged),
                posix_quote(&dest)
            );
        }
    }
    let _ = writeln!(s, "rm -rf {}", posix_quote(UNIX_RT_STAGING_DIR));

    if seal.purge_ephemeral_ssh {
        s.push_str(
            "rm -f /etc/ssh/sshd_config.d/99-vimg-ephemeral.conf /etc/ssh/vimg_user_ca.pub /etc/ssh/vimg_host_ed25519_key /etc/ssh/vimg_host_ed25519_key.pub /etc/ssh/vimg_host_ed25519_key-cert.pub\n",
        );
        s.push_str("rm -f \"$HOME/.ssh/authorized_keys\" /root/.ssh/authorized_keys\n");
    }
    if seal.remove_ssh_host_keys {
        s.push_str("rm -f /etc/ssh/ssh_host_* /etc/ssh/*_host_* 2>/dev/null || true\n");
    }
    if os == GuestOs::Linux {
        if seal.cloud_init_clean {
            s.push_str("if command -v cloud-init >/dev/null 2>&1; then cloud-init clean --logs --seed || true; fi\n");
        }
        if seal.truncate_machine_id {
            s.push_str("if [ -e /etc/machine-id ]; then : > /etc/machine-id; fi\n");
            s.push_str("rm -f /var/lib/dbus/machine-id\n");
        }
    }
    s.push_str("rm -f \"$HOME/.bash_history\" \"$HOME/.ash_history\" /root/.bash_history\n");
    for extra in &seal.extra_cleanup_paths {
        let _ = writeln!(s, "rm -rf {}", posix_quote(extra));
    }
    if seal.trim_disk && os == GuestOs::Linux {
        s.push_str("if command -v fstrim >/dev/null 2>&1; then fstrim -a || true; fi\n");
    }
    s.push_str("sync\n");
    s
}

/// Builds the deterministic Windows pre-seal PowerShell script (default runtime cleanup).
#[must_use]
pub fn build_windows_seal_script(seal: &SealConfig) -> String {
    build_windows_seal_script_with_runtimes(seal, &[])
}

/// Builds the deterministic Windows pre-seal PowerShell script honoring `guestRuntime.keep`.
#[must_use]
pub fn build_windows_seal_script_with_runtimes(
    seal: &SealConfig,
    guest_runtimes: &[GuestRuntimeSpec],
) -> String {
    let mut s = String::from("$ErrorActionPreference = 'Stop'\n");
    for rt in guest_runtimes {
        let bin = rt.tool.windows_binary_name();
        let staged = rt
            .remote_staging_path
            .clone()
            .unwrap_or_else(|| format!("{WINDOWS_RT_STAGING_DIR}\\{bin}"));
        if rt.keep {
            let dest = rt
                .install_path
                .clone()
                .unwrap_or_else(|| format!(r"C:\Program Files\Vael\{bin}"));
            let _ = writeln!(
                s,
                "if (Test-Path {staged}) {{ New-Item -ItemType Directory -Force -Path (Split-Path -Parent {dest}) | Out-Null; Copy-Item -Force {staged} {dest} }}",
                staged = powershell_quote(&staged),
                dest = powershell_quote(&dest),
            );
        }
    }
    let _ = writeln!(
        s,
        "Remove-Item -Recurse -Force -ErrorAction SilentlyContinue {}",
        powershell_quote(WINDOWS_RT_STAGING_DIR)
    );

    if seal.purge_ephemeral_ssh {
        s.push_str(
            "Remove-Item -Force -ErrorAction SilentlyContinue 'C:\\ProgramData\\ssh\\administrators_authorized_keys','C:\\ProgramData\\ssh\\vimg_user_ca.pub','C:\\ProgramData\\ssh\\vimg_host_ed25519_key','C:\\ProgramData\\ssh\\vimg_host_ed25519_key-cert.pub'\n",
        );
        s.push_str(
            "Set-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon' -Name AutoAdminLogon -Value '0' -ErrorAction SilentlyContinue\n",
        );
        s.push_str(
            "Remove-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon' -Name DefaultPassword -ErrorAction SilentlyContinue\n",
        );
    }
    if seal.remove_ssh_host_keys {
        s.push_str(
            "Remove-Item -Force -ErrorAction SilentlyContinue 'C:\\ProgramData\\ssh\\ssh_host_*'\n",
        );
    }
    if seal.purge_windows_panther {
        s.push_str(
            "Remove-Item -Recurse -Force -ErrorAction SilentlyContinue 'C:\\Windows\\Panther\\unattend.xml','C:\\Windows\\Panther\\Unattend','C:\\Windows\\System32\\Sysprep\\unattend.xml'\n",
        );
    }
    s.push_str(
        "Remove-Item -Force -ErrorAction SilentlyContinue \"$env:APPDATA\\Microsoft\\Windows\\PowerShell\\PSReadLine\\ConsoleHost_history.txt\"\n",
    );
    for extra in &seal.extra_cleanup_paths {
        let _ = writeln!(
            s,
            "Remove-Item -Recurse -Force -ErrorAction SilentlyContinue {}",
            powershell_quote(extra)
        );
    }
    if seal.trim_disk {
        s.push_str("Optimize-Volume -DriveLetter C -ReTrim -ErrorAction SilentlyContinue\n");
    }
    if seal.windows_sysprep {
        s.push_str(
            "if (Test-Path 'C:\\ProgramData\\vimg\\sysprep-unattend.xml') { & C:\\Windows\\System32\\Sysprep\\sysprep.exe /generalize /oobe /shutdown /quiet /unattend:C:\\ProgramData\\vimg\\sysprep-unattend.xml } else { & C:\\Windows\\System32\\Sysprep\\sysprep.exe /generalize /oobe /shutdown /quiet }\n",
        );
    }
    s
}

fn posix_quote(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('\'');
    for ch in value.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

fn powershell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "''"))
}
