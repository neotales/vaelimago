//! Mandatory pre-seal guest sanitization over SSH (`neotales-ssh`),
//! plus shared declarative step runner (including `vjs` & `vaelhearth` SFTP execution).

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::Path;

use tracing::{info, warn};
use vaelimago_core::{
    GuestOs, GuestRuntimeSpec, GuestToolKind, ImageConfig, ScriptInterpreter, SealConfig,
    SecretRedactor, SecretStore, StepKind, StepSpec, VaultResolver,
};
use zeroize::Zeroizing;

use crate::client::SshCommunicator;
use crate::error::{Result, SshError};
use crate::guest_runtime::{GuestRuntimeManager, UNIX_RT_STAGING_DIR, WINDOWS_RT_STAGING_DIR};
use crate::reboot::reboot_and_wait;

/// Default Unix staging directory for `StepKind::Script` files (removed during sealing).
pub const UNIX_SCRIPTS_STAGING_DIR: &str = "/tmp/.vimg-scripts";
/// Default Windows staging directory for `StepKind::Script` files (removed during sealing).
pub const WINDOWS_SCRIPTS_STAGING_DIR: &str = r"C:\ProgramData\vimg\scripts";

/// Executes a single declarative [`StepSpec`] against a live guest over [`SshCommunicator`].
#[allow(clippy::too_many_arguments)]
pub async fn execute_step_over_ssh(
    ssh: &SshCommunicator,
    config: &ImageConfig,
    step: &StepSpec,
    secrets: &mut SecretStore,
    redactor: &SecretRedactor,
    resolver: &VaultResolver,
    runtime_mgr: &mut GuestRuntimeManager,
    unsafe_no_seal: bool,
) -> Result<()> {
    let mut resolved_secrets: BTreeMap<String, Zeroizing<String>> = BTreeMap::new();
    for (env_name, uri) in &step.secret_env {
        let val = resolver
            .resolve_value(uri, secrets, redactor)
            .map_err(|e| SshError::Connect(e.to_string()))?;
        resolved_secrets.insert(env_name.clone(), val);
    }

    match &step.kind {
        StepKind::Exec { argv } => {
            let cmd = build_exec_command(config.os, argv);
            ssh.exec_checked(&cmd, &step.env, &resolved_secrets).await?;
        }
        StepKind::Shell {
            command,
            interpreter,
        } => {
            let cmd = build_shell_command(config.os, command, interpreter.as_deref());
            let out = ssh.exec_checked(&cmd, &step.env, &resolved_secrets).await?;
            let _ = redactor.redact(&out.stdout);
        }
        StepKind::Script {
            interpreter,
            path,
            inline,
            args,
            cwd,
        } => {
            let bytes = match (path.as_deref(), inline.as_deref()) {
                (Some(local_path), None) => tokio::fs::read(local_path).await?,
                (None, Some(code)) => code.as_bytes().to_vec(),
                (Some(_), Some(_)) => {
                    return Err(SshError::Connect(format!(
                        "step `{}` script cannot specify both `path` and `inline`",
                        step.id
                    )));
                }
                (None, None) => {
                    return Err(SshError::Connect(format!(
                        "step `{}` script must specify either `path` or `inline`",
                        step.id
                    )));
                }
            };
            let staged_path = staged_script_path(config.os, &step.id, interpreter, path.as_deref());
            let mode = match config.os {
                GuestOs::Windows => None,
                _ => Some(0o700),
            };
            ssh.upload_bytes(&staged_path, &bytes, mode).await?;
            let cmd = build_script_file_command(
                config.os,
                interpreter,
                &staged_path,
                args,
                cwd.as_deref(),
            );
            let out = ssh.exec_checked(&cmd, &step.env, &resolved_secrets).await?;
            let _ = redactor.redact(&out.stdout);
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
    s.push_str(
        "SUDO=\"\"\nif [ \"$(id -u)\" -ne 0 ] && command -v sudo >/dev/null 2>&1; then SUDO=\"sudo -n\"; fi\n",
    );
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
                "if [ -f {} ]; then $SUDO install -m 0755 {} {}; fi",
                posix_quote(&staged),
                posix_quote(&staged),
                posix_quote(&dest)
            );
        } else if let Some(custom) = &rt.remote_staging_path {
            let _ = writeln!(s, "$SUDO rm -f {}", posix_quote(custom));
        }
    }
    let _ = writeln!(s, "rm -rf {}", posix_quote(UNIX_RT_STAGING_DIR));
    let _ = writeln!(s, "rm -rf {}", posix_quote(UNIX_SCRIPTS_STAGING_DIR));

    if seal.purge_ephemeral_ssh {
        s.push_str(
            "$SUDO rm -f /etc/ssh/sshd_config.d/99-vimg-ephemeral.conf /etc/ssh/vimg_user_ca.pub /etc/ssh/vimg_host_ed25519_key /etc/ssh/vimg_host_ed25519_key.pub /etc/ssh/vimg_host_ed25519_key-cert.pub\n",
        );
        s.push_str("rm -f \"$HOME/.ssh/authorized_keys\"\n");
        s.push_str("$SUDO rm -f /root/.ssh/authorized_keys\n");
    }
    if seal.remove_ssh_host_keys {
        s.push_str("$SUDO rm -f /etc/ssh/ssh_host_* /etc/ssh/*_host_* 2>/dev/null || true\n");
    }
    if os == GuestOs::Linux {
        if seal.cloud_init_clean {
            s.push_str("if command -v cloud-init >/dev/null 2>&1; then $SUDO cloud-init clean --logs --seed || true; fi\n");
        }
        if seal.truncate_machine_id {
            s.push_str("if [ -e /etc/machine-id ]; then $SUDO sh -c ': > /etc/machine-id'; fi\n");
            s.push_str("$SUDO rm -f /var/lib/dbus/machine-id\n");
        }
    }
    s.push_str("rm -f \"$HOME/.bash_history\" \"$HOME/.ash_history\"\n");
    s.push_str("$SUDO rm -f /root/.bash_history\n");
    for extra in &seal.extra_cleanup_paths {
        let _ = writeln!(s, "$SUDO rm -rf {}", posix_quote(extra));
    }
    if seal.trim_disk && os == GuestOs::Linux {
        s.push_str("if command -v fstrim >/dev/null 2>&1; then $SUDO fstrim -a || true; fi\n");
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
        } else if let Some(custom) = &rt.remote_staging_path {
            let _ = writeln!(
                s,
                "Remove-Item -Force -ErrorAction SilentlyContinue {}",
                powershell_quote(custom)
            );
        }
    }
    let _ = writeln!(
        s,
        "Remove-Item -Recurse -Force -ErrorAction SilentlyContinue {}",
        powershell_quote(WINDOWS_RT_STAGING_DIR)
    );
    let _ = writeln!(
        s,
        "Remove-Item -Recurse -Force -ErrorAction SilentlyContinue {}",
        powershell_quote(WINDOWS_SCRIPTS_STAGING_DIR)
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

/// Builds the guest command string for [`StepKind::Exec`] across Unix and Windows.
#[must_use]
pub fn build_exec_command(os: GuestOs, argv: &[String]) -> String {
    match os {
        GuestOs::Windows => {
            let mut parts = argv.iter().map(|arg| powershell_quote(arg));
            let Some(exe) = parts.next() else {
                return String::new();
            };
            let rest: Vec<String> = parts.collect();
            if rest.is_empty() {
                format!("& {exe}")
            } else {
                format!("& {exe} {}", rest.join(" "))
            }
        }
        GuestOs::Linux | GuestOs::Freebsd | GuestOs::Openbsd => argv
            .iter()
            .map(|arg| posix_quote(arg))
            .collect::<Vec<_>>()
            .join(" "),
    }
}

/// Builds the guest shell command string for [`StepKind::Shell`] across Unix and Windows.
#[must_use]
pub fn build_shell_command(os: GuestOs, command: &str, interpreter: Option<&str>) -> String {
    let interp = interpreter.map(str::trim).filter(|s| !s.is_empty());
    let Some(interp) = interp else {
        return if os == GuestOs::Windows {
            format!(
                "powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command {}",
                powershell_quote(command)
            )
        } else {
            format!("/bin/sh -euc {}", posix_quote(command))
        };
    };

    match interp.to_ascii_lowercase().as_str() {
        "pwsh" | "pwsh.exe" => format!(
            "pwsh -NoProfile -NonInteractive -Command {}",
            powershell_quote(command)
        ),
        "powershell" | "powershell.exe" => format!(
            "powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command {}",
            powershell_quote(command)
        ),
        "bash" | "/bin/bash" | "/usr/bin/bash" => {
            format!("{interp} -euo pipefail -c {}", posix_quote(command))
        }
        "sh" | "/bin/sh" => format!("/bin/sh -euc {}", posix_quote(command)),
        "python" => {
            if os == GuestOs::Windows {
                let q = powershell_quote(command);
                let ps = format!(
                    "if (Get-Command python -ErrorAction SilentlyContinue) {{ & python -c {q}; exit $LASTEXITCODE }} \
                     elseif (Get-Command py -ErrorAction SilentlyContinue) {{ & py -3 -c {q}; exit $LASTEXITCODE }} \
                     else {{ [Console]::Error.WriteLine('python/python3 is not installed on guest'); exit 127 }}"
                );
                format!(
                    "powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command {}",
                    powershell_quote(&ps)
                )
            } else {
                let q = posix_quote(command);
                let probe = format!(
                    "if command -v python3 >/dev/null 2>&1; then exec python3 -c {q}; \
                     elif command -v python >/dev/null 2>&1; then exec python -c {q}; \
                     else echo 'python/python3 is not installed on guest' >&2; exit 127; fi"
                );
                format!("/bin/sh -eu -c {}", posix_quote(&probe))
            }
        }
        "cmd" | "cmd.exe" => format!("cmd.exe /C {}", windows_double_quote(command)),
        _ => {
            if os == GuestOs::Windows {
                format!("{interp} -c {}", windows_double_quote(command))
            } else {
                format!("{interp} -c {}", posix_quote(command))
            }
        }
    }
}

/// Builds the guest execution command string for a staged script file ([`StepKind::Script`]).
#[must_use]
pub fn build_script_file_command(
    os: GuestOs,
    interpreter: &ScriptInterpreter,
    staged_path: &str,
    args: &[String],
    cwd: Option<&str>,
) -> String {
    if os == GuestOs::Windows {
        if let ScriptInterpreter::Python = interpreter {
            let ps_args = join_powershell_args(staged_path, args);
            let mut body = String::new();
            if let Some(dir) = cwd {
                let _ = write!(body, "Set-Location {}; ", powershell_quote(dir));
            }
            let _ = write!(
                body,
                "if (Get-Command python -ErrorAction SilentlyContinue) {{ & python {ps_args}; exit $LASTEXITCODE }} \
                 elseif (Get-Command py -ErrorAction SilentlyContinue) {{ & py -3 {ps_args}; exit $LASTEXITCODE }} \
                 else {{ [Console]::Error.WriteLine('python/python3 is not installed on guest'); exit 127 }}"
            );
            return format!(
                "powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command {}",
                powershell_quote(&body)
            );
        }

        if let Some(dir) = cwd {
            let ps_args = join_powershell_args(staged_path, args);
            let call = match interpreter {
                ScriptInterpreter::Sh => format!("& '/bin/sh' -eu {ps_args}"),
                ScriptInterpreter::Bash => format!("& bash -euo pipefail {ps_args}"),
                ScriptInterpreter::Pwsh => {
                    format!("& pwsh -NoProfile -NonInteractive -File {ps_args}")
                }
                ScriptInterpreter::Powershell => format!(
                    "& powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -File {ps_args}"
                ),
                ScriptInterpreter::Python3 => format!("& python3 {ps_args}"),
                ScriptInterpreter::Cmd => format!("& cmd.exe /C {ps_args}"),
                ScriptInterpreter::Custom(bin) => format!("& {} {ps_args}", powershell_quote(bin)),
                ScriptInterpreter::Python => unreachable!(),
            };
            let body = format!(
                "Set-Location {}; {call}; exit $LASTEXITCODE",
                powershell_quote(dir)
            );
            return format!(
                "powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command {}",
                powershell_quote(&body)
            );
        }

        let win_args = join_windows_double_args(staged_path, args);
        return match interpreter {
            ScriptInterpreter::Sh => format!("/bin/sh -eu {win_args}"),
            ScriptInterpreter::Bash => format!("bash -euo pipefail {win_args}"),
            ScriptInterpreter::Pwsh => format!("pwsh -NoProfile -NonInteractive -File {win_args}"),
            ScriptInterpreter::Powershell => format!(
                "powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -File {win_args}"
            ),
            ScriptInterpreter::Python3 => format!("python3 {win_args}"),
            ScriptInterpreter::Cmd => format!("cmd.exe /C {win_args}"),
            ScriptInterpreter::Custom(bin) => format!("{bin} {win_args}"),
            ScriptInterpreter::Python => unreachable!(),
        };
    }

    let posix_args = join_posix_args(staged_path, args);
    if let ScriptInterpreter::Python = interpreter {
        let mut body = String::new();
        if let Some(dir) = cwd {
            let _ = write!(body, "cd {} && ", posix_quote(dir));
        }
        let _ = write!(
            body,
            "if command -v python3 >/dev/null 2>&1; then exec python3 {posix_args}; \
             elif command -v python >/dev/null 2>&1; then exec python {posix_args}; \
             else echo 'python/python3 is not installed on guest' >&2; exit 127; fi"
        );
        return format!("/bin/sh -eu -c {}", posix_quote(&body));
    }

    let run = match interpreter {
        ScriptInterpreter::Sh => format!("/bin/sh -eu {posix_args}"),
        ScriptInterpreter::Bash => format!("bash -euo pipefail {posix_args}"),
        ScriptInterpreter::Pwsh => {
            format!("pwsh -NoProfile -NonInteractive -File {posix_args}")
        }
        ScriptInterpreter::Powershell => format!(
            "powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -File {posix_args}"
        ),
        ScriptInterpreter::Python3 => format!("python3 {posix_args}"),
        ScriptInterpreter::Cmd => format!("cmd.exe /C {posix_args}"),
        ScriptInterpreter::Custom(bin) => format!("{bin} {posix_args}"),
        ScriptInterpreter::Python => unreachable!(),
    };

    match cwd {
        Some(dir) => {
            let inner = format!("cd {} && exec {run}", posix_quote(dir));
            format!("/bin/sh -eu -c {}", posix_quote(&inner))
        }
        None => run,
    }
}

/// Computes the deterministic remote staging path and extension for a [`StepKind::Script`] file.
#[must_use]
pub fn staged_script_path(
    os: GuestOs,
    step_id: &str,
    interpreter: &ScriptInterpreter,
    source_path: Option<&Path>,
) -> String {
    let safe_id: String = step_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let ext = script_extension(interpreter, source_path);
    match os {
        GuestOs::Windows => format!("{WINDOWS_SCRIPTS_STAGING_DIR}\\{safe_id}.{ext}"),
        _ => format!("{UNIX_SCRIPTS_STAGING_DIR}/{safe_id}.{ext}"),
    }
}

fn script_extension<'a>(interpreter: &ScriptInterpreter, source_path: Option<&'a Path>) -> &'a str {
    match interpreter {
        ScriptInterpreter::Sh | ScriptInterpreter::Bash => "sh",
        ScriptInterpreter::Pwsh | ScriptInterpreter::Powershell => "ps1",
        ScriptInterpreter::Python | ScriptInterpreter::Python3 => "py",
        ScriptInterpreter::Cmd => "cmd",
        ScriptInterpreter::Custom(_) => source_path
            .and_then(|p| p.extension())
            .and_then(|e| e.to_str())
            .filter(|e| !e.is_empty() && e.chars().all(|c| c.is_ascii_alphanumeric()))
            .unwrap_or("sh"),
    }
}

fn join_posix_args(staged_path: &str, args: &[String]) -> String {
    let mut parts = Vec::with_capacity(1 + args.len());
    parts.push(posix_quote(staged_path));
    for arg in args {
        parts.push(posix_quote(arg));
    }
    parts.join(" ")
}

fn join_powershell_args(staged_path: &str, args: &[String]) -> String {
    let mut parts = Vec::with_capacity(1 + args.len());
    parts.push(powershell_quote(staged_path));
    for arg in args {
        parts.push(powershell_quote(arg));
    }
    parts.join(" ")
}

fn join_windows_double_args(staged_path: &str, args: &[String]) -> String {
    let mut parts = Vec::with_capacity(1 + args.len());
    parts.push(windows_double_quote(staged_path));
    for arg in args {
        parts.push(windows_double_quote(arg));
    }
    parts.join(" ")
}

fn windows_double_quote(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    let mut backslashes = 0_usize;
    for ch in value.chars() {
        if ch == '\\' {
            backslashes += 1;
            out.push('\\');
        } else if ch == '"' {
            for _ in 0..backslashes {
                out.push('\\');
            }
            backslashes = 0;
            out.push_str("\\\"");
        } else {
            backslashes = 0;
            out.push(ch);
        }
    }
    for _ in 0..backslashes {
        out.push('\\');
    }
    out.push('"');
    out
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
