//! SFTP push and ordered remote execution for `vjs`, `vjs-lite`, and `vaelhearth` (`vh`).

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use sha2::{Digest, Sha256};
use tracing::info;
use vaelimago_core::{
    GuestArch, GuestOs, GuestRuntimeSpec, GuestScriptEntry, GuestToolKind, ImageConfig,
    SecretRedactor, VaelhearthAction,
};
use zeroize::Zeroizing;

use crate::client::SshCommunicator;
use crate::error::{Result, SshError};

/// Default Unix staging directory removed during sealing.
pub const UNIX_RT_STAGING_DIR: &str = "/tmp/.vimg-rt";
/// Default Windows staging directory removed during sealing.
pub const WINDOWS_RT_STAGING_DIR: &str = r"C:\ProgramData\vimg\rt";

/// Tracks pushed guest binaries (`vjs-lite`, `vjs`, `vh`) so each tool is
/// verified and uploaded via SFTP once per build session, then invoked in order.
#[derive(Debug, Default)]
pub struct GuestRuntimeManager {
    pushed: BTreeSet<GuestToolKind>,
    script_seq: u64,
}

impl GuestRuntimeManager {
    /// Creates an empty [`GuestRuntimeManager`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the remote guest executable path where `tool` is staged.
    #[must_use]
    pub fn remote_binary_path(config: &ImageConfig, tool: GuestToolKind) -> String {
        if let Some(spec) = config.guest_runtimes.iter().find(|r| r.tool == tool)
            && let Some(custom) = &spec.remote_staging_path
        {
            return custom.clone();
        }
        match config.os {
            GuestOs::Windows => {
                format!("{WINDOWS_RT_STAGING_DIR}\\{}", tool.windows_binary_name())
            }
            _ => format!("{UNIX_RT_STAGING_DIR}/{}", tool.unix_binary_name()),
        }
    }

    /// Resolves and verifies the local binary for `tool`, then uploads it over SFTP
    /// to the guest if not already pushed in this session.
    pub async fn ensure_pushed(
        &mut self,
        ssh: &SshCommunicator,
        config: &ImageConfig,
        tool: GuestToolKind,
    ) -> Result<String> {
        let remote_bin = Self::remote_binary_path(config, tool);
        if self.pushed.contains(&tool) {
            return Ok(remote_bin);
        }

        let spec = config
            .guest_runtimes
            .iter()
            .find(|r| r.tool == tool)
            .cloned()
            .unwrap_or(GuestRuntimeSpec {
                tool,
                ..GuestRuntimeSpec::default()
            });

        let local_path = resolve_local_tool_binary(&spec, config.os, config.arch)?;
        let bytes = tokio::fs::read(&local_path).await?;
        if let Some(expected) = &spec.sha256 {
            let actual = hex::encode(Sha256::digest(&bytes));
            if !actual.eq_ignore_ascii_case(expected) {
                return Err(SshError::Sftp(format!(
                    "SHA-256 mismatch for guest tool `{}` ({}): expected {expected}, got {actual}",
                    local_path.display(),
                    tool.unix_binary_name()
                )));
            }
        }

        info!(
            tool = tool.unix_binary_name(),
            local = %local_path.display(),
            remote = %remote_bin,
            bytes = bytes.len(),
            "pushing guest tool binary via SFTP"
        );
        ssh.upload_bytes(&remote_bin, &bytes, Some(0o755)).await?;
        self.pushed.insert(tool);
        Ok(remote_bin)
    }

    /// Executes an ordered `vjs` / `vjs-lite` script list inside the guest over SSH.
    #[allow(clippy::too_many_arguments)]
    pub async fn run_vjs_step(
        &mut self,
        ssh: &SshCommunicator,
        config: &ImageConfig,
        engine: GuestToolKind,
        scripts: &[GuestScriptEntry],
        cwd: Option<&str>,
        env: &BTreeMap<String, String>,
        secrets: &BTreeMap<String, Zeroizing<String>>,
        redactor: &SecretRedactor,
    ) -> Result<()> {
        let remote_bin = self.ensure_pushed(ssh, config, engine).await?;

        for entry in scripts {
            let (target_arg, script_args) = match entry {
                GuestScriptEntry::Local { path, args } => {
                    let filename = path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("script.ts");
                    let remote_script = self.next_staging_script_path(config.os, filename);
                    ssh.upload_file(path, &remote_script, Some(0o644)).await?;
                    (remote_script, args.as_slice())
                }
                GuestScriptEntry::Inline {
                    filename,
                    code,
                    args,
                } => {
                    let remote_script = self.next_staging_script_path(config.os, filename);
                    ssh.upload_bytes(&remote_script, code.as_bytes(), Some(0o644))
                        .await?;
                    (remote_script, args.as_slice())
                }
                GuestScriptEntry::Remote { specifier, args } => {
                    (specifier.clone(), args.as_slice())
                }
            };

            let cmd = build_vjs_command(config.os, &remote_bin, &target_arg, script_args, cwd);
            let out = ssh.exec_checked(&cmd, env, secrets).await?;
            let _ = redactor.redact(&out.stdout);
        }
        Ok(())
    }

    /// Executes an ordered list of `vaelhearth` (`vh`) actions inside the guest over SSH.
    #[allow(clippy::too_many_arguments)]
    pub async fn run_vaelhearth_step(
        &mut self,
        ssh: &SshCommunicator,
        config: &ImageConfig,
        actions: &[VaelhearthAction],
        cwd: Option<&str>,
        env: &BTreeMap<String, String>,
        secrets: &BTreeMap<String, Zeroizing<String>>,
        redactor: &SecretRedactor,
    ) -> Result<()> {
        let remote_bin = self
            .ensure_pushed(ssh, config, GuestToolKind::Vaelhearth)
            .await?;

        for action in actions {
            let argv =
                build_vaelhearth_argv(ssh, config.os, &remote_bin, action, &mut self.script_seq)
                    .await?;
            let cmd = format_remote_command(config.os, &argv, cwd);
            let out = ssh.exec_checked(&cmd, env, secrets).await?;
            let _ = redactor.redact(&out.stdout);
        }
        Ok(())
    }

    fn next_staging_script_path(&mut self, os: GuestOs, filename: &str) -> String {
        self.script_seq = self.script_seq.saturating_add(1);
        let safe_name: String = filename
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        match os {
            GuestOs::Windows => {
                format!(
                    "{WINDOWS_RT_STAGING_DIR}\\scripts\\{}_{safe_name}",
                    self.script_seq
                )
            }
            _ => format!(
                "{UNIX_RT_STAGING_DIR}/scripts/{}_{safe_name}",
                self.script_seq
            ),
        }
    }
}

/// Builds the formatted remote shell/PowerShell command string for a single `vjs`/`vjs-lite` run.
#[must_use]
pub fn build_vjs_command(
    os: GuestOs,
    remote_bin: &str,
    target: &str,
    args: &[String],
    cwd: Option<&str>,
) -> String {
    let mut cmd_argv = Vec::with_capacity(3 + args.len());
    cmd_argv.push(remote_bin.to_owned());
    cmd_argv.push("run".to_owned());
    cmd_argv.push(target.to_owned());
    cmd_argv.extend(args.iter().cloned());
    format_remote_command(os, &cmd_argv, cwd)
}

/// Builds the formatted remote shell/PowerShell command string for a single [`VaelhearthAction`].
///
/// For [`VaelhearthAction::Script`], pass the remote SFTP-staged path in `staged_script_path`.
#[must_use]
pub fn build_vaelhearth_command(
    os: GuestOs,
    remote_bin: &str,
    action: &VaelhearthAction,
    staged_script_path: Option<&str>,
    cwd: Option<&str>,
) -> String {
    let mut cmd_argv = vec![remote_bin.to_owned()];
    match action {
        VaelhearthAction::Run { target, args } => {
            cmd_argv.push("run".to_owned());
            cmd_argv.push(target.clone());
            if !args.is_empty() {
                cmd_argv.push("--".to_owned());
                cmd_argv.extend(args.iter().cloned());
            }
        }
        VaelhearthAction::Task { name, args } => {
            cmd_argv.push("task".to_owned());
            cmd_argv.push(name.clone());
            cmd_argv.extend(args.iter().cloned());
        }
        VaelhearthAction::Args { argv: extra } => {
            cmd_argv.extend(extra.iter().cloned());
        }
        VaelhearthAction::Script { filename, args, .. } => {
            cmd_argv.push("run".to_owned());
            cmd_argv.push(staged_script_path.unwrap_or(filename).to_owned());
            if !args.is_empty() {
                cmd_argv.push("--".to_owned());
                cmd_argv.extend(args.iter().cloned());
            }
        }
    }
    format_remote_command(os, &cmd_argv, cwd)
}

/// Builds the literal argv vector for a single [`VaelhearthAction`] (uploading any
/// inline script via SFTP first).
pub async fn build_vaelhearth_argv(
    ssh: &SshCommunicator,
    os: GuestOs,
    remote_bin: &str,
    action: &VaelhearthAction,
    seq: &mut u64,
) -> Result<Vec<String>> {
    let mut argv = vec![remote_bin.to_owned()];
    match action {
        VaelhearthAction::Run { target, args } => {
            argv.push("run".to_owned());
            argv.push(target.clone());
            if !args.is_empty() {
                argv.push("--".to_owned());
                argv.extend(args.iter().cloned());
            }
        }
        VaelhearthAction::Task { name, args } => {
            argv.push("task".to_owned());
            argv.push(name.clone());
            argv.extend(args.iter().cloned());
        }
        VaelhearthAction::Args { argv: extra } => {
            argv.extend(extra.iter().cloned());
        }
        VaelhearthAction::Script {
            filename,
            code,
            args,
        } => {
            *seq = seq.saturating_add(1);
            let safe: String = filename
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                        c
                    } else {
                        '_'
                    }
                })
                .collect();
            let remote_script = match os {
                GuestOs::Windows => {
                    format!("{WINDOWS_RT_STAGING_DIR}\\scripts\\vh_{}_{safe}", *seq)
                }
                _ => format!("{UNIX_RT_STAGING_DIR}/scripts/vh_{}_{safe}", *seq),
            };
            ssh.upload_bytes(&remote_script, code.as_bytes(), Some(0o644))
                .await?;
            argv.push("run".to_owned());
            argv.push(remote_script);
            if !args.is_empty() {
                argv.push("--".to_owned());
                argv.extend(args.iter().cloned());
            }
        }
    }
    Ok(argv)
}

/// Resolves a local host binary path for `spec.tool` targeting `(guest_os, guest_arch)`.
pub fn resolve_local_tool_binary(
    spec: &GuestRuntimeSpec,
    guest_os: GuestOs,
    guest_arch: GuestArch,
) -> Result<PathBuf> {
    if let Some(explicit) = &spec.binary_path {
        if explicit.is_file() {
            return Ok(explicit.clone());
        }
        return Err(SshError::Sftp(format!(
            "configured guest tool binary `{}` does not exist",
            explicit.display()
        )));
    }

    let bin_name = match guest_os {
        GuestOs::Windows => spec.tool.windows_binary_name(),
        _ => spec.tool.unix_binary_name(),
    };

    // Check `~/.cache/neotales/vaelimago/tools/<os>-<arch>/<bin>` first.
    let cache_candidate = vaelimago_core::CacheIndex::default_cache_dir()
        .join("tools")
        .join(format!("{}-{}", guest_os.as_str(), guest_arch.as_str()))
        .join(bin_name);
    if cache_candidate.is_file() {
        return Ok(cache_candidate);
    }

    // If guest OS + arch match host OS + arch, probe PATH (including `vhearth` alias for `vh`).
    if host_matches_guest(guest_os, guest_arch) {
        if let Some(found) = find_in_path(bin_name) {
            return Ok(found);
        }
        if spec.tool == GuestToolKind::Vaelhearth {
            let alias = if guest_os == GuestOs::Windows {
                "vhearth.exe"
            } else {
                "vhearth"
            };
            if let Some(found) = find_in_path(alias) {
                return Ok(found);
            }
        }
    }

    Err(SshError::Sftp(format!(
        "guest tool `{bin_name}` for {}/{} not found; set `guestRuntimes[].binaryPath` or place it at `{}`",
        guest_os.as_str(),
        guest_arch.as_str(),
        cache_candidate.display()
    )))
}

fn host_matches_guest(guest_os: GuestOs, guest_arch: GuestArch) -> bool {
    let os_ok = matches!(
        (std::env::consts::OS, guest_os),
        ("linux", GuestOs::Linux)
            | ("windows", GuestOs::Windows)
            | ("freebsd", GuestOs::Freebsd)
            | ("openbsd", GuestOs::Openbsd)
    );
    let arch_ok = matches!(
        (std::env::consts::ARCH, guest_arch),
        ("x86_64", GuestArch::X86_64) | ("aarch64", GuestArch::Aarch64)
    );
    os_ok && arch_ok
}

fn find_in_path(binary: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(binary);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

/// Formats an argv slice (with optional working directory) for POSIX sh or PowerShell.
#[must_use]
pub fn format_remote_command(os: GuestOs, argv: &[String], cwd: Option<&str>) -> String {
    if os == GuestOs::Windows {
        let quoted: Vec<String> = argv
            .iter()
            .map(|a| format!("'{}'", a.replace('\'', "''")))
            .collect();
        let call = if let Some((exe, rest)) = quoted.split_first() {
            if rest.is_empty() {
                format!("& {exe}")
            } else {
                format!("& {exe} {}", rest.join(" "))
            }
        } else {
            String::new()
        };
        let full = match cwd {
            Some(dir) => format!("Set-Location '{}'; {call}", dir.replace('\'', "''")),
            None => call,
        };
        format!(
            "powershell -NoProfile -NonInteractive -Command '{}'",
            full.replace('\'', "''")
        )
    } else {
        let quoted: Vec<String> = argv.iter().map(|a| posix_quote(a)).collect();
        let exec_str = quoted.join(" ");
        match cwd {
            Some(dir) => format!("cd {} && {exec_str}", posix_quote(dir)),
            None => exec_str,
        }
    }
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
