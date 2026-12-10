//! Unified SSH+SFTP communicator (`neotales-ssh`) with ephemeral OpenSSH
//! certificate authentication and `@cert-authority` host verification.

use std::collections::BTreeMap;
use std::io::Read;
use std::net::TcpStream;
use std::path::Path;
use std::time::Duration;

use neotales_retry::{Delay, RetryPolicy};
use neotales_ssh::SshClient;
use neotales_ssh::auth::{ClientAuthMethod, PublicKeySigner};
use neotales_ssh::sftp::{SftpAttributes, SftpOpenFlags};
use tracing::{debug, info};
use zeroize::Zeroizing;

use vaelimago_core::{GuestOs, SecretRedactor, SshAuthMode, SshConfig};

use crate::certs::EphemeralBuildIdentity;
use crate::error::{Result, SshError};

/// Target connection endpoint and authentication bundle for SSH provisioning.
#[derive(Debug, Clone)]
pub struct SshTarget {
    /// Hostname or IP address (e.g. `"127.0.0.1"` for SLIRP / `VirtualBox` NAT).
    pub host: String,
    /// TCP port (e.g. `22` or forwarded SLIRP port).
    pub port: u16,
    /// SSH login username.
    pub username: String,
    /// Principal expected on the guest's SSH host certificate (usually `"127.0.0.1"` or guest IP).
    pub host_principal: String,
    /// Target guest OS (determines POSIX vs PowerShell environment quoting).
    pub os: GuestOs,
    /// Ephemeral per-build identity (User CA + User Cert + Host CA + Host Cert).
    pub identity: EphemeralBuildIdentity,
    /// Communicator settings (`auth_mode`, timeouts, host cert verification).
    pub config: SshConfig,
}

/// Output captured from a remote SSH command execution.
#[derive(Debug, Clone)]
pub struct ExecOutput {
    /// Decoded stdout (secret-redacted).
    pub stdout: String,
    /// Remote exit code.
    pub exit_code: u32,
}

/// Pure-Rust SSH + SFTP communicator backed by `neotales-ssh`.
pub struct SshCommunicator {
    target: SshTarget,
    redactor: SecretRedactor,
}

impl SshCommunicator {
    /// Creates a new [`SshCommunicator`] bound to `target` and `redactor`.
    #[must_use]
    pub fn new(target: SshTarget, redactor: SecretRedactor) -> Self {
        Self { target, redactor }
    }

    /// Returns the underlying target configuration.
    #[must_use]
    pub const fn target(&self) -> &SshTarget {
        &self.target
    }

    /// Polls until SSH connects and authenticates cleanly, or `connect_timeout_secs` expires.
    pub async fn wait_ready(&self) -> Result<()> {
        let timeout = Duration::from_secs(self.target.config.connect_timeout_secs);
        let policy = RetryPolicy::new(
            10_000,
            Delay::Exponential {
                base: Duration::from_millis(500),
                max: Duration::from_secs(5),
            },
        )
        .map_err(|e| SshError::Connect(e.to_string()))?
        .with_budget(timeout);

        let host = self.target.host.clone();
        let port = self.target.port;
        policy
            .run_async(
                || self.connect_once(),
                |_| true,
                || 0_u64,
                |delay| {
                    debug!(
                        delay_ms = delay.as_millis(),
                        host = %host,
                        port,
                        "waiting for guest SSH readiness"
                    );
                    tokio::time::sleep(delay)
                },
            )
            .await
            .map_err(|err| {
                SshError::Connect(format!(
                    "timed out or failed waiting for SSH at {host}:{port}: {err}"
                ))
            })?;

        info!(
            host = %self.target.host,
            port = self.target.port,
            "SSH communicator connected and authenticated"
        );
        Ok(())
    }

    /// Executes a command string over SSH, injecting `env` for `target.os`
    /// (`KEY='VAL' ...` on Unix or `$env:KEY='VAL'; ...` on Windows)
    /// and scrubbing output via [`SecretRedactor`].
    pub async fn exec(
        &self,
        command: &str,
        env: &BTreeMap<String, String>,
        secrets: &BTreeMap<String, Zeroizing<String>>,
    ) -> Result<ExecOutput> {
        let full_cmd = build_command_with_env(self.target.os, command, env, secrets);
        let target = self.target.clone();
        let redactor = self.redactor.clone();

        tokio::task::spawn_blocking(move || -> Result<ExecOutput> {
            let mut client = connect_blocking(&target)?;
            let (raw_out, exit_code) = client
                .exec(full_cmd.as_bytes())
                .map_err(|e| SshError::Connect(format!("SSH exec transport error: {e}")))?;
            let text = String::from_utf8_lossy(&raw_out);
            let stdout = redactor.redact(&text);
            Ok(ExecOutput { stdout, exit_code })
        })
        .await
        .map_err(|e| SshError::Connect(format!("SSH worker panicked: {e}")))?
    }

    /// Executes a command and returns an error if `exit_code != 0`.
    pub async fn exec_checked(
        &self,
        command: &str,
        env: &BTreeMap<String, String>,
        secrets: &BTreeMap<String, Zeroizing<String>>,
    ) -> Result<ExecOutput> {
        let out = self.exec(command, env, secrets).await?;
        if out.exit_code != 0 {
            return Err(SshError::Exec {
                exit_code: out.exit_code,
                message: self.redactor.redact(&out.stdout),
            });
        }
        Ok(out)
    }

    /// Uploads raw bytes to `remote_path` via SFTP, optionally applying POSIX permissions.
    pub async fn upload_bytes(
        &self,
        remote_path: &str,
        bytes: &[u8],
        mode: Option<u32>,
    ) -> Result<()> {
        let target = self.target.clone();
        let remote = remote_path.to_owned();
        let payload = bytes.to_vec();

        tokio::task::spawn_blocking(move || -> Result<()> {
            let mut client = connect_blocking(&target)?;
            let mut sftp = client
                .sftp()
                .map_err(|e| SshError::Sftp(format!("failed to open SFTP session: {e}")))?;

            ensure_remote_parent_dirs(&mut sftp, &remote);

            let flags = SftpOpenFlags::WRITE | SftpOpenFlags::CREATE | SftpOpenFlags::TRUNC;
            let handle = sftp
                .open(remote.as_bytes(), flags)
                .map_err(|e| SshError::Sftp(format!("SFTP open `{remote}` failed: {e}")))?;

            let mut offset = 0_u64;
            for chunk in payload.chunks(32_768) {
                sftp.write(&handle, offset, chunk)
                    .map_err(|e| SshError::Sftp(format!("SFTP write `{remote}` failed: {e}")))?;
                offset = offset.saturating_add(chunk.len() as u64);
            }
            sftp.close(&handle)
                .map_err(|e| SshError::Sftp(format!("SFTP close `{remote}` failed: {e}")))?;

            if let Some(perms) = mode {
                let attrs = SftpAttributes::new().with_permissions(Some(perms));
                let _ = sftp.setstat(remote.as_bytes(), attrs);
            }
            Ok(())
        })
        .await
        .map_err(|e| SshError::Sftp(format!("SFTP worker panicked: {e}")))?
    }

    /// Reads a local file and uploads it to `remote_path` via SFTP.
    pub async fn upload_file(
        &self,
        local_path: &Path,
        remote_path: &str,
        mode: Option<u32>,
    ) -> Result<()> {
        let data = tokio::fs::read(local_path).await?;
        self.upload_bytes(remote_path, &data, mode).await
    }

    /// Downloads a remote file via SFTP.
    pub async fn download_bytes(&self, remote_path: &str) -> Result<Vec<u8>> {
        let target = self.target.clone();
        let remote = remote_path.to_owned();

        tokio::task::spawn_blocking(move || -> Result<Vec<u8>> {
            let mut client = connect_blocking(&target)?;
            let mut sftp = client
                .sftp()
                .map_err(|e| SshError::Sftp(format!("failed to open SFTP session: {e}")))?;

            let handle = sftp
                .open(remote.as_bytes(), SftpOpenFlags::READ)
                .map_err(|e| SshError::Sftp(format!("SFTP open `{remote}` failed: {e}")))?;
            let mut out = Vec::new();
            let mut offset = 0_u64;
            while let Some(chunk) = sftp
                .read_optional(&handle, offset, 32_768)
                .map_err(|e| SshError::Sftp(format!("SFTP read `{remote}` failed: {e}")))?
            {
                if chunk.is_empty() {
                    break;
                }
                offset = offset.saturating_add(chunk.len() as u64);
                out.extend_from_slice(&chunk);
            }
            sftp.close(&handle)
                .map_err(|e| SshError::Sftp(format!("SFTP close `{remote}` failed: {e}")))?;
            Ok(out)
        })
        .await
        .map_err(|e| SshError::Sftp(format!("SFTP worker panicked: {e}")))?
    }

    async fn connect_once(&self) -> Result<()> {
        let target = self.target.clone();
        tokio::task::spawn_blocking(move || connect_blocking(&target).map(|_| ()))
            .await
            .map_err(|e| SshError::Connect(format!("SSH worker panicked: {e}")))?
    }
}

fn ensure_remote_parent_dirs<T: Read + std::io::Write>(
    sftp: &mut neotales_ssh::SftpClient<T>,
    remote_path: &str,
) {
    if remote_path.starts_with('/') {
        let parts: Vec<&str> = remote_path.trim_start_matches('/').split('/').collect();
        if parts.len() <= 1 {
            return;
        }
        let mut cur = String::new();
        for dir in &parts[..parts.len() - 1] {
            cur.push('/');
            cur.push_str(dir);
            let _ = sftp.mkdir_default(cur.as_bytes());
        }
        return;
    }

    // Handle Windows drive paths like `C:\ProgramData\vimg\scripts\step.ps1`.
    let bytes = remote_path.as_bytes();
    if bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        let rest = &remote_path[2..].trim_start_matches(['\\', '/']);
        let parts: Vec<&str> = rest.split(['\\', '/']).filter(|p| !p.is_empty()).collect();
        if parts.len() <= 1 {
            return;
        }
        let mut cur = remote_path[..2].to_owned();
        for dir in &parts[..parts.len() - 1] {
            cur.push('\\');
            cur.push_str(dir);
            let _ = sftp.mkdir_default(cur.as_bytes());
        }
    }
}

/// Connects and authenticates a synchronous `neotales_ssh::SshClient` using
/// ephemeral OpenSSH certificates (and/or raw ephemeral key fallback).
pub fn connect_blocking(
    target: &SshTarget,
) -> Result<SshClient<neotales_ssh::ClientTransport<TcpStream>>> {
    let mut builder = SshClient::builder()
        .host(&target.host)
        .port(target.port)
        .username(&target.username);

    if target.config.host_cert_verification {
        builder = builder.known_hosts(target.identity.known_hosts_cert_authority());
    } else {
        let expected_blob = target.identity.guest_host_key.public_key_blob()?;
        builder = builder.pin(expected_blob);
    }

    match target.config.auth_mode {
        SshAuthMode::EphemeralCert => {
            let signer = PublicKeySigner::ed25519_certificate(
                target.identity.user_key.to_ssh_signer(),
                &target.identity.user_cert.wire_blob,
            )
            .map_err(|e| SshError::Certificate(format!("cert signer init failed: {e}")))?;
            builder = builder.method(ClientAuthMethod::public_key(signer));
        }
        SshAuthMode::EphemeralKey => {
            let signer = PublicKeySigner::ed25519(target.identity.user_key.to_ssh_signer());
            builder = builder.method(ClientAuthMethod::public_key(signer));
        }
        SshAuthMode::Both => {
            let cert_signer = PublicKeySigner::ed25519_certificate(
                target.identity.user_key.to_ssh_signer(),
                &target.identity.user_cert.wire_blob,
            )
            .map_err(|e| SshError::Certificate(format!("cert signer init failed: {e}")))?;
            let key_signer = PublicKeySigner::ed25519(target.identity.user_key.to_ssh_signer());
            builder = builder
                .method(ClientAuthMethod::public_key(cert_signer))
                .method(ClientAuthMethod::public_key(key_signer));
        }
    }

    builder
        .build()
        .map_err(|e| SshError::Connect(format!("SSH connection/auth failed: {e}")))
}

/// Builds the remote SSH command string with environment & secret bindings
/// formatted for `os` (POSIX `KEY='VAL' cmd` on Unix; PowerShell `$env:KEY='VAL'; cmd` on Windows).
#[must_use]
pub fn build_command_with_env(
    os: GuestOs,
    command: &str,
    env: &BTreeMap<String, String>,
    secrets: &BTreeMap<String, Zeroizing<String>>,
) -> Zeroizing<String> {
    if env.is_empty() && secrets.is_empty() {
        return Zeroizing::new(command.to_owned());
    }
    let mut prefix = Zeroizing::new(String::new());
    match os {
        GuestOs::Windows => {
            for (k, v) in env {
                prefix.push_str("$env:");
                prefix.push_str(k);
                prefix.push('=');
                prefix.push_str(&powershell_single_quote(v));
                prefix.push_str("; ");
            }
            for (k, v) in secrets {
                prefix.push_str("$env:");
                prefix.push_str(k);
                prefix.push('=');
                prefix.push_str(&powershell_single_quote(v.as_str()));
                prefix.push_str("; ");
            }
            prefix.push_str(command);
        }
        GuestOs::Linux | GuestOs::Freebsd | GuestOs::Openbsd => {
            for (k, v) in env {
                prefix.push_str(k);
                prefix.push('=');
                prefix.push_str(&shell_single_quote(v));
                prefix.push(' ');
            }
            for (k, v) in secrets {
                prefix.push_str(k);
                prefix.push('=');
                prefix.push_str(&shell_single_quote(v.as_str()));
                prefix.push(' ');
            }
            prefix.push_str(command);
        }
    }
    prefix
}

fn powershell_single_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "''"))
}

fn shell_single_quote(value: &str) -> String {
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
