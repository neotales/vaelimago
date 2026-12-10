//! Multi-reboot boot-ID state machine over [`SshCommunicator`].

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use tracing::{debug, info};
use vaelimago_core::GuestOs;

use crate::client::SshCommunicator;
use crate::error::{Result, SshError};

/// Reads the guest's current boot identifier so a reboot cannot be misdetected
/// before the previous boot actually shuts down.
pub async fn read_boot_id(ssh: &SshCommunicator, os: GuestOs) -> Result<String> {
    let cmd = match os {
        GuestOs::Windows => {
            "powershell -NoProfile -Command \"(Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToFileTimeUtc()\""
        }
        GuestOs::Linux => "cat /proc/sys/kernel/random/boot_id",
        GuestOs::Freebsd | GuestOs::Openbsd => "sysctl -n kern.boottime",
    };
    let out = ssh
        .exec_checked(cmd, &BTreeMap::new(), &BTreeMap::new())
        .await?;
    let trimmed = out.stdout.trim().to_owned();
    if trimmed.is_empty() {
        return Err(SshError::Reboot(
            "guest returned empty boot identifier".to_owned(),
        ));
    }
    Ok(trimmed)
}

/// Triggers a guest reboot and waits until SSH returns with a **new** boot identifier.
pub async fn reboot_and_wait(ssh: &SshCommunicator, os: GuestOs, timeout_secs: u64) -> Result<()> {
    let before_id = read_boot_id(ssh, os).await?;
    info!(boot_id = %before_id, "recorded pre-reboot guest boot ID");

    let reboot_cmd = match os {
        GuestOs::Windows => "shutdown /r /t 0",
        GuestOs::Linux | GuestOs::Freebsd | GuestOs::Openbsd => {
            "sudo -n reboot || reboot || systemctl reboot"
        }
    };
    // Reboot command may terminate the SSH session before returning exit status.
    let _ = ssh
        .exec(reboot_cmd, &BTreeMap::new(), &BTreeMap::new())
        .await;

    let deadline = Instant::now() + Duration::from_secs(timeout_secs.max(10));
    tokio::time::sleep(Duration::from_secs(2)).await;

    loop {
        if Instant::now() >= deadline {
            return Err(SshError::Reboot(format!(
                "timed out after {timeout_secs}s waiting for guest reboot (boot ID stayed `{before_id}`)"
            )));
        }
        if let Ok(after_id) = read_boot_id(ssh, os).await
            && after_id != before_id
        {
            info!(
                before = %before_id,
                after = %after_id,
                "guest reboot verified with new boot ID"
            );
            return Ok(());
        }
        debug!("waiting for guest reboot to complete");
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}
