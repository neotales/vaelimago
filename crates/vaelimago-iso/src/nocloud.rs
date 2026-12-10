//! Linux `cloud-init` `NoCloud` (`CIDATA`) seed generator with ephemeral SSH
//! User CA trust, pre-signed Host Certificate injection, users, timezone/locale,
//! growpart, qemu-guest-agent, and `write_files` tooling.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use vaelimago_core::{ImageConfig, SshAuthMode};
use vaelimago_ssh::EphemeralBuildIdentity;

use crate::error::Result;

/// Rendered `NoCloud` seed files (`meta-data`, `user-data`, `network-config`).
#[derive(Debug, Clone)]
pub struct NoCloudSeed {
    /// `meta-data` YAML content.
    pub meta_data: String,
    /// `user-data` `#cloud-config` YAML content.
    pub user_data: String,
    /// Optional `network-config` YAML content.
    pub network_config: Option<String>,
}

/// Builds deterministic `NoCloud` (`CIDATA`) seed documents for `config` and `identity`.
pub fn build_nocloud_seed(
    config: &ImageConfig,
    identity: &EphemeralBuildIdentity,
    instance_id: &str,
) -> Result<NoCloudSeed> {
    let linux_seed = config.seed.linux.clone().unwrap_or_default();
    let hostname = linux_seed
        .hostname
        .clone()
        .unwrap_or_else(|| config.name.clone());

    let meta_data = format!("instance-id: {instance_id}\nlocal-hostname: {hostname}\n");

    let user_ca_line = identity.user_ca.openssh_public_line();
    let host_key_pem = identity.guest_host_key.to_openssh_pem()?;
    let host_pub_line = identity.guest_host_key.openssh_public_line();
    let host_cert_line = identity.guest_host_cert.to_openssh_cert_line();

    let mut sshd_dropin = String::from(
        "PubkeyAuthentication yes\nPasswordAuthentication no\nTrustedUserCAKeys /etc/ssh/vimg_user_ca.pub\n",
    );
    if config.ssh.host_cert_verification {
        sshd_dropin.push_str(
            "HostKey /etc/ssh/vimg_host_ed25519_key\nHostCertificate /etc/ssh/vimg_host_ed25519_key-cert.pub\n",
        );
    }

    let mut auth_keys = Vec::new();
    if matches!(
        config.ssh.auth_mode,
        SshAuthMode::EphemeralKey | SshAuthMode::Both
    ) {
        auth_keys.push(identity.user_key.openssh_public_line());
    }
    for extra in &linux_seed.extra_ssh_authorized_keys {
        if !extra.trim().is_empty() {
            auth_keys.push(extra.clone());
        }
    }

    let mut ud = String::from("#cloud-config\n");
    let _ = writeln!(ud, "hostname: {}", yaml_quote(&hostname));
    ud.push_str("manage_etc_hosts: true\n");
    ud.push_str("ssh_pwauth: false\n");
    if let Some(tz) = &linux_seed.timezone {
        let _ = writeln!(ud, "timezone: {}", yaml_quote(tz));
    }
    if let Some(locale) = &linux_seed.locale {
        let _ = writeln!(ud, "locale: {}", yaml_quote(locale));
    }
    if linux_seed.package_update {
        ud.push_str("package_update: true\n");
    }
    if linux_seed.package_upgrade {
        ud.push_str("package_upgrade: true\n");
    }
    if linux_seed.growpart {
        ud.push_str("growpart:\n  mode: auto\n  devices: ['/']\n");
    }

    ud.push_str("users:\n");
    let _ = writeln!(ud, "  - name: {}", yaml_quote(&config.ssh.username));
    ud.push_str("    sudo: ALL=(ALL) NOPASSWD:ALL\n");
    ud.push_str("    shell: /bin/bash\n");
    ud.push_str("    lock_passwd: true\n");
    if !auth_keys.is_empty() {
        ud.push_str("    ssh_authorized_keys:\n");
        for k in &auth_keys {
            let _ = writeln!(ud, "      - {}", yaml_quote(k));
        }
    }
    for u in &linux_seed.users {
        if u.name == config.ssh.username {
            continue;
        }
        let _ = writeln!(ud, "  - name: {}", yaml_quote(&u.name));
        if !u.groups.is_empty() {
            let _ = writeln!(ud, "    groups: {}", yaml_quote(&u.groups.join(",")));
        }
        if let Some(sudo) = &u.sudo {
            let _ = writeln!(ud, "    sudo: {}", yaml_quote(sudo));
        }
        if let Some(shell) = &u.shell {
            let _ = writeln!(ud, "    shell: {}", yaml_quote(shell));
        }
        let _ = writeln!(ud, "    lock_passwd: {}", u.lock_passwd);
        if !u.ssh_authorized_keys.is_empty() {
            ud.push_str("    ssh_authorized_keys:\n");
            for k in &u.ssh_authorized_keys {
                let _ = writeln!(ud, "      - {}", yaml_quote(k));
            }
        }
    }

    let mut packages = linux_seed.packages.clone();
    if linux_seed.enable_qemu_guest_agent && !packages.iter().any(|p| p == "qemu-guest-agent") {
        packages.push("qemu-guest-agent".to_owned());
    }
    if !packages.is_empty() {
        ud.push_str("packages:\n");
        for pkg in &packages {
            let _ = writeln!(ud, "  - {}", yaml_quote(pkg));
        }
    }

    ud.push_str("write_files:\n");
    append_write_file(
        &mut ud,
        "/etc/ssh/vimg_user_ca.pub",
        "0644",
        None,
        &format!("{user_ca_line}\n"),
    );
    append_write_file(
        &mut ud,
        "/etc/ssh/vimg_host_ed25519_key",
        "0600",
        None,
        host_key_pem.as_str(),
    );
    append_write_file(
        &mut ud,
        "/etc/ssh/vimg_host_ed25519_key.pub",
        "0644",
        None,
        &format!("{host_pub_line}\n"),
    );
    append_write_file(
        &mut ud,
        "/etc/ssh/vimg_host_ed25519_key-cert.pub",
        "0644",
        None,
        &format!("{host_cert_line}\n"),
    );
    append_write_file(
        &mut ud,
        "/etc/ssh/sshd_config.d/99-vimg-ephemeral.conf",
        "0644",
        None,
        &sshd_dropin,
    );
    for wf in &linux_seed.write_files {
        append_write_file(
            &mut ud,
            &wf.path,
            wf.permissions.as_deref().unwrap_or("0644"),
            wf.owner.as_deref(),
            &wf.content,
        );
    }

    ud.push_str("runcmd:\n");
    ud.push_str("  - [systemctl, restart, sshd]\n");
    ud.push_str("  - [systemctl, restart, ssh]\n");
    if linux_seed.enable_qemu_guest_agent {
        ud.push_str("  - [systemctl, enable, --now, qemu-guest-agent]\n");
    }
    for cmd in &linux_seed.runcmd {
        let _ = writeln!(ud, "  - {}", yaml_quote(cmd));
    }

    if let Some(extra) = &linux_seed.user_data_extra
        && !extra.trim().is_empty()
    {
        ud.push('\n');
        ud.push_str(extra.trim());
        ud.push('\n');
    }

    Ok(NoCloudSeed {
        meta_data,
        user_data: ud,
        network_config: linux_seed.network_config,
    })
}

/// Converts a [`NoCloudSeed`] into a relative-path -> byte-payload map for ISO writing.
#[must_use]
pub fn nocloud_files(seed: &NoCloudSeed) -> BTreeMap<String, Vec<u8>> {
    let mut files = BTreeMap::new();
    files.insert("meta-data".to_owned(), seed.meta_data.as_bytes().to_vec());
    files.insert("user-data".to_owned(), seed.user_data.as_bytes().to_vec());
    if let Some(net) = &seed.network_config {
        files.insert("network-config".to_owned(), net.as_bytes().to_vec());
    }
    files
}

fn append_write_file(
    out: &mut String,
    path: &str,
    perms: &str,
    owner: Option<&str>,
    content: &str,
) {
    let _ = writeln!(out, "  - path: {path}");
    let _ = writeln!(out, "    permissions: '{perms}'");
    if let Some(own) = owner {
        let _ = writeln!(out, "    owner: {}", yaml_quote(own));
    }
    out.push_str("    content: |\n");
    for line in content.lines() {
        let _ = writeln!(out, "      {line}");
    }
}

fn yaml_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "''"))
}
