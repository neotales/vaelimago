//! End-to-end tests for `VaelJS` `.vts`/`.ts` recipe evaluation into declarative `ImageConfig`.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use neotales_vaults::core::{
    Capability, Driver, Error as VaultError, ErrorKind, GetOptions, Metadata, Response,
    Result as VaultResult, SecretValue,
};
use tempfile::TempDir;
use vaelimago_core::{
    BuilderConfig, ConfigFormat, GuestOs, VaultResolver, parse_config, render_config,
};
use vaelimago_js::{EvalOptions, evaluate_recipe};

#[derive(Default)]
struct InMemoryVault {
    secrets: Mutex<BTreeMap<(String, String), SecretValue>>,
}

impl Driver for InMemoryVault {
    fn supports(&self, capability: Capability) -> bool {
        matches!(capability, Capability::GetSecret | Capability::SetSecret)
    }

    fn get_secret(
        &self,
        vault: &str,
        name: &str,
        _options: &GetOptions,
    ) -> VaultResult<Response<SecretValue>> {
        let guard = self.secrets.lock().unwrap();
        let val = guard
            .get(&(vault.to_owned(), name.to_owned()))
            .cloned()
            .ok_or_else(|| VaultError::new(ErrorKind::NotFound, "not found"))?;
        Ok(Response {
            value: val,
            metadata: Metadata::default(),
        })
    }

    fn set_secret(&self, vault: &str, name: &str, value: &SecretValue) -> VaultResult<Metadata> {
        self.secrets
            .lock()
            .unwrap()
            .insert((vault.to_owned(), name.to_owned()), value.clone());
        Ok(Metadata::default())
    }
}

#[test]
fn evaluates_vts_sync_recipe_with_relative_ts_import_and_roundtrips() {
    let dir = TempDir::new().unwrap();

    let helper_ts = dir.path().join("common.ts");
    std::fs::write(
        &helper_ts,
        r#"
export interface BaseMeta {
  distro: string;
}
export function commonLabels(meta: BaseMeta): Record<string, string> {
  return { distro: meta.distro, managedBy: "vaelimago" };
}
"#,
    )
    .unwrap();

    let recipe_vts = dir.path().join("image.vts");
    std::fs::write(
        &recipe_vts,
        r#"
import { defineImage, execStep, shellStep, vjsStep, vaelhearthStep, guestRuntime, sshConfig, sealConfig } from "vael:imago";
import { kvmIso } from "vael:imago/kvm";
import { cloudInit, cloudInitUser, cloudInitFile } from "vael:imago/linux";
import { secretRef } from "vael:imago/secrets";
import { commonLabels } from "./common.ts";

export default defineImage({
  name: "ubuntu-24-golden",
  version: "2026.12.09",
  os: "linux",
  arch: "x86_64",
  labels: commonLabels({ distro: "ubuntu-24.04" }),
  builder: kvmIso({
    iso: "/var/lib/libvirt/images/ubuntu-24.04.iso",
    diskSizeGb: 30,
    memoryMb: 4096,
    cpus: 4,
  }),
  ssh: sshConfig({ username: "vimg", authMode: "ephemeral-cert" }),
  seed: cloudInit({
    hostname: "ubuntu-golden",
    timezone: "UTC",
    growpart: true,
    users: [cloudInitUser({ name: "deploy", groups: ["sudo"] })],
    writeFiles: [cloudInitFile({ path: "/etc/motd", content: "hi\n" })],
    packages: ["curl", "jq"],
  }),
  guestRuntimes: [
    guestRuntime({ tool: "vjs-lite", keep: false }),
    guestRuntime({ tool: "vaelhearth", keep: false }),
  ],
  steps: [
    execStep("update", ["apt-get", "update"], { ttlHours: 24 }),
    shellStep("harden", "echo hardened", {
      cache: "pin",
      secretEnv: { REG_TOKEN: secretRef("nv://ci/secrets/reg-token") },
    }),
    vjsStep("setup-vjs", [
      "gh:neotales/imago-scripts@main/base.ts",
      { source: "inline", filename: "verify.ts", code: "console.log('ok')" },
    ]),
    vaelhearthStep("vh-os-tools", [
      "gh:neotales/imago-scripts@main/harden.ts",
      { action: "args", argv: ["sys", "info"] },
    ]),
  ],
  seal: sealConfig({ truncateMachineId: true }),
});
"#,
    )
    .unwrap();

    let evaluated = evaluate_recipe(&recipe_vts, EvalOptions::default()).expect("evaluate .vts");
    assert_eq!(evaluated.config.name, "ubuntu-24-golden");
    assert_eq!(evaluated.config.os, GuestOs::Linux);
    assert_eq!(
        evaluated.config.labels.get("distro").map(String::as_str),
        Some("ubuntu-24.04")
    );
    assert_eq!(evaluated.config.guest_runtimes.len(), 2);
    assert_eq!(evaluated.config.steps.len(), 4);

    // Must round-trip identically through JSON, YAML, and TOML!
    for fmt in [ConfigFormat::Json, ConfigFormat::Yaml, ConfigFormat::Toml] {
        let text = render_config(&evaluated.config, fmt).unwrap();
        let reparsed = parse_config(&text, fmt).unwrap();
        assert_eq!(reparsed, evaluated.config);
    }
}

#[test]
fn evaluates_async_factory_recipe_with_vault_secret_and_redaction() {
    let dir = TempDir::new().unwrap();
    let vault = Arc::new(InMemoryVault::default());
    vault
        .set_secret(
            "pve",
            "token-secret",
            &SecretValue::new(b"pve-secret-xyz-999".to_vec()),
        )
        .unwrap();

    let mut resolver = VaultResolver::new();
    resolver
        .registry_mut()
        .register_driver("pve", vault)
        .unwrap();

    let recipe_ts = dir.path().join("proxmox.ts");
    std::fs::write(
        &recipe_ts,
        r#"
import { defineImage, shellStep } from "vael:imago";
import { proxmoxIso } from "vael:imago/proxmox";
import { getSecret } from "vael:imago/secrets";

export default async function buildConfig(ctx: { vars: Record<string, string> }) {
  const secret = getSecret("nv://pve/secrets/token-secret");
  const node = ctx.vars.node ?? "pve-01";
  return defineImage({
    name: "debian-pve",
    os: "linux",
    builder: proxmoxIso({
      endpoint: "https://pve.internal:8006",
      tokenId: "vimg@pam!ci",
      tokenSecret: secret,
      node,
      storage: "local-zfs",
      iso: "local:iso/debian-12.iso",
    }),
    steps: [shellStep("ping", "echo ok")],
  });
}
"#,
    )
    .unwrap();

    let opts = EvalOptions {
        vars: BTreeMap::from([("node".to_owned(), "pve-02".to_owned())]),
        vault_resolver: Some(resolver),
        ..EvalOptions::default()
    };

    let evaluated = evaluate_recipe(&recipe_ts, opts).expect("evaluate async factory");
    match &evaluated.config.builder {
        BuilderConfig::Proxmox(pve) => {
            assert_eq!(pve.node, "pve-02");
            assert_eq!(pve.token_secret, "pve-secret-xyz-999");
        }
        other => panic!("expected Proxmox builder, got {other:?}"),
    }

    // Secret must be registered in redactor so logs/output scrub it automatically!
    let scrubbed = evaluated
        .redactor
        .redact("connecting with token=pve-secret-xyz-999");
    assert_eq!(scrubbed, "connecting with token=[REDACTED]");
}

#[test]
fn evaluates_windows_recipe_with_autounattend_and_guest_runtimes() {
    let dir = TempDir::new().unwrap();
    let recipe_vts = dir.path().join("windows.vts");
    std::fs::write(
        &recipe_vts,
        r#"
import { defineImage, guestRuntime, vjsStep, vaelhearthStep } from "vael:imago";
import { hypervIso } from "vael:imago/hyperv";
import { windowsAutounattend } from "vael:imago/windows";

export default defineImage({
  name: "win2025-golden",
  os: "windows",
  arch: "x86_64",
  builder: hypervIso({
    iso: "C:/isos/win2025.iso",
    diskSizeGb: 60,
    memoryMb: 4096,
    cpus: 4,
  }),
  seed: windowsAutounattend({
    computerName: "WIN2025-BASE",
    timezone: "UTC",
    diskLayout: "uefi-gpt",
    disableUac: true,
    disableHibernation: true,
    installQemuGuestAgent: true,
    firstLogonCommands: ["echo win-ready"],
  }),
  guestRuntimes: [
    guestRuntime({ tool: "vjs", keep: false }),
    guestRuntime({ tool: "vaelhearth", keep: true, installPath: "C:\\Program Files\\Vael\\vh.exe" }),
  ],
  steps: [
    vjsStep("win-vjs", [
      { source: "inline", filename: "configure.ts", code: "console.log('win')" },
    ], { engine: "vjs" }),
    vaelhearthStep("win-vh", [
      "gh:neotales/win-scripts@main/harden.ts",
      { action: "task", name: "cleanup" },
    ]),
  ],
});
"#,
    )
    .unwrap();

    let evaluated =
        evaluate_recipe(&recipe_vts, EvalOptions::default()).expect("evaluate windows .vts");
    assert_eq!(evaluated.config.os, GuestOs::Windows);
    assert!(evaluated.config.seed.windows.is_some());
    let win_seed = evaluated.config.seed.windows.as_ref().unwrap();
    assert_eq!(win_seed.computer_name.as_deref(), Some("WIN2025-BASE"));
    assert!(win_seed.disable_uac);
    assert!(win_seed.disable_hibernation);
    assert!(win_seed.install_qemu_guest_agent);
    assert_eq!(evaluated.config.guest_runtimes.len(), 2);
    assert_eq!(evaluated.config.steps.len(), 2);
}
