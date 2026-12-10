//! Cross-platform unit and mock-runner lifecycle tests for `vaelimago-hyperv`.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use tempfile::TempDir;
use vaelimago_core::{
    ArtifactConfig, BuildContext, BuilderConfig, CacheIndex, GuestArch, GuestOs,
    HypervBuilderConfig, ImageConfig, ImageDriver, SealConfig, SecretRedactor, SecretStore,
    SeedConfig, SshConfig, VaultResolver,
};
use vaelimago_hyperv::{
    HypervDriver, HypervError, PowerShellRunner, Result, encode_powershell_command,
    parse_kvp_ipv4_json, poll_hyperv_ipv4, ps_quote, script_checkpoint_vm, script_create_vm,
    script_export_vhdx, script_remove_vm, script_restore_checkpoint, script_start_vm,
    script_stop_vm,
};

#[derive(Default)]
struct MockPsRunner {
    scripts: Mutex<Vec<String>>,
    fail_on_substring: Option<String>,
}

#[async_trait]
impl PowerShellRunner for MockPsRunner {
    async fn run_script(&self, _binary: &str, script: &str) -> Result<String> {
        self.scripts.lock().unwrap().push(script.to_owned());
        if let Some(needle) = &self.fail_on_substring
            && script.contains(needle)
        {
            return Err(HypervError::CommandFailed {
                binary: "pwsh".to_owned(),
                exit_code: Some(1),
                output: format!("simulated failure on `{needle}`"),
            });
        }
        if script.contains("Get-VMNetworkAdapter") {
            Ok(r#"{"Name":"Network Adapter","IPAddresses":["fe80::1","169.254.1.2","172.20.10.14"]}"#.to_owned())
        } else {
            Ok(String::new())
        }
    }
}

fn sample_hv_config() -> HypervBuilderConfig {
    HypervBuilderConfig {
        iso: Some(r"C:\isos\win2025.iso".to_owned()),
        base_vhdx: None,
        disk_size_gb: 64,
        memory_mb: 4096,
        cpus: 4,
        switch_name: "Default Switch".to_owned(),
        generation: 2,
        secure_boot: true,
        secure_boot_template: "MicrosoftWindows".to_owned(),
        enable_tpm: true,
        output_dir: None,
        powershell_binary: Some("pwsh".to_owned()),
    }
}

fn sample_image_config(hv: HypervBuilderConfig) -> ImageConfig {
    ImageConfig {
        schema_version: "v1".to_owned(),
        name: "win2025".to_owned(),
        version: "1.0.0".to_owned(),
        description: None,
        os: GuestOs::Windows,
        arch: GuestArch::X86_64,
        labels: BTreeMap::new(),
        variables: BTreeMap::new(),
        builder: BuilderConfig::Hyperv(hv),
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
fn encode_powershell_command_round_trips_exact_utf16le() {
    let script = "$ErrorActionPreference = 'Stop'\nWrite-Output 'hello-vaelimago ✓'";
    let encoded = encode_powershell_command(script);
    let raw_bytes = BASE64_STD.decode(&encoded).unwrap();
    assert_eq!(raw_bytes.len() % 2, 0);
    let u16s: Vec<u16> = raw_bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&c| u16::from_le_bytes(c))
        .collect();
    let decoded = String::from_utf16(&u16s).unwrap();
    assert_eq!(decoded, script);
}

#[test]
fn powershell_script_generators_handle_gen2_secure_boot_tpm_and_quoting() {
    assert_eq!(
        ps_quote("a'b'; Remove-Item C:\\"),
        "'a''b''; Remove-Item C:\\'"
    );

    let mut cfg = sample_hv_config();
    cfg.switch_name = "Corp'Switch;whoami".to_owned();

    let create = script_create_vm(
        "vimg-win'2025",
        &cfg,
        Path::new("/tmp/test.vhdx"),
        Some(Path::new("/tmp/seed.iso")),
    );
    assert!(create.contains("New-VHD -Path '/tmp/test.vhdx'"));
    assert!(create.contains("New-VM -Name 'vimg-win''2025' -Generation 2"));
    assert!(create.contains("-SwitchName 'Corp''Switch;whoami'"));
    assert!(create.contains("Set-VMProcessor -VMName 'vimg-win''2025' -Count 4"));
    assert!(create.contains("Set-VMMemory -VMName 'vimg-win''2025'"));
    assert!(create.contains("Set-VMFirmware -VMName 'vimg-win''2025' -EnableSecureBoot On -SecureBootTemplate 'MicrosoftWindows'"));
    assert!(create.contains("Enable-VMTPM -VMName 'vimg-win''2025'"));
    assert!(
        create.contains("Add-VMDvdDrive -VMName 'vimg-win''2025' -Path 'C:\\isos\\win2025.iso'")
    );
    assert!(create.contains("Add-VMDvdDrive -VMName 'vimg-win''2025' -Path '/tmp/seed.iso'"));
    assert!(create.contains(
        "Enable-VMIntegrationService -VMName 'vimg-win''2025' -Name 'Key-Value Pair Exchange'"
    ));
    assert!(
        create.contains("Enable-VMIntegrationService -VMName 'vimg-win''2025' -Name 'Shutdown'")
    );

    let restore = script_restore_checkpoint("vimg-win", "vimg-step-0");
    assert!(
        restore
            .contains("Restore-VMSnapshot -VMName 'vimg-win' -Name 'vimg-step-0' -Confirm:$false")
    );

    let stop_graceful = script_stop_vm("vimg-win", false);
    assert!(stop_graceful.contains("Stop-VM -Name 'vimg-win' -Confirm:$false"));
    let stop_force = script_stop_vm("vimg-win", true);
    assert!(stop_force.contains("Stop-VM -Name 'vimg-win' -TurnOff -Force"));

    let export = script_export_vhdx(
        "vimg-win",
        Path::new("/tmp/work.vhdx"),
        Path::new("/tmp/out.vhdx"),
    );
    assert!(export.contains("Remove-VMDvdDrive"));
    assert!(export.contains("Remove-VMSnapshot -IncludeAllChildSnapshots"));
    assert!(export.contains("Optimize-VHD -Path '/tmp/work.vhdx'"));
    assert!(export.contains(
        "Convert-VHD -Path '/tmp/work.vhdx' -DestinationPath '/tmp/out.vhdx' -VHDType Dynamic"
    ));

    let remove = script_remove_vm("vimg-win");
    assert!(remove.contains("Stop-VM -Name 'vimg-win' -TurnOff -Force"));
    assert!(remove.contains("Remove-VM -Name 'vimg-win' -Force"));
}

#[test]
fn parse_kvp_ipv4_json_handles_single_and_multiple_adapters_and_filters_apipa_ipv6() {
    // Single object
    assert_eq!(
        parse_kvp_ipv4_json(
            r#"{"Name":"eth0","IPAddresses":["fe80::1","127.0.0.1","169.254.8.1","192.168.100.42"]}"#
        )
        .as_deref(),
        Some("192.168.100.42")
    );
    // Array of adapter objects
    assert_eq!(
        parse_kvp_ipv4_json(
            r#"[{"Name":"Internal","IPAddresses":["169.254.0.1"]},{"Name":"External","IPAddresses":["fe80::2","10.20.30.40"]}]"#
        )
        .as_deref(),
        Some("10.20.30.40")
    );
    // Raw string & array of strings
    assert_eq!(
        parse_kvp_ipv4_json(r#""10.0.0.5""#).as_deref(),
        Some("10.0.0.5")
    );
    assert_eq!(parse_kvp_ipv4_json(r#"["fe80::1","169.254.1.2"]"#), None);
    assert_eq!(parse_kvp_ipv4_json("[]"), None);
    assert_eq!(parse_kvp_ipv4_json(""), None);
}

#[tokio::test]
async fn hyperv_mock_runner_executes_full_script_sequence() {
    let mock = Arc::new(MockPsRunner::default());

    let cfg = sample_hv_config();
    mock.run_script(
        "pwsh",
        &script_create_vm(
            "vimg-test",
            &cfg,
            Path::new("work.vhdx"),
            Some(Path::new("seed.iso")),
        ),
    )
    .await
    .unwrap();
    mock.run_script("pwsh", &script_start_vm("vimg-test"))
        .await
        .unwrap();

    let ip = poll_hyperv_ipv4(&*mock, "pwsh", "vimg-test", Duration::from_secs(5))
        .await
        .unwrap();
    assert_eq!(ip, "172.20.10.14");

    mock.run_script("pwsh", &script_checkpoint_vm("vimg-test", "vimg-step-0"))
        .await
        .unwrap();
    mock.run_script("pwsh", &script_stop_vm("vimg-test", false))
        .await
        .unwrap();
    mock.run_script(
        "pwsh",
        &script_export_vhdx("vimg-test", Path::new("work.vhdx"), Path::new("out.vhdx")),
    )
    .await
    .unwrap();
    mock.run_script("pwsh", &script_remove_vm("vimg-test"))
        .await
        .unwrap();

    let calls = mock.scripts.lock().unwrap();
    assert_eq!(calls.len(), 7);
    assert!(calls[0].contains("New-VHD") && calls[0].contains("New-VM"));
    assert!(calls[1].contains("Start-VM"));
    assert!(calls[2].contains("Get-VMNetworkAdapter"));
    assert!(calls[3].contains("Checkpoint-VM"));
    assert!(calls[4].contains("Stop-VM"));
    assert!(calls[5].contains("Convert-VHD"));
    assert!(calls[6].contains("Remove-VM"));
}

#[tokio::test]
async fn hyperv_driver_build_cleans_up_vm_on_failure() {
    let tmp = TempDir::new().unwrap();
    let mock = Arc::new(MockPsRunner {
        scripts: Mutex::new(Vec::new()),
        fail_on_substring: Some("Start-VM".to_owned()),
    });
    let driver = HypervDriver::with_runner(Arc::clone(&mock));

    let mut cfg = sample_image_config(sample_hv_config());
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
    assert_eq!(err.code(), "VIMG_HYPERV_PS_FAILED");

    let calls = mock.scripts.lock().unwrap();
    assert!(calls.iter().any(|s| s.contains("New-VM")));
    assert!(calls.iter().any(|s| s.contains("Start-VM")));
    assert!(calls.iter().any(|s| s.contains("Remove-VM")));
}
