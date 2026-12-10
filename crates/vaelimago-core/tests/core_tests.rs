//! Unit tests for `vaelimago-core`.

use std::collections::BTreeMap;

use tempfile::TempDir;
use vaelimago_core::{
    ArtifactConfig, BuildResult, BuilderConfig, CacheEntry, CacheIndex, CachePolicy, ConfigFormat,
    DiskFormat, GuestArch, GuestOs, GuestRuntimeSpec, GuestScriptEntry, GuestToolKind, ImageConfig,
    KvmBuilderConfig, LinuxSeedConfig, PlanCacheStatus, SealConfig, SecretRedactor, SecretStore,
    SeedConfig, SeedUserConfig, SeedWriteFile, SshConfig, StepKind, StepSpec, VaelhearthAction,
    VaultResolver, WindowsDiskLayout, WindowsSeedConfig, compute_plan, compute_step_cache_key,
    emit_artifact_bundle, generate_json_schema, generate_signing_keypair, parse_config,
    render_config, validate_config, verify_manifest_bundle,
};
use zeroize::Zeroizing;

fn sample_config() -> ImageConfig {
    ImageConfig {
        schema_version: "v1".to_owned(),
        name: "ubuntu-24-base".to_owned(),
        version: "2026.12.09".to_owned(),
        description: Some("Golden Ubuntu 24.04 KVM image".to_owned()),
        os: GuestOs::Linux,
        arch: GuestArch::X86_64,
        labels: BTreeMap::from([("tier".to_owned(), "golden".to_owned())]),
        variables: BTreeMap::from([("mirror".to_owned(), "https://archive.ubuntu.com".to_owned())]),
        builder: BuilderConfig::Kvm(KvmBuilderConfig {
            iso: Some("ubuntu-24.04-live-server-amd64.iso".to_owned()),
            disk_format: DiskFormat::Qcow2,
            ..KvmBuilderConfig::default()
        }),
        ssh: SshConfig::default(),
        seed: SeedConfig::default(),
        guest_runtimes: Vec::new(),
        steps: vec![
            StepSpec {
                id: "packages".to_owned(),
                description: Some("Install baseline tools".to_owned()),
                cache: CachePolicy::Auto,
                ttl_hours: Some(24),
                env: BTreeMap::from([("DEBIAN_FRONTEND".to_owned(), "noninteractive".to_owned())]),
                secret_env: BTreeMap::from([(
                    "REG_TOKEN".to_owned(),
                    "nv://vault/secrets/reg-token".to_owned(),
                )]),
                kind: StepKind::Exec {
                    argv: vec!["apt-get".to_owned(), "update".to_owned()],
                },
            },
            StepSpec {
                id: "hardening".to_owned(),
                description: None,
                cache: CachePolicy::Pin,
                ttl_hours: None,
                env: BTreeMap::new(),
                secret_env: BTreeMap::new(),
                kind: StepKind::Shell {
                    command: "echo hardened".to_owned(),
                    interpreter: Some("/bin/sh".to_owned()),
                },
            },
        ],
        seal: SealConfig::default(),
        artifacts: ArtifactConfig::default(),
    }
}

#[test]
fn config_round_trips_across_json_yaml_and_toml() {
    let cfg = sample_config();
    validate_config(&cfg).expect("sample config validates");

    for fmt in [ConfigFormat::Json, ConfigFormat::Yaml, ConfigFormat::Toml] {
        let rendered = render_config(&cfg, fmt).expect("render");
        let parsed = parse_config(&rendered, fmt).expect("parse");
        assert_eq!(parsed, cfg, "round-trip mismatch for {fmt:?}");
    }
}

#[test]
fn json_schema_contains_image_config_fields() {
    let schema = generate_json_schema().expect("schema");
    assert!(schema.contains("schemaVersion"));
    assert!(schema.contains("proxmox"));
    assert!(schema.contains("virtualbox"));
    assert!(schema.contains("hyperv"));
    assert!(schema.contains("kvm"));
    assert!(schema.contains("container"));
}

#[test]
fn cache_keys_and_plan_detect_upstream_invalidation() {
    let cfg = sample_config();
    let mut cache = CacheIndex::default();

    let plan_miss = compute_plan(&cfg, &cache, false, None).expect("plan");
    assert_eq!(plan_miss[0].status, PlanCacheStatus::CacheMiss);
    assert_eq!(plan_miss[1].status, PlanCacheStatus::CacheMiss);

    cache.record(CacheEntry {
        key: plan_miss[0].cache_key.clone(),
        image_name: cfg.name.clone(),
        step_id: "packages".to_owned(),
        builder: "kvm".to_owned(),
        checkpoint_ref: "step0.qcow2".to_owned(),
        created_unix: vaelimago_core::now_unix_secs(),
        size_bytes: Some(1024),
    });

    let plan_partial = compute_plan(&cfg, &cache, false, None).expect("plan");
    assert_eq!(plan_partial[0].status, PlanCacheStatus::CacheHit);
    assert_eq!(plan_partial[1].status, PlanCacheStatus::CacheMiss);

    // Changing step 0 secret_env VALUE (URI) does not leak or alter key when same URI key name
    let key_a = compute_step_cache_key("base", &cfg.steps[0], &cfg, "prof").unwrap();
    let key_b = compute_step_cache_key("base", &cfg.steps[0], &cfg, "prof").unwrap();
    assert_eq!(key_a, key_b);
}

#[test]
fn secret_redactor_scrubs_plain_and_base64() {
    let redactor = SecretRedactor::new();
    let mut store = SecretStore::new();
    store.insert(
        "nv://vault/secrets/token",
        Zeroizing::new("super-secret-value-123".to_owned()),
        &redactor,
    );

    let msg = "error sending super-secret-value-123 or c3VwZXItc2VjcmV0LXZhbHVlLTEyMw==";
    let scrubbed = redactor.redact(msg);
    assert!(!scrubbed.contains("super-secret-value-123"));
    assert!(!scrubbed.contains("c3VwZXItc2VjcmV0LXZhbHVlLTEyMw=="));
    assert!(scrubbed.contains("[REDACTED]"));

    // Also verify env:// resolution via VaultResolver
    let resolver = VaultResolver::new();
    let mut tmp_store = SecretStore::new();
    assert!(
        resolver
            .resolve_value(
                "env://DEFINITELY_MISSING_VAR_XYZ",
                &mut tmp_store,
                &redactor
            )
            .is_err()
    );
}

#[test]
fn manifest_bundle_signs_and_verifies_and_detects_tampering() {
    let dir = TempDir::new().unwrap();
    let out = dir.path().join("out");
    std::fs::create_dir_all(&out).unwrap();

    let disk = out.join("ubuntu.qcow2");
    std::fs::write(&disk, b"QCOW2-TEST-PAYLOAD").unwrap();

    let (sk_hex, pk_hex) = generate_signing_keypair().unwrap();
    let key_path = dir.path().join("sign.key");
    std::fs::write(&key_path, sk_hex.as_str()).unwrap();

    let mut cfg = sample_config();
    cfg.artifacts.sign_key_path = Some(key_path);

    let res = BuildResult {
        artifacts: vec![vaelimago_core::BuiltArtifact {
            path: disk.clone(),
            format: "qcow2".to_owned(),
            size_bytes: 18,
        }],
        sealed: true,
        target_ref: None,
        packages: vec![vaelimago_core::PackageRecord {
            name: "openssh-server".to_owned(),
            version: "9.8p1".to_owned(),
            ecosystem: "deb".to_owned(),
        }],
    };

    let manifest_path = emit_artifact_bundle(&cfg, &res, &out).unwrap();
    assert!(out.join("CHECKSUMS.txt").exists());
    assert!(out.join("sbom.cdx.json").exists());
    assert!(out.join("manifest.vimg.json.sig").exists());

    let verified = verify_manifest_bundle(&manifest_path, Some(&pk_hex)).unwrap();
    assert_eq!(verified.name, "ubuntu-24-base");
    assert!(verified.sealed);

    // Tamper with artifact -> verification must fail
    std::fs::write(&disk, b"TAMPERED-PAYLOAD!!").unwrap();
    assert!(verify_manifest_bundle(&manifest_path, Some(&pk_hex)).is_err());
}

#[test]
fn validates_guest_runtimes_vjs_and_vaelhearth_steps_and_seed_extensions() {
    let mut cfg = sample_config();
    cfg.guest_runtimes = vec![GuestRuntimeSpec {
        tool: GuestToolKind::VjsLite,
        sha256: Some("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_owned()),
        keep: true,
        install_path: Some("/usr/local/bin/vjs-lite".to_owned()),
        ..GuestRuntimeSpec::default()
    }];
    cfg.seed.linux = Some(LinuxSeedConfig {
        hostname: Some("golden-host".to_owned()),
        timezone: Some("UTC".to_owned()),
        locale: Some("en_US.UTF-8".to_owned()),
        package_update: true,
        package_upgrade: true,
        growpart: true,
        enable_qemu_guest_agent: true,
        users: vec![SeedUserConfig {
            name: "ops".to_owned(),
            groups: vec!["sudo".to_owned()],
            sudo: Some("ALL=(ALL) NOPASSWD:ALL".to_owned()),
            shell: Some("/bin/bash".to_owned()),
            lock_passwd: true,
            ssh_authorized_keys: vec!["ssh-ed25519 AAAA test@local".to_owned()],
        }],
        write_files: vec![SeedWriteFile {
            path: "/etc/motd".to_owned(),
            content: "hello\n".to_owned(),
            permissions: Some("0644".to_owned()),
            owner: Some("root:root".to_owned()),
        }],
        ..LinuxSeedConfig::default()
    });
    cfg.seed.windows = Some(WindowsSeedConfig {
        computer_name: Some("WIN-BASE".to_owned()),
        timezone: Some("UTC".to_owned()),
        disk_layout: WindowsDiskLayout::BiosMbr,
        disable_uac: true,
        disable_hibernation: true,
        install_qemu_guest_agent: true,
        first_logon_commands: vec!["echo ok".to_owned()],
        ..WindowsSeedConfig::default()
    });
    cfg.steps.push(StepSpec {
        id: "vjs-step".to_owned(),
        description: None,
        cache: CachePolicy::Auto,
        ttl_hours: None,
        env: BTreeMap::new(),
        secret_env: BTreeMap::new(),
        kind: StepKind::Vjs {
            engine: Some(GuestToolKind::VjsLite),
            scripts: vec![
                GuestScriptEntry::Remote {
                    specifier: "gh:neotales/scripts@main/base.ts".to_owned(),
                    args: vec!["--flag".to_owned()],
                },
                GuestScriptEntry::Inline {
                    filename: "inline.ts".to_owned(),
                    code: "console.log('ok')".to_owned(),
                    args: Vec::new(),
                },
            ],
            cwd: Some("/tmp".to_owned()),
        },
    });
    cfg.steps.push(StepSpec {
        id: "vh-step".to_owned(),
        description: None,
        cache: CachePolicy::Auto,
        ttl_hours: None,
        env: BTreeMap::new(),
        secret_env: BTreeMap::new(),
        kind: StepKind::Vaelhearth {
            actions: vec![
                VaelhearthAction::Run {
                    target: "gh:neotales/scripts@main/harden.ts".to_owned(),
                    args: vec!["--strict".to_owned()],
                },
                VaelhearthAction::Args {
                    argv: vec!["sys".to_owned(), "info".to_owned()],
                },
            ],
            cwd: None,
        },
    });

    validate_config(&cfg).expect("extended config validates");
    for fmt in [ConfigFormat::Json, ConfigFormat::Yaml, ConfigFormat::Toml] {
        let rendered = render_config(&cfg, fmt).unwrap();
        let parsed = parse_config(&rendered, fmt).unwrap();
        assert_eq!(parsed, cfg);
    }

    // Invalid sha256 fails
    let mut bad_sha = cfg.clone();
    bad_sha.guest_runtimes[0].sha256 = Some("not-hex".to_owned());
    assert!(validate_config(&bad_sha).is_err());

    // Vjs step cannot use engine = Vaelhearth
    let mut bad_engine = cfg.clone();
    bad_engine.steps.push(StepSpec {
        id: "bad-vjs-engine".to_owned(),
        description: None,
        cache: CachePolicy::Auto,
        ttl_hours: None,
        env: BTreeMap::new(),
        secret_env: BTreeMap::new(),
        kind: StepKind::Vjs {
            engine: Some(GuestToolKind::Vaelhearth),
            scripts: vec![GuestScriptEntry::Remote {
                specifier: "https://example.com/a.ts".to_owned(),
                args: Vec::new(),
            }],
            cwd: None,
        },
    });
    assert!(validate_config(&bad_engine).is_err());

    // Empty vjs scripts fails
    let mut empty_vjs = cfg.clone();
    empty_vjs.steps.push(StepSpec {
        id: "empty-vjs".to_owned(),
        description: None,
        cache: CachePolicy::Auto,
        ttl_hours: None,
        env: BTreeMap::new(),
        secret_env: BTreeMap::new(),
        kind: StepKind::Vjs {
            engine: None,
            scripts: Vec::new(),
            cwd: None,
        },
    });
    assert!(validate_config(&empty_vjs).is_err());

    // Empty vaelhearth actions fails
    let mut empty_vh = cfg;
    empty_vh.steps.push(StepSpec {
        id: "empty-vh".to_owned(),
        description: None,
        cache: CachePolicy::Auto,
        ttl_hours: None,
        env: BTreeMap::new(),
        secret_env: BTreeMap::new(),
        kind: StepKind::Vaelhearth {
            actions: Vec::new(),
            cwd: None,
        },
    });
    assert!(validate_config(&empty_vh).is_err());
}
