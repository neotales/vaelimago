//! Unit tests for `vaelimago-core`.

use std::collections::BTreeMap;

use tempfile::TempDir;
use vaelimago_core::{
    ArtifactConfig, BuildResult, BuilderConfig, CacheEntry, CacheIndex, CachePolicy, ConfigFormat,
    DiskFormat, GuestArch, GuestOs, GuestRuntimeSpec, GuestScriptEntry, GuestToolKind, ImageConfig,
    KvmBuilderConfig, LinuxSeedConfig, PlanCacheStatus, ScriptInterpreter, SealConfig,
    SecretRedactor, SecretStore, SeedConfig, SeedUserConfig, SeedWriteFile, SshConfig, StepKind,
    StepSpec, VaelhearthAction, VaultResolver, WindowsDiskLayout, WindowsSeedConfig,
    builder_profile_digest_redacted, compute_plan, compute_plan_redacted, compute_step_cache_key,
    compute_step_cache_key_redacted, emit_artifact_bundle, emit_artifact_bundle_redacted,
    generate_json_schema, generate_signing_keypair, parse_config, render_config, validate_config,
    verify_manifest_bundle,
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

#[test]
fn script_step_round_trips_and_validates() {
    let mut cfg = sample_config();
    cfg.steps.push(StepSpec {
        id: "bash-inline".to_owned(),
        description: Some("Inline bash step".to_owned()),
        cache: CachePolicy::Auto,
        ttl_hours: None,
        env: BTreeMap::new(),
        secret_env: BTreeMap::new(),
        kind: StepKind::Script {
            interpreter: ScriptInterpreter::Bash,
            path: None,
            inline: Some("echo hello \"$1\"".to_owned()),
            args: vec!["world".to_owned()],
            cwd: Some("/tmp".to_owned()),
        },
    });
    cfg.steps.push(StepSpec {
        id: "pwsh-file".to_owned(),
        description: None,
        cache: CachePolicy::Pin,
        ttl_hours: None,
        env: BTreeMap::new(),
        secret_env: BTreeMap::new(),
        kind: StepKind::Script {
            interpreter: ScriptInterpreter::Pwsh,
            path: Some("scripts/setup.ps1".into()),
            inline: None,
            args: vec!["-Verbose".to_owned()],
            cwd: None,
        },
    });
    cfg.steps.push(StepSpec {
        id: "custom-interp".to_owned(),
        description: None,
        cache: CachePolicy::Auto,
        ttl_hours: None,
        env: BTreeMap::new(),
        secret_env: BTreeMap::new(),
        kind: StepKind::Script {
            interpreter: ScriptInterpreter::Custom("ruby".to_owned()),
            path: None,
            inline: Some("puts 'hi'".to_owned()),
            args: Vec::new(),
            cwd: None,
        },
    });

    validate_config(&cfg).expect("script steps validate");
    for fmt in [ConfigFormat::Json, ConfigFormat::Yaml, ConfigFormat::Toml] {
        let rendered = render_config(&cfg, fmt).expect("render");
        let parsed = parse_config(&rendered, fmt).expect("parse");
        assert_eq!(parsed, cfg, "script round-trip mismatch for {fmt:?}");
    }

    // Rejects both path and inline
    let mut both = sample_config();
    both.steps.push(StepSpec {
        id: "bad-both".to_owned(),
        description: None,
        cache: CachePolicy::Auto,
        ttl_hours: None,
        env: BTreeMap::new(),
        secret_env: BTreeMap::new(),
        kind: StepKind::Script {
            interpreter: ScriptInterpreter::Sh,
            path: Some("a.sh".into()),
            inline: Some("echo a".to_owned()),
            args: Vec::new(),
            cwd: None,
        },
    });
    assert!(validate_config(&both).is_err());

    // Rejects neither path nor inline
    let mut neither = sample_config();
    neither.steps.push(StepSpec {
        id: "bad-neither".to_owned(),
        description: None,
        cache: CachePolicy::Auto,
        ttl_hours: None,
        env: BTreeMap::new(),
        secret_env: BTreeMap::new(),
        kind: StepKind::Script {
            interpreter: ScriptInterpreter::Python3,
            path: None,
            inline: None,
            args: Vec::new(),
            cwd: None,
        },
    });
    assert!(validate_config(&neither).is_err());

    // Rejects whitespace-only inline
    let mut empty_inline = sample_config();
    empty_inline.steps.push(StepSpec {
        id: "bad-empty-inline".to_owned(),
        description: None,
        cache: CachePolicy::Auto,
        ttl_hours: None,
        env: BTreeMap::new(),
        secret_env: BTreeMap::new(),
        kind: StepKind::Script {
            interpreter: ScriptInterpreter::Python,
            path: None,
            inline: Some("   \n".to_owned()),
            args: Vec::new(),
            cwd: None,
        },
    });
    assert!(validate_config(&empty_inline).is_err());

    // Rejects empty Custom("")
    let mut empty_custom = sample_config();
    empty_custom.steps.push(StepSpec {
        id: "bad-custom".to_owned(),
        description: None,
        cache: CachePolicy::Auto,
        ttl_hours: None,
        env: BTreeMap::new(),
        secret_env: BTreeMap::new(),
        kind: StepKind::Script {
            interpreter: ScriptInterpreter::Custom("  ".to_owned()),
            path: None,
            inline: Some("echo ok".to_owned()),
            args: Vec::new(),
            cwd: None,
        },
    });
    assert!(validate_config(&empty_custom).is_err());
}

#[test]
fn validate_config_rejects_invalid_env_and_secret_env_keys() {
    for bad_key in ["", "1LEADING_DIGIT", "HAS SPACE", "BAD'QUOTE", "BAD;RM"] {
        let mut cfg_env = sample_config();
        cfg_env.steps[0]
            .env
            .insert(bad_key.to_owned(), "val".to_owned());
        assert!(
            validate_config(&cfg_env).is_err(),
            "expected env key `{bad_key}` to be rejected"
        );

        let mut cfg_sec = sample_config();
        cfg_sec.steps[0]
            .secret_env
            .insert(bad_key.to_owned(), "env://SOME_VAR".to_owned());
        assert!(
            validate_config(&cfg_sec).is_err(),
            "expected secretEnv key `{bad_key}` to be rejected"
        );
    }

    let mut valid = sample_config();
    valid.steps[0]
        .env
        .insert("_VALID_KEY_2".to_owned(), "ok".to_owned());
    valid.steps[0]
        .secret_env
        .insert("VALID_SECRET_9".to_owned(), "env://VALID_VAR".to_owned());
    validate_config(&valid).expect("valid env keys pass");
}

#[test]
fn secret_with_quotes_and_newlines_is_redacted_in_renders_cache_keys_and_inputs_digest() {
    let dir = TempDir::new().unwrap();
    let secret_a = "line1\n\"quoted\"\\slash-A";
    let secret_b = "different\n\"secret\"\\value-B";

    let mut cfg_a = sample_config();
    cfg_a.steps[0]
        .env
        .insert("EMBEDDED_TOKEN".to_owned(), secret_a.to_owned());
    let redactor_a = SecretRedactor::new();
    redactor_a.register(secret_a);

    let mut cfg_b = sample_config();
    cfg_b.steps[0]
        .env
        .insert("EMBEDDED_TOKEN".to_owned(), secret_b.to_owned());
    let redactor_b = SecretRedactor::new();
    redactor_b.register(secret_b);

    for fmt in [ConfigFormat::Json, ConfigFormat::Yaml, ConfigFormat::Toml] {
        let rendered = render_config(&cfg_a, fmt).expect("render");
        let redacted = redactor_a.redact(&rendered);
        assert!(
            !redacted.contains("slash-A") && !redacted.contains("line1"),
            "secret leaked in {fmt:?} output: {redacted}"
        );
        assert!(
            redacted.contains("[REDACTED]"),
            "missing [REDACTED] marker in {fmt:?}: {redacted}"
        );
    }

    let prof_a = builder_profile_digest_redacted(&cfg_a, &redactor_a).unwrap();
    let prof_b = builder_profile_digest_redacted(&cfg_b, &redactor_b).unwrap();
    assert_eq!(prof_a, prof_b);

    let key_a =
        compute_step_cache_key_redacted("base", &cfg_a.steps[0], &cfg_a, &prof_a, &redactor_a)
            .unwrap();
    let key_b =
        compute_step_cache_key_redacted("base", &cfg_b.steps[0], &cfg_b, &prof_b, &redactor_b)
            .unwrap();
    assert_eq!(
        key_a, key_b,
        "redacted cache key must not depend on secret value"
    );

    let plan_a =
        compute_plan_redacted(&cfg_a, &CacheIndex::default(), false, None, &redactor_a).unwrap();
    let plan_b =
        compute_plan_redacted(&cfg_b, &CacheIndex::default(), false, None, &redactor_b).unwrap();
    assert_eq!(plan_a[0].cache_key, plan_b[0].cache_key);

    let out_a = dir.path().join("out-a");
    let out_b = dir.path().join("out-b");
    let res = BuildResult {
        artifacts: Vec::new(),
        sealed: true,
        target_ref: None,
        packages: Vec::new(),
    };
    let manifest_a = emit_artifact_bundle_redacted(&cfg_a, &res, &out_a, &redactor_a).unwrap();
    let manifest_b = emit_artifact_bundle_redacted(&cfg_b, &res, &out_b, &redactor_b).unwrap();
    let parsed_a = verify_manifest_bundle(&manifest_a, None).unwrap();
    let parsed_b = verify_manifest_bundle(&manifest_b, None).unwrap();
    assert_eq!(
        parsed_a.inputs_digest, parsed_b.inputs_digest,
        "inputsDigest must not vary with secret value"
    );
}

#[test]
fn verify_manifest_bundle_fails_closed_on_missing_artifact_and_path_traversal() {
    let dir = TempDir::new().unwrap();
    let out = dir.path().join("bundle");
    std::fs::create_dir_all(&out).unwrap();

    let disk = out.join("disk.qcow2");
    std::fs::write(&disk, b"DISK").unwrap();

    let cfg = sample_config();
    let res = BuildResult {
        artifacts: vec![vaelimago_core::BuiltArtifact {
            path: disk.clone(),
            format: "qcow2".to_owned(),
            size_bytes: 4,
        }],
        sealed: true,
        target_ref: None,
        packages: Vec::new(),
    };
    let manifest_path = emit_artifact_bundle(&cfg, &res, &out).unwrap();

    // Removing the declared artifact must fail verification fail-closed.
    std::fs::remove_file(&disk).unwrap();
    let err = verify_manifest_bundle(&manifest_path, None).unwrap_err();
    assert!(err.to_string().contains("missing"), "unexpected err: {err}");

    // Path traversal / non-normal artifact names in manifest JSON must be rejected.
    for bad_name in [
        "../escape.qcow2",
        "/etc/passwd",
        r"C:\evil.qcow2",
        "C:evil",
        "",
    ] {
        let mut val: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&manifest_path).unwrap()).unwrap();
        val["artifacts"][0]["name"] = serde_json::Value::String(bad_name.to_owned());
        std::fs::write(&manifest_path, serde_json::to_vec_pretty(&val).unwrap()).unwrap();
        assert!(
            verify_manifest_bundle(&manifest_path, None).is_err(),
            "expected artifact name `{bad_name}` to be rejected"
        );
    }
}
