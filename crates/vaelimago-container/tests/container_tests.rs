//! Tests for `vaelimago-container`: `build_kvm_container_argv`, `detect_runtime`,
//! deterministic `OciLayoutBuilder` round-trip with `neotales_oci_distribution::Digest::verify`
//! and gzip layer extraction, plus live container runtime smoke check.

use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use flate2::read::GzDecoder;
use neotales_oci_distribution::{Digest as OciDigest, OCI_IMAGE_INDEX, OCI_IMAGE_MANIFEST};
use tempfile::TempDir;
use vaelimago_container::{
    ContainerError, ContainerKvmRunner, ContainerOps, DetectedRuntime, OciLayoutBuilder,
    build_container_qemu_args, build_container_script_argv, build_container_shell_argv,
    build_kvm_container_argv, build_qemu_img_container_argv, detect_runtime,
    execute_container_steps_with, package_oci_layout, verify_oci_layout,
};
use vaelimago_core::{
    ArtifactConfig, BuildContext, BuilderConfig, CacheIndex, ContainerBuilderConfig,
    ContainerBuilderMode, ContainerExecConfig, ContainerOutputFormat, ContainerRuntimeKind,
    GuestArch, GuestOs, GuestRuntimeSpec, GuestScriptEntry, GuestToolKind, ImageConfig,
    ScriptInterpreter, SealConfig, SecretRedactor, SecretStore, SeedConfig, SshConfig, StepKind,
    StepSpec, VaelhearthAction, VaultResolver,
};

#[test]
fn build_kvm_container_argv_includes_mounts_port_privileged_and_kvm() {
    let cfg = ContainerExecConfig {
        image: "ghcr.io/neotales/vaelimago-builder:latest".to_owned(),
        runtime: ContainerRuntimeKind::Auto,
        mount_kvm: true,
        privileged: true,
    };
    let args = build_kvm_container_argv(
        "vimg-kvm-test",
        &cfg,
        Path::new("/tmp/work"),
        Some(Path::new("/tmp/out")),
        Some(Path::new("/tmp/seed.iso")),
        2222,
        &[
            "qemu-system-x86_64".to_owned(),
            "-m".to_owned(),
            "2048".to_owned(),
        ],
    );

    assert!(args.contains(&"run".to_owned()));
    assert!(args.contains(&"--rm".to_owned()));
    assert!(args.contains(&"--privileged".to_owned()));
    assert!(args.contains(&"/tmp/work:/workspace".to_owned()));
    assert!(args.contains(&"/tmp/out:/vimg-out".to_owned()));
    assert!(args.contains(&"/tmp/seed.iso:/vimg-seed/seed.iso:ro".to_owned()));
    assert!(args.contains(&"127.0.0.1:2222:2222".to_owned()));
    assert!(args.contains(&"qemu-system-x86_64".to_owned()));
    if Path::new("/dev/kvm").exists() {
        assert!(args.contains(&"/dev/kvm:/dev/kvm".to_owned()));
    } else {
        assert!(!args.contains(&"/dev/kvm:/dev/kvm".to_owned()));
    }

    // Also check mount_kvm = false omits /dev/kvm even on hosts with /dev/kvm.
    let no_kvm_cfg = ContainerExecConfig {
        mount_kvm: false,
        privileged: false,
        ..cfg.clone()
    };
    let no_kvm_args = build_kvm_container_argv(
        "vimg-kvm-test-nokvm",
        &no_kvm_cfg,
        Path::new("/tmp/work"),
        None,
        None,
        2223,
        &["qemu-system-x86_64".to_owned()],
    );
    assert!(!no_kvm_args.contains(&"/dev/kvm:/dev/kvm".to_owned()));
    assert!(!no_kvm_args.contains(&"--privileged".to_owned()));

    // Check qemu-img container argv helper.
    let img_args = build_qemu_img_container_argv(
        &cfg,
        Path::new("/tmp/work"),
        Some(Path::new("/tmp/out")),
        &["info".to_owned(), "disk.qcow2".to_owned()],
    );
    assert!(img_args.contains(&"qemu-img".to_owned()));
    assert!(img_args.contains(&"/tmp/work:/workspace".to_owned()));
    assert!(img_args.contains(&"/tmp/out:/vimg-out".to_owned()));
    assert!(img_args.contains(&"--privileged".to_owned()));
    assert!(img_args.contains(&"disk.qcow2".to_owned()));

    // Backwards-compatible helper check.
    let compat_args = build_container_qemu_args(
        "vimg-kvm-compat",
        &no_kvm_cfg,
        Path::new("/tmp/work"),
        2224,
        &["qemu-system-x86_64".to_owned()],
    );
    assert!(compat_args.contains(&"127.0.0.1:2224:2224".to_owned()));
}

#[test]
fn oci_layout_builder_is_deterministic_verifies_digests_and_extracts_layer() {
    let dir = TempDir::new().unwrap();
    let rootfs_dir = dir.path().join("rootfs");
    std::fs::create_dir_all(rootfs_dir.join("etc")).unwrap();
    std::fs::write(
        rootfs_dir.join("etc/vaelimago-release"),
        b"hello-vaelimago\n",
    )
    .unwrap();

    let out_a = dir.path().join("out-a");
    let out_b = dir.path().join("out-b");
    std::fs::create_dir_all(&out_a).unwrap();
    std::fs::create_dir_all(&out_b).unwrap();

    let labels = BTreeMap::from([("org.example.tier".to_owned(), "golden".to_owned())]);
    let builder =
        OciLayoutBuilder::new("alpine-golden", "1.0.0", GuestArch::X86_64).with_labels(&labels);

    let tar_a = builder.build_from_dir(&rootfs_dir, &out_a).unwrap();
    let tar_b = builder.build_from_dir(&rootfs_dir, &out_b).unwrap();
    assert_eq!(
        std::fs::read(&tar_a).unwrap(),
        std::fs::read(&tar_b).unwrap()
    );

    let layout_dir = out_a.join("alpine-golden-1.0.0-oci");
    assert!(layout_dir.join("oci-layout").is_file());
    verify_oci_layout(&layout_dir).unwrap();

    let idx: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(layout_dir.join("index.json")).unwrap())
            .unwrap();
    assert_eq!(idx["schemaVersion"], 2);
    assert_eq!(idx["mediaType"], OCI_IMAGE_INDEX);
    assert_eq!(idx["manifests"][0]["mediaType"], OCI_IMAGE_MANIFEST);
    assert_eq!(
        idx["manifests"][0]["annotations"]["org.opencontainers.image.ref.name"],
        "alpine-golden:1.0.0"
    );

    let manifest_digest =
        OciDigest::parse(idx["manifests"][0]["digest"].as_str().unwrap()).unwrap();
    let manifest_path = layout_dir
        .join("blobs")
        .join("sha256")
        .join(manifest_digest.encoded());
    let manifest_bytes = std::fs::read(&manifest_path).unwrap();
    manifest_digest.verify(&manifest_bytes).unwrap();

    let manifest: serde_json::Value = serde_json::from_slice(&manifest_bytes).unwrap();
    let config_digest = OciDigest::parse(manifest["config"]["digest"].as_str().unwrap()).unwrap();
    let config_bytes = std::fs::read(
        layout_dir
            .join("blobs")
            .join("sha256")
            .join(config_digest.encoded()),
    )
    .unwrap();
    config_digest.verify(&config_bytes).unwrap();
    let config_val: serde_json::Value = serde_json::from_slice(&config_bytes).unwrap();
    assert_eq!(config_val["os"], "linux");
    assert_eq!(config_val["architecture"], "amd64");
    assert_eq!(config_val["config"]["Labels"]["org.example.tier"], "golden");

    // Extract gzip layer and verify archived rootfs payload + diff_id.
    let layer_digest = OciDigest::parse(manifest["layers"][0]["digest"].as_str().unwrap()).unwrap();
    let layer_gz = std::fs::read(
        layout_dir
            .join("blobs")
            .join("sha256")
            .join(layer_digest.encoded()),
    )
    .unwrap();
    layer_digest.verify(&layer_gz).unwrap();

    let mut decoder = GzDecoder::new(layer_gz.as_slice());
    let mut layer_tar = Vec::new();
    decoder.read_to_end(&mut layer_tar).unwrap();
    let diff_id = OciDigest::parse(config_val["rootfs"]["diff_ids"][0].as_str().unwrap()).unwrap();
    diff_id.verify(&layer_tar).unwrap();

    let mut archive = tar::Archive::new(layer_tar.as_slice());
    let mut found = false;
    for entry in archive.entries().unwrap() {
        let mut entry = entry.unwrap();
        if entry.path().unwrap().to_string_lossy() == "etc/vaelimago-release" {
            let mut contents = String::new();
            entry.read_to_string(&mut contents).unwrap();
            assert_eq!(contents, "hello-vaelimago\n");
            found = true;
        }
    }
    assert!(
        found,
        "extracted OCI layer must contain etc/vaelimago-release"
    );

    // Also check package_oci_layout tar input path.
    let out_c = dir.path().join("out-c");
    std::fs::create_dir_all(&out_c).unwrap();
    let rootfs_tar = dir.path().join("rootfs.tar");
    std::fs::write(&rootfs_tar, &layer_tar).unwrap();
    let pkg_tar = package_oci_layout(
        &rootfs_tar,
        &out_c,
        "alpine-golden",
        "1.0.0",
        GuestArch::Aarch64,
    )
    .unwrap();
    assert!(pkg_tar.is_file());
    verify_oci_layout(&out_c.join("alpine-golden-1.0.0-oci")).unwrap();
}

#[test]
fn detects_container_runtime_and_runs_smoke_check_if_daemon_reachable() {
    match detect_runtime(ContainerRuntimeKind::Auto) {
        Ok(rt) => {
            assert!(matches!(
                rt,
                DetectedRuntime::Docker | DetectedRuntime::Podman
            ));
            let out = neotales_exec::Command::new(rt.binary())
                .arg("--version")
                .output()
                .unwrap();
            assert!(out.status.success());

            // Construct ContainerKvmRunner using detected runtime.
            let runner = ContainerKvmRunner::new(ContainerExecConfig::default()).unwrap();
            assert_eq!(runner.runtime(), rt);

            // If daemon is reachable, verify `info` succeeds cleanly; do not fail offline CI.
            if let Ok(os_type) = rt.daemon_info() {
                assert_ne!(os_type, "");
            }
        }
        Err(err) => {
            assert_eq!(err.code(), "VIMG_CONTAINER_MISSING");
        }
    }
}

#[test]
fn container_shell_and_script_argv_support_all_interpreters() {
    assert_eq!(
        build_container_shell_argv("echo hi", None),
        vec!["/bin/sh", "-euc", "echo hi"]
    );
    assert_eq!(
        build_container_shell_argv("echo hi", Some("bash")),
        vec!["bash", "-euo", "pipefail", "-c", "echo hi"]
    );
    assert_eq!(
        build_container_shell_argv("Write-Host ok", Some("pwsh")),
        vec![
            "pwsh",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "Write-Host ok"
        ]
    );
    assert_eq!(
        build_container_shell_argv("print(1)", Some("python3")),
        vec!["python3", "-c", "print(1)"]
    );
    let py_shell = build_container_shell_argv("print(1)", Some("python"));
    assert_eq!(py_shell[0], "/bin/sh");
    assert!(py_shell[3].contains("command -v python3"));
    assert_eq!(py_shell[5], "print(1)");

    let args = vec!["--verbose".to_owned()];
    assert_eq!(
        build_container_script_argv(
            &ScriptInterpreter::Bash,
            "/tmp/.vimg-scripts/prep.sh",
            &args,
            None
        ),
        vec![
            "bash",
            "-euo",
            "pipefail",
            "/tmp/.vimg-scripts/prep.sh",
            "--verbose"
        ]
    );
    assert_eq!(
        build_container_script_argv(
            &ScriptInterpreter::Sh,
            "/tmp/.vimg-scripts/prep.sh",
            &args,
            None
        ),
        vec!["/bin/sh", "-eu", "/tmp/.vimg-scripts/prep.sh", "--verbose"]
    );
    assert_eq!(
        build_container_script_argv(
            &ScriptInterpreter::Pwsh,
            "/tmp/.vimg-scripts/prep.ps1",
            &args,
            None
        ),
        vec![
            "pwsh",
            "-NoProfile",
            "-NonInteractive",
            "-File",
            "/tmp/.vimg-scripts/prep.ps1",
            "--verbose"
        ]
    );
    assert_eq!(
        build_container_script_argv(
            &ScriptInterpreter::Python3,
            "/tmp/.vimg-scripts/prep.py",
            &args,
            None
        ),
        vec!["python3", "/tmp/.vimg-scripts/prep.py", "--verbose"]
    );
    let py_script = build_container_script_argv(
        &ScriptInterpreter::Python,
        "/tmp/.vimg-scripts/prep.py",
        &args,
        Some("/app"),
    );
    assert_eq!(py_script[0], "/bin/sh");
    assert!(py_script[3].contains("command -v python3"));
    assert!(py_script[3].contains("/app"));

    assert_eq!(
        build_container_script_argv(
            &ScriptInterpreter::Custom("ruby".to_owned()),
            "/tmp/.vimg-scripts/prep.rb",
            &args,
            None
        ),
        vec!["ruby", "/tmp/.vimg-scripts/prep.rb", "--verbose"]
    );
}

type ExecCall = (Vec<String>, Vec<(String, String)>);

#[derive(Default)]
struct MockContainerOps {
    exec_calls: Mutex<Vec<ExecCall>>,
    copy_calls: Mutex<Vec<(PathBuf, String)>>,
    fail_on_exec_contains: Option<String>,
}

impl ContainerOps for MockContainerOps {
    fn exec_in_container(
        &self,
        _container: &str,
        argv: &[String],
        env: &[(String, String)],
    ) -> vaelimago_container::Result<Vec<u8>> {
        self.exec_calls
            .lock()
            .unwrap()
            .push((argv.to_vec(), env.to_vec()));
        if let Some(needle) = &self.fail_on_exec_contains
            && argv.iter().any(|a| a.contains(needle))
        {
            return Err(ContainerError::CommandFailed {
                binary: "docker",
                exit_code: Some(1),
                output: format!("mock failed on `{needle}`"),
            });
        }
        Ok(Vec::new())
    }

    fn copy_into(
        &self,
        local: &Path,
        _container: &str,
        remote_path: &str,
    ) -> vaelimago_container::Result<()> {
        self.copy_calls
            .lock()
            .unwrap()
            .push((local.to_path_buf(), remote_path.to_owned()));
        Ok(())
    }
}

#[test]
fn container_disk_builder_executes_vjs_vaelhearth_and_fails_closed_on_missing_tool_or_seal_err() {
    let dir = TempDir::new().unwrap();
    let vjs_bin = dir.path().join("vjs-lite");
    let vh_bin = dir.path().join("vh");
    std::fs::write(&vjs_bin, b"VJS_BIN").unwrap();
    std::fs::write(&vh_bin, b"VH_BIN").unwrap();

    let resolver = Arc::new(VaultResolver::new());

    let mut base_cfg = ImageConfig {
        schema_version: "v1".to_owned(),
        name: "ct-test".to_owned(),
        version: "0.1.0".to_owned(),
        description: None,
        os: GuestOs::Linux,
        arch: GuestArch::X86_64,
        labels: BTreeMap::new(),
        variables: BTreeMap::new(),
        builder: BuilderConfig::Container(ContainerBuilderConfig {
            runtime: ContainerRuntimeKind::Auto,
            base_image: "alpine:3.21".to_owned(),
            builder_image: "ghcr.io/neotales/vaelimago-builder:latest".to_owned(),
            mode: ContainerBuilderMode::Oci,
            privileged: false,
            mount_kvm: false,
            output_format: ContainerOutputFormat::OciTar,
            disk_size_gb: 20,
            kvm: None,
            mounts: Vec::new(),
        }),
        ssh: SshConfig::default(),
        seed: SeedConfig::default(),
        guest_runtimes: vec![
            GuestRuntimeSpec {
                tool: GuestToolKind::VjsLite,
                binary_path: Some(vjs_bin.clone()),
                ..GuestRuntimeSpec::default()
            },
            GuestRuntimeSpec {
                tool: GuestToolKind::Vaelhearth,
                binary_path: Some(vh_bin.clone()),
                ..GuestRuntimeSpec::default()
            },
        ],
        steps: vec![
            StepSpec {
                id: "run-vjs".to_owned(),
                description: None,
                cache: vaelimago_core::CachePolicy::Auto,
                ttl_hours: None,
                env: BTreeMap::from([("PLAIN_ENV".to_owned(), "ok".to_owned())]),
                secret_env: BTreeMap::new(),
                kind: StepKind::Vjs {
                    engine: Some(GuestToolKind::VjsLite),
                    scripts: vec![GuestScriptEntry::Inline {
                        filename: "setup.ts".to_owned(),
                        code: "console.log('hi')".to_owned(),
                        args: vec!["--flag".to_owned()],
                    }],
                    cwd: Some("/work".to_owned()),
                },
            },
            StepSpec {
                id: "run-vh".to_owned(),
                description: None,
                cache: vaelimago_core::CachePolicy::Auto,
                ttl_hours: None,
                env: BTreeMap::new(),
                secret_env: BTreeMap::new(),
                kind: StepKind::Vaelhearth {
                    actions: vec![VaelhearthAction::Script {
                        filename: "harden.ts".to_owned(),
                        code: "console.log('vh')".to_owned(),
                        args: vec!["--strict".to_owned()],
                    }],
                    cwd: None,
                },
            },
        ],
        seal: SealConfig::default(),
        artifacts: ArtifactConfig::default(),
    };

    let ops = MockContainerOps::default();
    let mut ctx = BuildContext {
        config: base_cfg.clone(),
        secrets: SecretStore::new(),
        redactor: SecretRedactor::new(),
        resolver: Arc::clone(&resolver),
        cache_dir: dir.path().join("cache"),
        cache: CacheIndex::default(),
        work_dir: dir.path().join("work"),
        output_dir: dir.path().join("out"),
        no_cache: true,
        from_step: None,
        unsafe_no_seal: false,
    };

    let sealed = execute_container_steps_with(&ops, "ct-mock", &mut ctx).unwrap();
    assert!(sealed);

    let copies = ops.copy_calls.lock().unwrap();
    assert!(
        copies
            .iter()
            .any(|(src, dst)| src == &vjs_bin && dst == "/tmp/.vimg-rt/vjs-lite")
    );
    assert!(
        copies
            .iter()
            .any(|(src, dst)| src == &vh_bin && dst == "/tmp/.vimg-rt/vh")
    );
    assert!(copies.iter().any(|(_, dst)| dst.ends_with("_setup.ts")));
    assert!(copies.iter().any(|(_, dst)| dst.ends_with("_harden.ts")));

    let execs = ops.exec_calls.lock().unwrap();
    assert!(
        execs
            .iter()
            .any(|(argv, _)| argv == &["chmod", "0755", "/tmp/.vimg-rt/vjs-lite"])
    );
    assert!(
        execs
            .iter()
            .any(|(argv, _)| argv == &["chmod", "0755", "/tmp/.vimg-rt/vh"])
    );
    assert!(execs.iter().any(|(argv, env)| {
        argv.iter()
            .any(|a| a.contains("'/tmp/.vimg-rt/vjs-lite' 'run'"))
            && env.iter().any(|(k, v)| k == "PLAIN_ENV" && v == "ok")
    }));
    assert!(
        execs
            .iter()
            .any(|(argv, _)| argv.iter().any(|a| a.contains("'/tmp/.vimg-rt/vh' 'run'")))
    );

    // Missing tool binary must fail clearly (not silently no-op)
    base_cfg.guest_runtimes[0].binary_path = Some(dir.path().join("missing-vjs"));
    let mut missing_ctx = BuildContext {
        config: base_cfg.clone(),
        secrets: SecretStore::new(),
        redactor: SecretRedactor::new(),
        resolver: Arc::clone(&resolver),
        cache_dir: dir.path().join("cache2"),
        cache: CacheIndex::default(),
        work_dir: dir.path().join("work2"),
        output_dir: dir.path().join("out2"),
        no_cache: true,
        from_step: None,
        unsafe_no_seal: false,
    };
    assert!(execute_container_steps_with(&ops, "ct-mock", &mut missing_ctx).is_err());

    // Seal failure must return error (not silently set sealed=true)
    base_cfg.guest_runtimes[0].binary_path = Some(vjs_bin);
    let fail_ops = MockContainerOps {
        fail_on_exec_contains: Some("99-vimg-ephemeral.conf".to_owned()),
        ..MockContainerOps::default()
    };
    let mut fail_ctx = BuildContext {
        config: base_cfg,
        secrets: SecretStore::new(),
        redactor: SecretRedactor::new(),
        resolver,
        cache_dir: dir.path().join("cache3"),
        cache: CacheIndex::default(),
        work_dir: dir.path().join("work3"),
        output_dir: dir.path().join("out3"),
        no_cache: true,
        from_step: None,
        unsafe_no_seal: false,
    };
    assert!(execute_container_steps_with(&fail_ops, "ct-mock", &mut fail_ctx).is_err());
}
