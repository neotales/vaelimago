//! Tests for `vaelimago-container`: `build_kvm_container_argv`, `detect_runtime`,
//! deterministic `OciLayoutBuilder` round-trip with `neotales_oci_distribution::Digest::verify`
//! and gzip layer extraction, plus live container runtime smoke check.

use std::collections::BTreeMap;
use std::io::Read;
use std::path::Path;

use flate2::read::GzDecoder;
use neotales_oci_distribution::{Digest as OciDigest, OCI_IMAGE_INDEX, OCI_IMAGE_MANIFEST};
use tempfile::TempDir;
use vaelimago_container::{
    ContainerKvmRunner, DetectedRuntime, OciLayoutBuilder, build_container_qemu_args,
    build_kvm_container_argv, build_qemu_img_container_argv, detect_runtime, package_oci_layout,
    verify_oci_layout,
};
use vaelimago_core::{ContainerExecConfig, ContainerRuntimeKind, GuestArch};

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
                .arg("version")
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
