//! Integration tests for the `vimg` CLI binary (`vaelimago` crate).

#![forbid(unsafe_code)]

use std::io::Write;
use std::process::{Command, Stdio};

use tempfile::tempdir;
use vaelimago_core::{BuildResult, ConfigFormat, emit_artifact_bundle, parse_config};

fn vimg_bin() -> &'static str {
    env!("CARGO_BIN_EXE_vimg")
}

const SAMPLE_VTS: &str = r#"
import { defineImage, execStep, vjsStep, vaelhearthStep } from "vael:imago";
import { kvmCloudImage } from "vael:imago/kvm";
import { cloudInit } from "vael:imago/linux";

export default (ctx) => defineImage({
  name: ctx.vars.NAME || "cli-test-ubuntu",
  version: "1.0.0",
  os: "linux",
  arch: "x86_64",
  builder: kvmCloudImage({
    cloudImage: "/var/lib/images/ubuntu.img",
  }),
  seed: cloudInit({
    hostname: "cli-test",
  }),
  steps: [
    execStep("prep", ["echo", "ready"]),
    vjsStep("vjs-cfg", ["/tmp/local.ts"]),
    vaelhearthStep("vh-base", [{ action: "args", argv: ["os.harden", "--profile", "cis"] }]),
  ],
});
"#;

#[test]
fn cli_schema_types_render_validate_and_plan_work() {
    let tmp = tempdir().unwrap();

    // 1. schema
    let schema_path = tmp.path().join("schema.json");
    let out = Command::new(vimg_bin())
        .args(["schema", "--output"])
        .arg(&schema_path)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let schema_raw = std::fs::read_to_string(&schema_path).unwrap();
    assert!(schema_raw.contains("ImageConfig"));

    // 2. types
    let types_dir = tmp.path().join("types");
    let out = Command::new(vimg_bin())
        .args(["types", "--no-tsconfig", "--out"])
        .arg(&types_dir)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(types_dir.join("vael-imago.d.ts").is_file());

    // 3. render .vts -> JSON, YAML, TOML
    let vts_path = tmp.path().join("recipe.vts");
    std::fs::write(&vts_path, SAMPLE_VTS).unwrap();

    for (fmt, out_name) in [
        ("json", "out.json"),
        ("yaml", "out.yaml"),
        ("toml", "out.toml"),
    ] {
        let out_file = tmp.path().join(out_name);
        let out = Command::new(vimg_bin())
            .arg("render")
            .arg(&vts_path)
            .args(["--format", fmt, "--var", "NAME=smoke-ubuntu", "--output"])
            .arg(&out_file)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{fmt}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let rendered = std::fs::read_to_string(&out_file).unwrap();
        assert!(rendered.contains("smoke-ubuntu"));
    }

    // 4. validate rendered JSON via stdin `-`
    let json_raw = std::fs::read_to_string(tmp.path().join("out.json")).unwrap();
    let mut child = Command::new(vimg_bin())
        .args(["validate", "-", "--format", "json"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(json_raw.as_bytes())
        .unwrap();
    let res = child.wait_with_output().unwrap();
    assert!(
        res.status.success(),
        "{}",
        String::from_utf8_lossy(&res.stderr)
    );
    let stdout = String::from_utf8_lossy(&res.stdout);
    assert!(stdout.contains("valid: smoke-ubuntu@1.0.0"));

    // 5. plan --json + cache ls / prune
    let cache_dir = tmp.path().join("cache");
    let out = Command::new(vimg_bin())
        .arg("plan")
        .arg(&vts_path)
        .arg("--json")
        .arg("--cache-dir")
        .arg(&cache_dir)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let plan_stdout = String::from_utf8_lossy(&out.stdout);
    assert!(plan_stdout.contains("vjs-cfg"));
    assert!(plan_stdout.contains("CACHE_MISS"));

    let out = Command::new(vimg_bin())
        .args(["cache", "ls", "--cache-dir"])
        .arg(&cache_dir)
        .output()
        .unwrap();
    assert!(out.status.success());

    let out = Command::new(vimg_bin())
        .args(["cache", "prune", "--cache-dir"])
        .arg(&cache_dir)
        .output()
        .unwrap();
    assert!(out.status.success());
}

#[test]
fn cli_seed_render_iso_inspect_validate_keygen_and_verify() {
    let tmp = tempdir().unwrap();
    let vts_path = tmp.path().join("recipe.vts");
    std::fs::write(&vts_path, SAMPLE_VTS).unwrap();

    // 1. seed render
    let seed_dir = tmp.path().join("seed-files");
    let out = Command::new(vimg_bin())
        .args(["seed", "render"])
        .arg(&vts_path)
        .arg("--out")
        .arg(&seed_dir)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(seed_dir.join("user-data").is_file());
    assert!(seed_dir.join("meta-data").is_file());

    // 2. seed validate
    let out = Command::new(vimg_bin())
        .args(["seed", "validate"])
        .arg(seed_dir.join("user-data"))
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("cloud-init"));

    // 3. seed iso + inspect
    let iso_path = tmp.path().join("seed.iso");
    let out = Command::new(vimg_bin())
        .args(["seed", "iso"])
        .arg(&vts_path)
        .arg("--out")
        .arg(&iso_path)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(iso_path.is_file());

    let out = Command::new(vimg_bin())
        .arg("inspect")
        .arg(&iso_path)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let inspect_stdout = String::from_utf8_lossy(&out.stdout);
    assert!(inspect_stdout.contains("CIDATA"));

    // 4. keygen + verify signed bundle
    let secret_path = tmp.path().join("signing.key");
    let out = Command::new(vimg_bin())
        .args(["keygen", "--out-secret"])
        .arg(&secret_path)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let pubkey_hex = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    assert_eq!(pubkey_hex.len(), 64);

    // Render JSON config, attach signKeyPath, emit bundle, verify via `vimg verify`
    let rendered = Command::new(vimg_bin())
        .arg("render")
        .arg(&vts_path)
        .args(["--format", "json"])
        .output()
        .unwrap();
    let mut cfg = parse_config(
        &String::from_utf8_lossy(&rendered.stdout),
        ConfigFormat::Json,
    )
    .unwrap();
    cfg.artifacts.sign_key_path = Some(secret_path);

    let bundle_dir = tmp.path().join("bundle");
    let manifest_path = emit_artifact_bundle(
        &cfg,
        &BuildResult {
            artifacts: Vec::new(),
            sealed: true,
            target_ref: None,
            packages: Vec::new(),
        },
        &bundle_dir,
    )
    .unwrap();

    let out = Command::new(vimg_bin())
        .arg("verify")
        .arg(&manifest_path)
        .args(["--pubkey", &pubkey_hex])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("verified: cli-test-ubuntu@1.0.0"));
}
