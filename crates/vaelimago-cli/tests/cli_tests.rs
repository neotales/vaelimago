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

#[test]
fn cli_validates_all_example_recipes_and_configs() {
    let examples_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples");
    let mut paths: Vec<std::path::PathBuf> = std::fs::read_dir(&examples_dir)
        .expect("read examples dir")
        .filter_map(|entry| {
            let p = entry.ok()?.path();
            let ext = p.extension()?.to_str()?;
            matches!(ext, "vts" | "json" | "yaml" | "toml").then_some(p)
        })
        .collect();
    paths.sort();
    assert!(
        paths.len() >= 8,
        "expected at least 8 example files, found {}",
        paths.len()
    );

    for path in &paths {
        let out = Command::new(vimg_bin())
            .arg("validate")
            .arg(path)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "validate failed for {}: {}",
            path.display(),
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

#[test]
fn cli_seed_pipeline_works_for_linux_and_windows_examples() {
    let examples_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples");
    let tmp = tempdir().unwrap();

    // Linux (cloud-init CIDATA)
    let ubuntu_vts = examples_dir.join("ubuntu-kvm.vts");
    let linux_seed_dir = tmp.path().join("linux-seed");
    let out = Command::new(vimg_bin())
        .args(["seed", "render"])
        .arg(&ubuntu_vts)
        .arg("--out")
        .arg(&linux_seed_dir)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(linux_seed_dir.join("user-data").is_file());

    let out = Command::new(vimg_bin())
        .args(["seed", "validate"])
        .arg(linux_seed_dir.join("user-data"))
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let linux_iso = tmp.path().join("linux-seed.iso");
    let out = Command::new(vimg_bin())
        .args(["seed", "iso"])
        .arg(&ubuntu_vts)
        .arg("--out")
        .arg(&linux_iso)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let out = Command::new(vimg_bin())
        .arg("inspect")
        .arg(&linux_iso)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("CIDATA"));

    // Windows (Autounattend VIMG_SEED)
    let windows_vts = examples_dir.join("windows-hyperv.vts");
    let win_seed_dir = tmp.path().join("win-seed");
    let out = Command::new(vimg_bin())
        .args(["seed", "render"])
        .arg(&windows_vts)
        .arg("--out")
        .arg(&win_seed_dir)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(win_seed_dir.join("Autounattend.xml").is_file());

    let out = Command::new(vimg_bin())
        .args(["seed", "validate"])
        .arg(win_seed_dir.join("Autounattend.xml"))
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let win_iso = tmp.path().join("win-seed.iso");
    let out = Command::new(vimg_bin())
        .args(["seed", "iso"])
        .arg(&windows_vts)
        .arg("--out")
        .arg(&win_iso)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let out = Command::new(vimg_bin())
        .arg("inspect")
        .arg(&win_iso)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("VIMG_SEED"));
}

#[test]
fn cli_render_redacts_resolved_env_secret_by_default() {
    let tmp = tempdir().unwrap();
    let vts_path = tmp.path().join("secret-recipe.vts");
    std::fs::write(
        &vts_path,
        r#"
import { defineImage, execStep } from "vael:imago";
import { kvmCloudImage } from "vael:imago/kvm";
import { getSecret } from "vael:imago/secrets";

export default defineImage({
  name: "secret-render-test",
  version: "1.0.0",
  os: "linux",
  arch: "x86_64",
  builder: kvmCloudImage({
    cloudImage: "/var/lib/images/ubuntu.img",
  }),
  steps: [
    execStep("use-secret", ["echo", "ok"], {
      env: {
        RESOLVED_TOKEN: getSecret("env://VIMG_CLI_TEST_SECRET"),
      },
    }),
  ],
});
"#,
    )
    .unwrap();

    let secret_val = "super-secret-token-value-98765";

    // Default: redacted on stdout and on file output
    let out = Command::new(vimg_bin())
        .arg("render")
        .arg(&vts_path)
        .args(["--format", "json"])
        .env("VIMG_CLI_TEST_SECRET", secret_val)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(!stdout.contains(secret_val));
    assert!(stdout.contains("[REDACTED]"));

    let out_file = tmp.path().join("rendered.yaml");
    let out = Command::new(vimg_bin())
        .arg("render")
        .arg(&vts_path)
        .args(["--format", "yaml", "--output"])
        .arg(&out_file)
        .env("VIMG_CLI_TEST_SECRET", secret_val)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let file_contents = std::fs::read_to_string(&out_file).unwrap();
    assert!(!file_contents.contains(secret_val));
    assert!(file_contents.contains("[REDACTED]"));

    // Explicit opt-in: plaintext emitted
    let out = Command::new(vimg_bin())
        .arg("render")
        .arg(&vts_path)
        .args(["--format", "json", "--allow-plaintext-secrets"])
        .env("VIMG_CLI_TEST_SECRET", secret_val)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let plaintext_stdout = String::from_utf8_lossy(&out.stdout);
    assert!(plaintext_stdout.contains(secret_val));

    // Secrets containing newlines and quotes must be redacted across JSON, YAML, and TOML
    let escaped_secret = "line1\n\"quoted\"\\secret-xyz";
    for fmt in ["json", "yaml", "toml"] {
        let out = Command::new(vimg_bin())
            .arg("render")
            .arg(&vts_path)
            .args(["--format", fmt])
            .env("VIMG_CLI_TEST_SECRET", escaped_secret)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{fmt}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let rendered = String::from_utf8_lossy(&out.stdout);
        assert!(
            !rendered.contains("secret-xyz") && !rendered.contains("line1"),
            "escaped secret leaked in {fmt} render: {rendered}"
        );
        assert!(
            rendered.contains("[REDACTED]"),
            "missing [REDACTED] in {fmt} render: {rendered}"
        );
    }
}
