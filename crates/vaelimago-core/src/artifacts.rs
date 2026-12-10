//! Build manifest (`manifest.vimg.json`), `CHECKSUMS.txt`, `CycloneDX` 1.5 SBOM,
//! and detached Ed25519 `.sig` signing and verification.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use zeroize::Zeroizing;

use crate::config::{GuestArch, GuestOs, ImageConfig, SCHEMA_VERSION_V1};
use crate::driver::{BuildResult, PackageRecord};
use crate::error::{CoreError, Result};
use crate::secrets::SecretRedactor;

/// Manifest file name emitted alongside artifacts.
pub const MANIFEST_FILENAME: &str = "manifest.vimg.json";
/// Signature file name emitted alongside `manifest.vimg.json`.
pub const MANIFEST_SIG_FILENAME: &str = "manifest.vimg.json.sig";
/// Checksums file name.
pub const CHECKSUMS_FILENAME: &str = "CHECKSUMS.txt";
/// `CycloneDX` SBOM file name.
pub const SBOM_FILENAME: &str = "sbom.cdx.json";

/// Digest pair recorded for each artifact in `manifest.vimg.json`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ArtifactEntry {
    /// Relative or file name within the output directory.
    pub name: String,
    /// Format (`qcow2`, `raw`, `vhdx`, `ova`, `oci-tar`, etc.).
    pub format: String,
    /// Byte length.
    pub size_bytes: u64,
    /// Lowercase hex SHA-256 digest.
    pub sha256: String,
    /// Lowercase hex BLAKE3 digest.
    pub blake3: String,
}

/// Canonical signed build manifest (`manifest.vimg.json`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct BuildManifest {
    /// Schema version (`"v1"`).
    pub schema_version: String,
    /// Image name.
    pub name: String,
    /// Image version.
    pub version: String,
    /// Target builder kind.
    pub builder: String,
    /// Target OS.
    pub os: GuestOs,
    /// Target architecture.
    pub arch: GuestArch,
    /// Whether mandatory pre-seal sanitization ran.
    pub sealed: bool,
    /// RFC 3339 build completion timestamp.
    pub built_at: String,
    /// BLAKE3 digest of the sanitized `ImageConfig` inputs (secrets excluded).
    pub inputs_digest: String,
    /// Built artifact digests.
    pub artifacts: Vec<ArtifactEntry>,
    /// Optional target-specific coordinates (e.g. Proxmox template VMID).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_ref: Option<serde_json::Value>,
    /// Metadata labels.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub labels: BTreeMap<String, String>,
}

/// Computes `(sha256_hex, blake3_hex)` streamingly for a file.
pub fn hash_file(path: &Path) -> Result<(String, String)> {
    let mut file = File::open(path)?;
    let mut sha = Sha256::new();
    let mut b3 = blake3::Hasher::new();
    let mut buf = vec![0u8; 65_536];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        sha.update(&buf[..n]);
        b3.update(&buf[..n]);
    }
    Ok((
        hex::encode(sha.finalize()),
        b3.finalize().to_hex().to_string(),
    ))
}

/// Detached Ed25519 signature envelope stored in `.sig`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DetachedSignature {
    /// Signature algorithm (`"ed25519"`).
    pub algorithm: String,
    /// Hex-encoded Ed25519 public verifying key (32 bytes).
    pub public_key_hex: String,
    /// Base64-encoded Ed25519 signature (64 bytes) over canonical `manifest.vimg.json`.
    pub signature_b64: String,
}

/// Generates a fresh Ed25519 signing keypair `(secret_seed_hex, verifying_key_hex)`.
pub fn generate_signing_keypair() -> Result<(Zeroizing<String>, String)> {
    let mut seed = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *seed)
        .map_err(|e| CoreError::Artifact(format!("RNG failure generating signing key: {e}")))?;
    let sk = SigningKey::from_bytes(&seed);
    let pk_hex = hex::encode(sk.verifying_key().as_bytes());
    Ok((Zeroizing::new(hex::encode(*seed)), pk_hex))
}

/// Loads a 32-byte Ed25519 signing seed from hex or base64 text.
pub fn parse_signing_key(raw: &str) -> Result<SigningKey> {
    let trimmed = Zeroizing::new(raw.trim().to_owned());
    let bytes = if trimmed.len() == 64 && trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
        Zeroizing::new(
            hex::decode(trimmed.as_str())
                .map_err(|e| CoreError::Artifact(format!("invalid hex signing key: {e}")))?,
        )
    } else {
        Zeroizing::new(
            BASE64_STD
                .decode(trimmed.as_bytes())
                .map_err(|e| CoreError::Artifact(format!("invalid base64 signing key: {e}")))?,
        )
    };
    let arr: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| CoreError::Artifact("Ed25519 signing seed must be 32 bytes".to_owned()))?;
    Ok(SigningKey::from_bytes(&arr))
}

/// Emits `manifest.vimg.json`, optional `CHECKSUMS.txt`, optional `sbom.cdx.json`,
/// and optional detached `.sig` into `output_dir`.
pub fn emit_artifact_bundle(
    config: &ImageConfig,
    result: &BuildResult,
    output_dir: &Path,
) -> Result<PathBuf> {
    emit_artifact_bundle_redacted(config, result, output_dir, &SecretRedactor::new())
}

/// Emits `manifest.vimg.json`, optional `CHECKSUMS.txt`, optional `sbom.cdx.json`,
/// and optional detached `.sig` into `output_dir`, scrubbing registered secrets
/// before computing `inputsDigest`.
pub fn emit_artifact_bundle_redacted(
    config: &ImageConfig,
    result: &BuildResult,
    output_dir: &Path,
    redactor: &SecretRedactor,
) -> Result<PathBuf> {
    std::fs::create_dir_all(output_dir)?;

    let mut artifact_entries = Vec::with_capacity(result.artifacts.len());
    for art in &result.artifacts {
        let (sha256, blake3) = if art.path.is_file() {
            hash_file(&art.path)?
        } else {
            let meta = serde_json::to_vec(&art.path.to_string_lossy().as_ref())
                .map_err(|e| CoreError::Artifact(e.to_string()))?;
            (
                hex::encode(Sha256::digest(&meta)),
                blake3::hash(&meta).to_hex().to_string(),
            )
        };
        let name = art.path.file_name().map_or_else(
            || art.path.to_string_lossy().into_owned(),
            |n| n.to_string_lossy().into_owned(),
        );
        artifact_entries.push(ArtifactEntry {
            name,
            format: art.format.clone(),
            size_bytes: art.size_bytes,
            sha256,
            blake3,
        });
    }

    let config_json =
        serde_json::to_string(config).map_err(|e| CoreError::Artifact(e.to_string()))?;
    let scrubbed_config = redactor.redact(&config_json);
    let inputs_digest = blake3::hash(scrubbed_config.as_bytes())
        .to_hex()
        .to_string();
    let built_at = OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_owned());

    let manifest = BuildManifest {
        schema_version: SCHEMA_VERSION_V1.to_owned(),
        name: config.name.clone(),
        version: config.version.clone(),
        builder: config.builder.kind().to_owned(),
        os: config.os,
        arch: config.arch,
        sealed: result.sealed,
        built_at,
        inputs_digest,
        artifacts: artifact_entries.clone(),
        target_ref: result.target_ref.clone(),
        labels: config.labels.clone(),
    };

    let manifest_bytes =
        serde_json::to_vec_pretty(&manifest).map_err(|e| CoreError::Artifact(e.to_string()))?;
    let manifest_path = output_dir.join(MANIFEST_FILENAME);
    std::fs::write(&manifest_path, &manifest_bytes)?;

    if config.artifacts.checksums {
        let mut lines = String::new();
        for entry in &artifact_entries {
            use std::fmt::Write;
            let _ = writeln!(lines, "sha256:{}  {}", entry.sha256, entry.name);
            let _ = writeln!(lines, "blake3:{}  {}", entry.blake3, entry.name);
        }
        std::fs::write(output_dir.join(CHECKSUMS_FILENAME), lines)?;
    }

    if config.artifacts.emit_sbom {
        let sbom = render_cyclonedx_sbom(&manifest, &result.packages);
        let sbom_bytes =
            serde_json::to_vec_pretty(&sbom).map_err(|e| CoreError::Artifact(e.to_string()))?;
        std::fs::write(output_dir.join(SBOM_FILENAME), sbom_bytes)?;
    }

    if let Some(key_path) = &config.artifacts.sign_key_path {
        let raw_key = Zeroizing::new(std::fs::read_to_string(key_path)?);
        let sk = parse_signing_key(&raw_key)?;
        let sig = sk.sign(&manifest_bytes);
        let detached = DetachedSignature {
            algorithm: "ed25519".to_owned(),
            public_key_hex: hex::encode(sk.verifying_key().as_bytes()),
            signature_b64: BASE64_STD.encode(sig.to_bytes()),
        };
        let sig_bytes =
            serde_json::to_vec_pretty(&detached).map_err(|e| CoreError::Artifact(e.to_string()))?;
        std::fs::write(output_dir.join(MANIFEST_SIG_FILENAME), sig_bytes)?;
    }

    Ok(manifest_path)
}

fn render_cyclonedx_sbom(
    manifest: &BuildManifest,
    packages: &[PackageRecord],
) -> serde_json::Value {
    let components: Vec<serde_json::Value> = packages
        .iter()
        .map(|p| {
            serde_json::json!({
                "type": "library",
                "name": p.name,
                "version": p.version,
                "purl": format!("pkg:{}/{}@{}", p.ecosystem, p.name, p.version),
            })
        })
        .collect();

    serde_json::json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        "version": 1,
        "metadata": {
            "timestamp": manifest.built_at,
            "component": {
                "type": "operating-system",
                "name": manifest.name,
                "version": manifest.version,
            }
        },
        "components": components,
    })
}

/// Verifies `manifest.vimg.json`, every listed artifact's SHA-256 and BLAKE3 digests,
/// and (when `.sig` or `expected_pubkey_hex` is supplied) the Ed25519 signature.
pub fn verify_manifest_bundle(
    manifest_path: &Path,
    expected_pubkey_hex: Option<&str>,
) -> Result<BuildManifest> {
    let manifest_bytes = std::fs::read(manifest_path)?;
    let manifest: BuildManifest = serde_json::from_slice(&manifest_bytes)
        .map_err(|e| CoreError::Artifact(format!("invalid manifest JSON: {e}")))?;

    let dir = manifest_path
        .parent()
        .ok_or_else(|| CoreError::Artifact("manifest path has no parent directory".to_owned()))?;

    for entry in &manifest.artifacts {
        let rel = validate_artifact_rel_path(&entry.name)?;
        let art_path = dir.join(rel);
        if !art_path.is_file() {
            return Err(CoreError::Artifact(format!(
                "manifest artifact `{}` is missing or not a file",
                entry.name
            )));
        }
        let (sha256, blake3) = hash_file(&art_path)?;
        if sha256 != entry.sha256 {
            return Err(CoreError::Artifact(format!(
                "SHA-256 mismatch for `{}`: expected {}, got {}",
                entry.name, entry.sha256, sha256
            )));
        }
        if blake3 != entry.blake3 {
            return Err(CoreError::Artifact(format!(
                "BLAKE3 mismatch for `{}`: expected {}, got {}",
                entry.name, entry.blake3, blake3
            )));
        }
    }

    let sig_path = dir.join(MANIFEST_SIG_FILENAME);
    if sig_path.exists() || expected_pubkey_hex.is_some() {
        let sig_bytes = std::fs::read(&sig_path).map_err(|e| {
            CoreError::Artifact(format!(
                "missing or unreadable signature `{}`: {e}",
                sig_path.display()
            ))
        })?;
        let detached: DetachedSignature = serde_json::from_slice(&sig_bytes)
            .map_err(|e| CoreError::Artifact(format!("invalid signature JSON: {e}")))?;

        if detached.algorithm != "ed25519" {
            return Err(CoreError::Artifact(format!(
                "unsupported signature algorithm `{}`",
                detached.algorithm
            )));
        }
        if let Some(expected) = expected_pubkey_hex
            && !expected.eq_ignore_ascii_case(&detached.public_key_hex)
        {
            return Err(CoreError::Artifact(
                "manifest public key does not match expected verifying key".to_owned(),
            ));
        }

        let pk_bytes = hex::decode(&detached.public_key_hex)
            .map_err(|e| CoreError::Artifact(format!("invalid public key hex: {e}")))?;
        let pk_arr: [u8; 32] = pk_bytes
            .try_into()
            .map_err(|_| CoreError::Artifact("Ed25519 public key must be 32 bytes".to_owned()))?;
        let vk = VerifyingKey::from_bytes(&pk_arr)
            .map_err(|e| CoreError::Artifact(format!("invalid Ed25519 verifying key: {e}")))?;

        let sig_raw = BASE64_STD
            .decode(detached.signature_b64.as_bytes())
            .map_err(|e| CoreError::Artifact(format!("invalid signature base64: {e}")))?;
        let sig = Signature::from_slice(&sig_raw)
            .map_err(|e| CoreError::Artifact(format!("invalid Ed25519 signature bytes: {e}")))?;

        vk.verify(&manifest_bytes, &sig).map_err(|e| {
            CoreError::Artifact(format!("Ed25519 signature verification failed: {e}"))
        })?;
    }

    Ok(manifest)
}

fn validate_artifact_rel_path(name: &str) -> Result<&Path> {
    if name.is_empty() {
        return Err(CoreError::Artifact(
            "manifest artifact entry has empty name".to_owned(),
        ));
    }
    if name.contains('\\') {
        return Err(CoreError::Artifact(format!(
            "invalid artifact path `{name}`: backslashes are not permitted"
        )));
    }
    if name.as_bytes().get(1) == Some(&b':')
        && name.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
    {
        return Err(CoreError::Artifact(format!(
            "invalid artifact path `{name}`: drive prefixes are not permitted"
        )));
    }
    let rel = Path::new(name);
    let mut has_normal = false;
    for comp in rel.components() {
        match comp {
            std::path::Component::Normal(_) => has_normal = true,
            _ => {
                return Err(CoreError::Artifact(format!(
                    "invalid artifact path `{name}`: path traversal or non-relative component"
                )));
            }
        }
    }
    if !has_normal {
        return Err(CoreError::Artifact(format!(
            "invalid artifact path `{name}`: missing file name"
        )));
    }
    Ok(rel)
}
