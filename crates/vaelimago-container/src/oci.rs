//! Deterministic OCI image layout builder (`oci-layout`, `index.json`,
//! `blobs/sha256/*`) using `tar`, `flate2`, `sha2`, and
//! `neotales_oci_distribution::{Digest, OCI_IMAGE_INDEX, OCI_IMAGE_MANIFEST}`.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};

use flate2::{Compression, GzBuilder};
use neotales_oci_distribution::{Digest as OciDigest, OCI_IMAGE_INDEX, OCI_IMAGE_MANIFEST};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use vaelimago_core::GuestArch;

use crate::error::{ContainerError, Result};

const OCI_CONFIG_MEDIA_TYPE: &str = "application/vnd.oci.image.config.v1+json";
const OCI_LAYER_GZIP_MEDIA_TYPE: &str = "application/vnd.oci.image.layer.v1.tar+gzip";
const REPRODUCIBLE_TIMESTAMP: &str = "1970-01-01T00:00:00Z";

/// Deterministic OCI Image Layout builder producing `oci-layout`, `index.json`,
/// `blobs/sha256/*`, and a reproducible `<name>-<version>.oci.tar` archive.
#[derive(Debug, Clone)]
pub struct OciLayoutBuilder {
    name: String,
    version: String,
    os: String,
    arch: GuestArch,
    labels: BTreeMap<String, String>,
}

impl OciLayoutBuilder {
    /// Creates a new [`OciLayoutBuilder`] for `name:version` targeting `arch` on Linux.
    #[must_use]
    pub fn new(name: impl Into<String>, version: impl Into<String>, arch: GuestArch) -> Self {
        let name = name.into();
        let version = version.into();
        let mut labels = BTreeMap::new();
        labels.insert("org.opencontainers.image.title".to_owned(), name.clone());
        labels.insert(
            "org.opencontainers.image.version".to_owned(),
            version.clone(),
        );
        labels.insert("io.vaelimago.managed".to_owned(), "true".to_owned());
        Self {
            name,
            version,
            os: "linux".to_owned(),
            arch,
            labels,
        }
    }

    /// Overrides the OCI config `os` field (defaults to `"linux"`).
    #[must_use]
    pub fn with_os(mut self, os: impl Into<String>) -> Self {
        self.os = os.into();
        self
    }

    /// Merges custom OCI image config labels (preserving deterministic `BTreeMap` ordering).
    #[must_use]
    pub fn with_labels(mut self, extra: &BTreeMap<String, String>) -> Self {
        for (k, v) in extra {
            self.labels.insert(k.clone(), v.clone());
        }
        self
    }

    /// Packs a rootfs tar archive into an OCI layout directory and `<name>-<version>.oci.tar`.
    pub fn build_from_tar(&self, rootfs_tar: &Path, out_dir: &Path) -> Result<PathBuf> {
        let raw_tar = std::fs::read(rootfs_tar)?;
        self.build_from_tar_bytes(&raw_tar, out_dir)
    }

    /// Deterministically packs a rootfs directory tree into an OCI layout and `<name>-<version>.oci.tar`.
    pub fn build_from_dir(&self, rootfs_dir: &Path, out_dir: &Path) -> Result<PathBuf> {
        if !rootfs_dir.is_dir() {
            return Err(ContainerError::Validation(format!(
                "rootfs directory `{}` does not exist",
                rootfs_dir.display()
            )));
        }
        let raw_tar = pack_directory_deterministic_tar(rootfs_dir)?;
        self.build_from_tar_bytes(&raw_tar, out_dir)
    }

    /// Builds the OCI layout directory and reproducible `.oci.tar` archive from raw rootfs tar bytes.
    pub fn build_from_tar_bytes(&self, raw_tar: &[u8], out_dir: &Path) -> Result<PathBuf> {
        let layout_dir = out_dir.join(format!("{}-{}-oci", self.name, self.version));
        let blobs_dir = layout_dir.join("blobs").join("sha256");
        std::fs::create_dir_all(&blobs_dir)?;

        // 1. Compress rootfs tar deterministically (`mtime = 0`) and compute/verify SHA-256 digests.
        let mut gz_encoder = GzBuilder::new()
            .mtime(0)
            .write(Vec::new(), Compression::default());
        gz_encoder.write_all(raw_tar)?;
        let layer_gz = gz_encoder.finish()?;

        let diff_id = verified_sha256_digest(raw_tar)?;
        let layer_digest = verified_sha256_digest(&layer_gz)?;
        std::fs::write(blobs_dir.join(layer_digest.encoded()), &layer_gz)?;

        // 2. OCI image config JSON blob.
        let oci_arch = match self.arch {
            GuestArch::X86_64 => "amd64",
            GuestArch::Aarch64 => "arm64",
        };
        let config_json = serde_json::to_vec_pretty(&json!({
            "created": REPRODUCIBLE_TIMESTAMP,
            "architecture": oci_arch,
            "os": self.os,
            "rootfs": {
                "type": "layers",
                "diff_ids": [diff_id.as_str()],
            },
            "config": {
                "Labels": self.labels,
            }
        }))
        .map_err(|e| ContainerError::Oci(e.to_string()))?;
        let config_digest = verified_sha256_digest(&config_json)?;
        std::fs::write(blobs_dir.join(config_digest.encoded()), &config_json)?;

        // 3. OCI image manifest blob.
        let manifest_json = serde_json::to_vec_pretty(&json!({
            "schemaVersion": 2,
            "mediaType": OCI_IMAGE_MANIFEST,
            "config": {
                "mediaType": OCI_CONFIG_MEDIA_TYPE,
                "digest": config_digest.as_str(),
                "size": config_json.len(),
            },
            "layers": [{
                "mediaType": OCI_LAYER_GZIP_MEDIA_TYPE,
                "digest": layer_digest.as_str(),
                "size": layer_gz.len(),
            }]
        }))
        .map_err(|e| ContainerError::Oci(e.to_string()))?;
        let manifest_digest = verified_sha256_digest(&manifest_json)?;
        std::fs::write(blobs_dir.join(manifest_digest.encoded()), &manifest_json)?;

        // 4. `oci-layout` and `index.json`.
        let oci_layout_bytes = b"{\"imageLayoutVersion\":\"1.0.0\"}\n";
        std::fs::write(layout_dir.join("oci-layout"), oci_layout_bytes)?;
        let index_json = serde_json::to_vec_pretty(&json!({
            "schemaVersion": 2,
            "mediaType": OCI_IMAGE_INDEX,
            "manifests": [{
                "mediaType": OCI_IMAGE_MANIFEST,
                "digest": manifest_digest.as_str(),
                "size": manifest_json.len(),
                "platform": {
                    "architecture": oci_arch,
                    "os": self.os,
                },
                "annotations": {
                    "org.opencontainers.image.ref.name": format!("{}:{}", self.name, self.version),
                }
            }]
        }))
        .map_err(|e| ContainerError::Oci(e.to_string()))?;
        std::fs::write(layout_dir.join("index.json"), &index_json)?;

        // 5. Bundle deterministic OCI layout tarball in sorted entry order with zeroed mtimes.
        let oci_tar_path = out_dir.join(format!("{}-{}.oci.tar", self.name, self.version));
        let tar_bytes = pack_directory_deterministic_tar(&layout_dir)?;
        let mut tar_file = File::create(&oci_tar_path)?;
        tar_file.write_all(&tar_bytes)?;

        Ok(oci_tar_path)
    }
}

/// Builds a reproducible OCI Image Layout directory + `.oci.tar` bundle from `rootfs_tar`.
pub fn package_oci_layout(
    rootfs_tar: &Path,
    out_dir: &Path,
    image_name: &str,
    version: &str,
    arch: GuestArch,
) -> vaelimago_core::Result<PathBuf> {
    OciLayoutBuilder::new(image_name, version, arch)
        .build_from_tar(rootfs_tar, out_dir)
        .map_err(Into::into)
}

/// Verifies an on-disk OCI Image Layout directory (`oci-layout`, `index.json`,
/// manifest media type, and all SHA-256 blob digests via `neotales_oci_distribution::Digest::verify`).
pub fn verify_oci_layout(layout_dir: &Path) -> Result<()> {
    let layout_marker: Value =
        serde_json::from_slice(&std::fs::read(layout_dir.join("oci-layout"))?)
            .map_err(|e| ContainerError::Oci(format!("invalid oci-layout JSON: {e}")))?;
    if layout_marker
        .get("imageLayoutVersion")
        .and_then(Value::as_str)
        != Some("1.0.0")
    {
        return Err(ContainerError::Oci(
            "oci-layout missing imageLayoutVersion `1.0.0`".to_owned(),
        ));
    }

    let index: Value = serde_json::from_slice(&std::fs::read(layout_dir.join("index.json"))?)
        .map_err(|e| ContainerError::Oci(format!("invalid index.json: {e}")))?;
    if let Some(mt) = index.get("mediaType").and_then(Value::as_str)
        && mt != OCI_IMAGE_INDEX
    {
        return Err(ContainerError::Oci(format!(
            "unexpected index.json mediaType `{mt}`"
        )));
    }

    let manifests = index
        .get("manifests")
        .and_then(Value::as_array)
        .ok_or_else(|| ContainerError::Oci("index.json missing `manifests` array".to_owned()))?;
    if manifests.is_empty() {
        return Err(ContainerError::Oci(
            "index.json contains zero manifests".to_owned(),
        ));
    }

    for entry in manifests {
        let mt = entry
            .get("mediaType")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if mt != OCI_IMAGE_MANIFEST {
            return Err(ContainerError::Oci(format!(
                "unexpected manifest descriptor mediaType `{mt}`"
            )));
        }
        let manifest_bytes = read_verified_blob(layout_dir, entry)?;
        let manifest: Value = serde_json::from_slice(&manifest_bytes)
            .map_err(|e| ContainerError::Oci(format!("invalid manifest blob JSON: {e}")))?;
        if manifest.get("mediaType").and_then(Value::as_str) != Some(OCI_IMAGE_MANIFEST) {
            return Err(ContainerError::Oci(
                "manifest blob mediaType mismatch".to_owned(),
            ));
        }

        let config_desc = manifest.get("config").ok_or_else(|| {
            ContainerError::Oci("manifest missing `config` descriptor".to_owned())
        })?;
        let _ = read_verified_blob(layout_dir, config_desc)?;

        let layers = manifest
            .get("layers")
            .and_then(Value::as_array)
            .ok_or_else(|| ContainerError::Oci("manifest missing `layers` array".to_owned()))?;
        for layer in layers {
            let _ = read_verified_blob(layout_dir, layer)?;
        }
    }

    Ok(())
}

fn read_verified_blob(layout_dir: &Path, descriptor: &Value) -> Result<Vec<u8>> {
    let digest_str = descriptor
        .get("digest")
        .and_then(Value::as_str)
        .ok_or_else(|| ContainerError::Oci("descriptor missing `digest`".to_owned()))?;
    let digest = OciDigest::parse(digest_str)
        .map_err(|e| ContainerError::Oci(format!("invalid OCI digest `{digest_str}`: {e}")))?;
    let blob_path = layout_dir
        .join("blobs")
        .join(digest.algorithm().as_str())
        .join(digest.encoded());
    let bytes = std::fs::read(&blob_path)?;
    if let Some(expected_size) = descriptor.get("size").and_then(Value::as_u64)
        && bytes.len() as u64 != expected_size
    {
        return Err(ContainerError::Oci(format!(
            "blob `{digest_str}` size mismatch: expected {expected_size}, got {}",
            bytes.len()
        )));
    }
    digest.verify(&bytes).map_err(|e| {
        ContainerError::Oci(format!("blob `{digest_str}` failed digest check: {e}"))
    })?;
    Ok(bytes)
}

fn verified_sha256_digest(bytes: &[u8]) -> Result<OciDigest> {
    let raw_sha = Sha256::digest(bytes);
    let mut hex_str = String::with_capacity(64);
    for byte in raw_sha {
        let _ = write!(hex_str, "{byte:02x}");
    }
    let oci_digest = OciDigest::sha256(bytes);
    if oci_digest.encoded() != hex_str {
        return Err(ContainerError::Oci(
            "SHA-256 digest mismatch between sha2 and neotales-oci-distribution".to_owned(),
        ));
    }
    oci_digest
        .verify(bytes)
        .map_err(|e| ContainerError::Oci(format!("digest self-check failed: {e}")))?;
    Ok(oci_digest)
}

fn pack_directory_deterministic_tar(root: &Path) -> Result<Vec<u8>> {
    let mut entries: Vec<(String, PathBuf, bool)> = Vec::new();
    collect_entries(root, root, &mut entries)?;
    entries.sort_by(|a, b| a.0.cmp(&b.0));

    let mut builder = tar::Builder::new(Vec::new());
    for (rel_path, full_path, is_dir) in entries {
        let mut header = tar::Header::new_gnu();
        header.set_mtime(0);
        header.set_uid(0);
        header.set_gid(0);
        if is_dir {
            header.set_entry_type(tar::EntryType::Directory);
            header.set_size(0);
            header.set_mode(0o755);
            header.set_cksum();
            builder.append_data(&mut header, &rel_path, std::io::empty())?;
        } else {
            let data = std::fs::read(&full_path)?;
            header.set_entry_type(tar::EntryType::Regular);
            header.set_size(data.len() as u64);
            header.set_mode(file_mode(&full_path));
            header.set_cksum();
            builder.append_data(&mut header, &rel_path, data.as_slice())?;
        }
    }
    builder.finish()?;
    builder.into_inner().map_err(Into::into)
}

fn collect_entries(root: &Path, dir: &Path, out: &mut Vec<(String, PathBuf, bool)>) -> Result<()> {
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let meta = std::fs::symlink_metadata(&path)?;
        let rel = path
            .strip_prefix(root)
            .map_err(|e| ContainerError::Oci(e.to_string()))?;
        let rel_posix = rel
            .components()
            .map(|c| c.as_os_str().to_string_lossy())
            .collect::<Vec<_>>()
            .join("/");
        if rel_posix.is_empty() {
            continue;
        }
        if meta.is_dir() {
            out.push((rel_posix, path.clone(), true));
            collect_entries(root, &path, out)?;
        } else if meta.is_file() {
            out.push((rel_posix, path, false));
        }
    }
    Ok(())
}

#[cfg(unix)]
fn file_mode(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    if let Ok(meta) = std::fs::metadata(path)
        && (meta.permissions().mode() & 0o111) != 0
    {
        return 0o755;
    }
    0o644
}

#[cfg(not(unix))]
fn file_mode(_path: &Path) -> u32 {
    0o644
}
