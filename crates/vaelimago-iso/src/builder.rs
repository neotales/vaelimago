//! Pure-Rust deterministic ISO 9660 + Joliet + Rock Ridge builder (`hadris-iso`)
//! and directory renderer for `cloud-init` / Windows `Autounattend` seed payloads.

use std::collections::BTreeMap;
use std::path::Path;

use hadris_fs::{Content, Node, Tree};
use hadris_iso::{IsoId, IsoLevel, IsoOptions};
use hadris_storage::{BlockSize, MemDevice};
use sha2::{Digest, Sha256};

use vaelimago_core::{GuestOs, ImageConfig};
use vaelimago_ssh::EphemeralBuildIdentity;

use crate::error::{IsoError, Result};
use crate::nocloud::{build_nocloud_seed, nocloud_files};
use crate::windows::{WINDOWS_SEED_VOLUME_LABEL, build_windows_seed, windows_seed_file_map};

/// Volume label required by `cloud-init` `NoCloud` datasource.
pub const NOCLOUD_VOLUME_LABEL: &str = "CIDATA";

/// Result of writing a seed ISO to disk or memory.
#[derive(Debug, Clone)]
pub struct BuiltIso {
    /// Raw ISO 9660 bytes (when built in memory).
    pub bytes: Vec<u8>,
    /// Lowercase SHA-256 hex digest.
    pub sha256: String,
    /// Volume identifier written to primary & Joliet volume descriptors.
    pub volume_id: String,
}

/// Builds a pure-Rust deterministic ISO 9660 image (`Joliet` + `Rock Ridge` + `Level 3`)
/// containing `files` (`relative/path -> bytes`).
pub fn build_iso_bytes(volume_id: &str, files: &BTreeMap<String, Vec<u8>>) -> Result<BuiltIso> {
    let mut tree = Tree::new();
    for (rel_path, content) in files {
        let normalized = rel_path.trim_start_matches('/');
        tree.insert(normalized, Node::file(Content::bytes(content.clone())))
            .map_err(|e| IsoError::Iso(format!("failed inserting `{normalized}`: {e}")))?;
    }

    let options = IsoOptions::default()
        .with_id(IsoId::Volume, volume_id)
        .with_id(IsoId::Application, "VAELIMAGO")
        .with_level(IsoLevel::L3)
        .with_joliet()
        .with_rock_ridge();

    let planned = hadris_iso::plan(&tree, &options)
        .map_err(|e| IsoError::Iso(format!("ISO layout planning failed: {e}")))?;
    let total_bytes = usize::try_from(planned.size())
        .map_err(|_| IsoError::Iso("ISO image exceeds host usize".to_owned()))?;
    let block_size =
        BlockSize::new(2048).ok_or_else(|| IsoError::Iso("invalid block size 2048".to_owned()))?;

    let mut device = MemDevice::new(vec![0u8; total_bytes], block_size);
    let _report = hadris_iso::sync::write(&mut device, &tree, &options)
        .map_err(|e| IsoError::Iso(format!("ISO write failed: {e}")))?;

    let bytes = device.into_inner();
    let sha256 = hex::encode(Sha256::digest(&bytes));
    Ok(BuiltIso {
        bytes,
        sha256,
        volume_id: volume_id.to_owned(),
    })
}

/// Collects all seed files (`volume_id`, `relative/path -> bytes`) for `config` and `identity`.
pub fn collect_seed_files_for_build(
    config: &ImageConfig,
    identity: &EphemeralBuildIdentity,
    build_id: &str,
) -> Result<(&'static str, BTreeMap<String, Vec<u8>>)> {
    let (volume_id, mut files) = match config.os {
        GuestOs::Windows => {
            let win_seed = build_windows_seed(config, identity)?;
            let mut map = windows_seed_file_map(&win_seed);
            if let Some(win_cfg) = &config.seed.windows {
                if let Some(msi_path) = &win_cfg.openssh_msi_path
                    && msi_path.is_file()
                {
                    map.insert(
                        "vimg/OpenSSH-Win64.msi".to_owned(),
                        std::fs::read(msi_path)?,
                    );
                }
                for (dest_name, src_path) in &win_cfg.extra_files {
                    let clean = dest_name.trim_start_matches('/');
                    if dest_name.contains('\\')
                        || clean.is_empty()
                        || clean.split('/').any(|seg| seg.is_empty() || seg == "..")
                    {
                        return Err(IsoError::Iso(format!(
                            "invalid extra_files relative path `{dest_name}`"
                        )));
                    }
                    if !src_path.is_file() {
                        return Err(IsoError::Iso(format!(
                            "extra_files source `{}` does not exist or is not a file",
                            src_path.display()
                        )));
                    }
                    map.insert(format!("vimg/extra/{clean}"), std::fs::read(src_path)?);
                }
            }
            (WINDOWS_SEED_VOLUME_LABEL, map)
        }
        GuestOs::Linux | GuestOs::Freebsd | GuestOs::Openbsd => {
            let nocloud = build_nocloud_seed(config, identity, build_id)?;
            (NOCLOUD_VOLUME_LABEL, nocloud_files(&nocloud))
        }
    };

    files.insert(
        ".vimg-seed-meta.json".to_owned(),
        serde_json::to_vec_pretty(&serde_json::json!({
            "buildId": build_id,
            "imageName": config.name,
            "os": config.os,
            "arch": config.arch,
            "hostCertVerification": config.ssh.host_cert_verification,
        }))
        .unwrap_or_default(),
    );

    Ok((volume_id, files))
}

/// Renders all generated seed files (`user-data`/`meta-data` or `Autounattend.xml`/`bootstrap.ps1`)
/// directly to `out_dir` for inspection or external tooling (`vimg seed render`).
pub fn render_seed_to_dir(
    config: &ImageConfig,
    identity: &EphemeralBuildIdentity,
    build_id: &str,
    out_dir: &Path,
) -> Result<Vec<String>> {
    let (_volume_id, files) = collect_seed_files_for_build(config, identity, build_id)?;
    let mut written = Vec::with_capacity(files.len());
    for (rel, bytes) in files {
        let dest = out_dir.join(&rel);
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&dest, bytes)?;
        written.push(rel);
    }
    Ok(written)
}

/// Builds the appropriate seed ISO (`CIDATA` for Linux/BSD, `VIMG_SEED` for Windows)
/// and writes it to `output_path`, returning its SHA-256 digest and volume ID.
pub fn write_seed_iso_for_build(
    config: &ImageConfig,
    identity: &EphemeralBuildIdentity,
    build_id: &str,
    output_path: &Path,
) -> Result<BuiltIso> {
    let (volume_id, files) = collect_seed_files_for_build(config, identity, build_id)?;
    let built = build_iso_bytes(volume_id, &files)?;
    if let Some(parent) = output_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(output_path, &built.bytes)?;
    Ok(built)
}
