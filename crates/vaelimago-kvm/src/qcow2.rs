//! `qemu-img` wrapper (`QemuImg`) backed by `neotales_exec::Command` for
//! creating disks, creating QCOW2 backing-file overlays, converting/flattening
//! images, and parsing `qemu-img info --output=json` metadata.

use std::path::Path;

use neotales_exec::{Command, which};
use serde::{Deserialize, Serialize};
use vaelimago_core::{DiskFormat, Result};

use crate::error::KvmError;

/// Parsed JSON metadata returned by `qemu-img info --output=json`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct QemuImgInfo {
    /// Virtual disk capacity in bytes.
    #[serde(rename = "virtual-size")]
    pub virtual_size: u64,
    /// Allocated host disk size in bytes.
    #[serde(rename = "actual-size", default)]
    pub actual_size: u64,
    /// Disk format name (`qcow2`, `raw`, `vdi`, `vmdk`, `vhdx`, etc.).
    pub format: String,
    /// Backing file path when this image is a QCOW2 overlay.
    #[serde(rename = "backing-filename", default)]
    pub backing_filename: Option<String>,
    /// Image filename reported by `qemu-img`.
    #[serde(default)]
    pub filename: Option<String>,
}

/// Wrapper around the host `qemu-img` CLI using literal argv (`neotales_exec::Command`).
#[derive(Debug, Clone)]
pub struct QemuImg {
    binary: String,
}

impl Default for QemuImg {
    fn default() -> Self {
        Self::new()
    }
}

impl QemuImg {
    /// Creates a [`QemuImg`] wrapper targeting `qemu-img` in `PATH`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            binary: "qemu-img".to_owned(),
        }
    }

    /// Creates a [`QemuImg`] wrapper using a custom executable path or name.
    #[must_use]
    pub fn with_binary(binary: impl Into<String>) -> Self {
        Self {
            binary: binary.into(),
        }
    }

    /// Returns whether the configured `qemu-img` executable is available on `PATH`.
    #[must_use]
    pub fn is_available(&self) -> bool {
        which(&self.binary).is_some()
    }

    /// Creates a blank virtual disk of `size_gb` GiB in `format`.
    pub fn create_disk(&self, path: &Path, size_gb: u32, format: DiskFormat) -> Result<()> {
        let size = format!("{size_gb}G");
        self.create_disk_with_size(path, &size, format)
    }

    /// Creates a blank virtual disk using an explicit `qemu-img` size string (e.g. `"16M"`, `"20G"`).
    pub fn create_disk_with_size(&self, path: &Path, size: &str, format: DiskFormat) -> Result<()> {
        let cli_args = vec![
            "create".to_owned(),
            "-f".to_owned(),
            format.as_str().to_owned(),
            path.to_string_lossy().into_owned(),
            size.to_owned(),
        ];
        let _ = self.run(&cli_args)?;
        Ok(())
    }

    /// Creates a QCOW2 backing-file overlay pointing to `parent`, auto-detecting `parent`'s format.
    pub fn create_backing_overlay(&self, parent: &Path, overlay: &Path) -> Result<()> {
        let parent_format = self
            .info(parent)
            .map_or_else(|_| "qcow2".to_owned(), |info| info.format);
        self.create_backing_overlay_with_format_name(parent, &parent_format, overlay)
    }

    /// Creates a QCOW2 backing-file overlay with an explicit `DiskFormat` for `parent`.
    pub fn create_backing_overlay_with_format(
        &self,
        parent: &Path,
        parent_format: DiskFormat,
        overlay: &Path,
    ) -> Result<()> {
        self.create_backing_overlay_with_format_name(parent, parent_format.as_str(), overlay)
    }

    fn create_backing_overlay_with_format_name(
        &self,
        parent: &Path,
        parent_format: &str,
        overlay: &Path,
    ) -> Result<()> {
        let cli_args = vec![
            "create".to_owned(),
            "-f".to_owned(),
            "qcow2".to_owned(),
            "-b".to_owned(),
            parent.to_string_lossy().into_owned(),
            "-F".to_owned(),
            parent_format.to_owned(),
            overlay.to_string_lossy().into_owned(),
        ];
        let _ = self.run(&cli_args)?;
        Ok(())
    }

    /// Converts and optionally compresses (`-c` for QCOW2) `src` into `dst` in `format`.
    pub fn convert(
        &self,
        src: &Path,
        dst: &Path,
        format: DiskFormat,
        compress: bool,
    ) -> Result<()> {
        let mut cli_args = vec!["convert".to_owned()];
        if compress && format == DiskFormat::Qcow2 {
            cli_args.push("-c".to_owned());
        }
        cli_args.extend([
            "-O".to_owned(),
            format.as_str().to_owned(),
            src.to_string_lossy().into_owned(),
            dst.to_string_lossy().into_owned(),
        ]);
        let _ = self.run(&cli_args)?;
        Ok(())
    }

    /// Inspects `path` via `qemu-img info --output=json` and returns structured metadata.
    pub fn info(&self, path: &Path) -> Result<QemuImgInfo> {
        let cli_args = vec![
            "info".to_owned(),
            "--output=json".to_owned(),
            path.to_string_lossy().into_owned(),
        ];
        let stdout = self.run(&cli_args)?;
        serde_json::from_slice::<QemuImgInfo>(&stdout).map_err(|e| {
            KvmError::QemuImgParse(format!("failed parsing qemu-img JSON info: {e}")).into()
        })
    }

    fn run(&self, cli_args: &[String]) -> Result<Vec<u8>> {
        if !self.is_available() {
            return Err(KvmError::QemuImgMissing(format!(
                "`{}` binary not found in PATH",
                self.binary
            ))
            .into());
        }
        let out = Command::new(&self.binary)
            .args(cli_args)
            .output()
            .map_err(|e| KvmError::QemuImgExec(format!("{} launch failed: {e}", self.binary)))?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            let stdout = String::from_utf8_lossy(&out.stdout);
            return Err(KvmError::QemuImgFailed {
                exit_code: out.status.code(),
                output: format!("{stderr} {stdout}").trim().to_owned(),
            }
            .into());
        }
        Ok(out.stdout)
    }
}
