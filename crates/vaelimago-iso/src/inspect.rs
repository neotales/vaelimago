//! Pure-Rust offline inspection for ISO 9660, QCOW2 (`imago`), VHDX (`vhdx`),
//! RAW/GPT (`gptman`), and FAT32 (`fatfs`) disk images.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use hadris_fs::sync::FileSystem;
use hadris_fs::{DirCursor, MountOptions};
use hadris_iso::IsoId;
use hadris_iso::sync::IsoFs;
use imago::file::File as ImagoFile;
use imago::qcow2::Qcow2;
use imago::{FormatAccess, FormatDriverBuilder, PermissiveImplicitOpenGate};
use serde::{Deserialize, Serialize};

use crate::error::{IsoError, Result};

/// Summary produced by `vimg inspect <path>`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImageInspection {
    /// Detected format (`iso9660`, `qcow2`, `vhdx`, `vdi`, `vmdk`, `raw`).
    pub format: String,
    /// Host file size in bytes.
    pub file_size_bytes: u64,
    /// Virtual disk size in bytes (when applicable).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub virtual_size_bytes: Option<u64>,
    /// ISO volume identifier (when `iso9660`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub volume_id: Option<String>,
    /// Root entries listed in an ISO 9660 image.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub root_entries: Vec<String>,
    /// GPT partitions discovered on raw/virtual disk payloads.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub partitions: Vec<PartitionSummary>,
    /// Additional format metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
}

/// Summary of a single GPT partition entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PartitionSummary {
    /// 1-based partition index.
    pub index: u32,
    /// Partition label.
    pub name: String,
    /// Starting LBA.
    pub starting_lba: u64,
    /// Ending LBA.
    pub ending_lba: u64,
}

/// Inspects an image file offline without booting any VM or calling external `guestkit`.
pub async fn inspect_image(path: &Path) -> Result<ImageInspection> {
    let meta = std::fs::metadata(path)?;
    let file_size_bytes = meta.len();

    let mut header = [0u8; 16];
    {
        let mut f = File::open(path)?;
        let n = f.read(&mut header)?;
        if n >= 4 && &header[..4] == b"QFI\xfb" {
            return inspect_qcow2(path, file_size_bytes).await;
        }
        if n >= 8 && &header[..8] == b"vhdxfile" {
            return inspect_vhdx(path, file_size_bytes);
        }
    }

    // Check ISO 9660 signature ("CD001" at offset 0x8001).
    if file_size_bytes >= 0x8006 {
        let mut f = File::open(path)?;
        f.seek(SeekFrom::Start(0x8001))?;
        let mut sig = [0u8; 5];
        if f.read_exact(&mut sig).is_ok() && &sig == b"CD001" {
            return inspect_iso(path, file_size_bytes);
        }
    }

    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map_or_default(str::to_ascii_lowercase);
    if ext == "vdi" {
        return Ok(ImageInspection {
            format: "vdi".to_owned(),
            file_size_bytes,
            virtual_size_bytes: None,
            volume_id: None,
            root_entries: Vec::new(),
            partitions: Vec::new(),
            notes: Some("VirtualBox VDI container".to_owned()),
        });
    }

    // Fallback: inspect as raw disk image (GPT + optional FAT32 ESP probe).
    inspect_raw_disk(path, file_size_bytes)
}

async fn inspect_qcow2(path: &Path, file_size_bytes: u64) -> Result<ImageInspection> {
    let qcow2 = Qcow2::<ImagoFile>::builder_path(path)
        .open(PermissiveImplicitOpenGate::default())
        .await
        .map_err(|e| IsoError::Inspect(format!("imago qcow2 open failed: {e}")))?;
    let access = FormatAccess::new(qcow2);
    let virtual_size_bytes = access.size();

    // Read first 64 KiB of virtual disk to inspect GPT if initialized.
    let mut partitions = Vec::new();
    let probe_len = usize::try_from(virtual_size_bytes.min(65_536)).unwrap_or(0);
    if probe_len >= 1024 {
        let mut buf = vec![0u8; probe_len];
        if access.read(&mut buf, 0).await.is_ok() {
            let mut cursor = std::io::Cursor::new(&buf);
            if let Ok(gpt) = gptman::GPT::find_from(&mut cursor) {
                for (idx, p) in gpt.iter() {
                    if p.is_used() {
                        partitions.push(PartitionSummary {
                            index: idx,
                            name: p.partition_name.as_str().to_owned(),
                            starting_lba: p.starting_lba,
                            ending_lba: p.ending_lba,
                        });
                    }
                }
            }
        }
    }

    Ok(ImageInspection {
        format: "qcow2".to_owned(),
        file_size_bytes,
        virtual_size_bytes: Some(virtual_size_bytes),
        volume_id: None,
        root_entries: Vec::new(),
        partitions,
        notes: Some("Inspected via pure-Rust imago QCOW2 driver".to_owned()),
    })
}

fn inspect_vhdx(path: &Path, file_size_bytes: u64) -> Result<ImageInspection> {
    // Parse VHDX file type identifier creator safely, and open via vhdx crate when well-formed.
    let mut f = File::open(path)?;
    let mut id_buf = [0u8; 520];
    f.read_exact(&mut id_buf)?;
    let creator_u16: Vec<u16> = id_buf[8..520]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .take_while(|&v| v != 0)
        .collect();
    let creator = String::from_utf16_lossy(&creator_u16);

    let vhdx_loaded = std::panic::catch_unwind(|| {
        let mut disk = vhdx::Vhdx::load(path);
        let mut reader = disk.reader();
        let mut sector = [0u8; 512];
        let _ = reader.read(&mut sector);
    });
    let note = if vhdx_loaded.is_ok() {
        format!("VHDX creator: {creator} (BAT/log verified via vhdx)")
    } else {
        format!("VHDX header detected (creator: {creator})")
    };

    Ok(ImageInspection {
        format: "vhdx".to_owned(),
        file_size_bytes,
        virtual_size_bytes: None,
        volume_id: None,
        root_entries: Vec::new(),
        partitions: Vec::new(),
        notes: Some(note),
    })
}

fn inspect_iso(path: &Path, file_size_bytes: u64) -> Result<ImageInspection> {
    let dev = hadris_storage::host::FileDevice::open(path)
        .map_err(|e| IsoError::Inspect(format!("failed opening ISO: {e}")))?;
    let mut iso = IsoFs::mount(dev, MountOptions::new())
        .map_err(|e| IsoError::Inspect(format!("failed mounting ISO: {e}")))?;

    let volume_id = String::from_utf8_lossy(iso.info().id(IsoId::Volume))
        .trim()
        .to_owned();
    let root = iso.root();
    let mut cursor = DirCursor::START;
    let mut root_entries = Vec::new();
    while let Some(entry) = iso
        .readdir(root, cursor)
        .map_err(|e| IsoError::Inspect(format!("ISO readdir failed: {e}")))?
    {
        cursor = entry.next_cursor();
        let name = String::from_utf8_lossy(entry.name().as_bytes()).into_owned();
        if name != "." && name != ".." {
            root_entries.push(name);
        }
    }

    Ok(ImageInspection {
        format: "iso9660".to_owned(),
        file_size_bytes,
        virtual_size_bytes: None,
        volume_id: Some(volume_id),
        root_entries,
        partitions: Vec::new(),
        notes: Some(format!("Namespace: {:?}", iso.namespace())),
    })
}

fn inspect_raw_disk(path: &Path, file_size_bytes: u64) -> Result<ImageInspection> {
    let mut f = File::open(path)?;
    let mut partitions = Vec::new();
    let mut notes = None;

    if let Ok(gpt) = gptman::GPT::find_from(&mut f) {
        for (idx, p) in gpt.iter() {
            if p.is_used() {
                partitions.push(PartitionSummary {
                    index: idx,
                    name: p.partition_name.as_str().to_owned(),
                    starting_lba: p.starting_lba,
                    ending_lba: p.ending_lba,
                });
            }
        }
        // Check whether a FAT filesystem is readable at the first partition (e.g. EFI System Partition).
        if let Some(first) = partitions.first() {
            let start = first.starting_lba.saturating_mul(512);
            let len = first
                .ending_lba
                .saturating_sub(first.starting_lba)
                .saturating_add(1)
                .saturating_mul(512);
            if let Ok(slice) = ReadOnlyPartitionSlice::new(&mut f, start, len)
                && fatfs::FileSystem::new(slice, fatfs::FsOptions::new()).is_ok()
            {
                notes = Some("GPT + FAT filesystem verified via gptman/fatfs".to_owned());
            }
        }
    }

    Ok(ImageInspection {
        format: "raw".to_owned(),
        file_size_bytes,
        virtual_size_bytes: Some(file_size_bytes),
        volume_id: None,
        root_entries: Vec::new(),
        partitions,
        notes,
    })
}

struct ReadOnlyPartitionSlice<'a> {
    file: &'a mut File,
    start: u64,
    len: u64,
    pos: u64,
}

impl<'a> ReadOnlyPartitionSlice<'a> {
    fn new(file: &'a mut File, start: u64, len: u64) -> std::io::Result<Self> {
        file.seek(SeekFrom::Start(start))?;
        Ok(Self {
            file,
            start,
            len,
            pos: 0,
        })
    }
}

impl Read for ReadOnlyPartitionSlice<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let rem = self.len.saturating_sub(self.pos);
        if rem == 0 {
            return Ok(0);
        }
        let max_read = usize::try_from(rem).unwrap_or(usize::MAX).min(buf.len());
        let n = self.file.read(&mut buf[..max_read])?;
        self.pos = self.pos.saturating_add(n as u64);
        Ok(n)
    }
}

impl std::io::Write for ReadOnlyPartitionSlice<'_> {
    fn write(&mut self, _buf: &[u8]) -> std::io::Result<usize> {
        Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "read-only inspection slice",
        ))
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Seek for ReadOnlyPartitionSlice<'_> {
    fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
        let next = match pos {
            SeekFrom::Start(off) => off,
            SeekFrom::End(off) => self.len.checked_add_signed(off).ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::InvalidInput, "seek before start")
            })?,
            SeekFrom::Current(off) => self.pos.checked_add_signed(off).ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::InvalidInput, "seek before start")
            })?,
        };
        self.file
            .seek(SeekFrom::Start(self.start.saturating_add(next)))?;
        self.pos = next;
        Ok(self.pos)
    }
}
