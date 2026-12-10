//! Pure-Rust seed ISO builder (`CIDATA` `NoCloud` + Windows `VIMG_SEED`),
//! seed render/validation tooling, and offline disk image inspector
//! (`hadris-iso`, `imago`, `gptman`, `fatfs`, `vhdx`).

pub mod builder;
pub mod error;
pub mod inspect;
pub mod nocloud;
pub mod validate;
pub mod windows;

pub use builder::{
    BuiltIso, NOCLOUD_VOLUME_LABEL, build_iso_bytes, collect_seed_files_for_build,
    render_seed_to_dir, write_seed_iso_for_build,
};
pub use error::{IsoError, Result};
pub use inspect::{ImageInspection, PartitionSummary, inspect_image};
pub use nocloud::{NoCloudSeed, build_nocloud_seed, nocloud_files};
pub use validate::{SeedFileKind, SeedValidationReport, validate_seed_file};
pub use windows::{
    WINDOWS_SEED_VOLUME_LABEL, WindowsSeedFiles, build_windows_seed,
    generate_ephemeral_build_password, windows_seed_file_map,
};
