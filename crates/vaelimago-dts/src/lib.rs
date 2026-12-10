//! Zero-engine TypeScript declarations (`.d.ts`) and export contracts for
//! `vael:imago*` configuration recipe modules.

use std::fs;
use std::io;
use std::path::Path;

use vaeljs_dts::Profile;

/// Embedded `.d.ts` source declaring all `vael:imago*` modules.
pub const VAEL_IMAGO_DTS: &str = include_str!("../dts/vael-imago.d.ts");

/// Expected runtime export surface for one `vael:imago*` module.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImagoModuleContract {
    /// Canonical `vael:imago*` module specifier.
    pub specifier: &'static str,
    /// Sorted list of value exports expected on `Object.keys(mod)`.
    pub exports: &'static [&'static str],
}

/// Authoritative export contract tested against live `vaeljs-lite-core` runtime.
pub const EXPECTED_EXPORTS: &[ImagoModuleContract] = &[
    ImagoModuleContract {
        specifier: "vael:imago",
        exports: &[
            "bashStep",
            "defineImage",
            "execStep",
            "guestRuntime",
            "pwshStep",
            "pythonStep",
            "rebootStep",
            "scriptStep",
            "sealConfig",
            "sealStep",
            "shellStep",
            "sshConfig",
            "templateStep",
            "uploadStep",
            "vaelhearthStep",
            "vjsStep",
        ],
    },
    ImagoModuleContract {
        specifier: "vael:imago/kvm",
        exports: &["kvmCloudImage", "kvmContainer", "kvmIso"],
    },
    ImagoModuleContract {
        specifier: "vael:imago/proxmox",
        exports: &["proxmoxCloudImage", "proxmoxIso"],
    },
    ImagoModuleContract {
        specifier: "vael:imago/hyperv",
        exports: &["hypervIso", "hypervVhdx"],
    },
    ImagoModuleContract {
        specifier: "vael:imago/virtualbox",
        exports: &["virtualboxDisk", "virtualboxIso"],
    },
    ImagoModuleContract {
        specifier: "vael:imago/container",
        exports: &["kvmInContainer", "ociImage", "rootfsToVm"],
    },
    ImagoModuleContract {
        specifier: "vael:imago/linux",
        exports: &["cloudInit", "cloudInitFile", "cloudInitUser"],
    },
    ImagoModuleContract {
        specifier: "vael:imago/windows",
        exports: &["windowsAutounattend", "windowsUnattend"],
    },
    ImagoModuleContract {
        specifier: "vael:imago/secrets",
        exports: &["getSecret", "secretRef"],
    },
];

/// Writes `.vimg/types/` (both `vaeljs-dts` Lite declarations and `vael-imago.d.ts`),
/// plus an optional `tsconfig.json` projecting `vael:imago*` and `.vts` `IntelliSense`.
pub fn emit_types_dir(out_dir: &Path, write_tsconfig_root: Option<&Path>) -> io::Result<()> {
    fs::create_dir_all(out_dir)?;
    Profile::Lite.write_types_dir(out_dir)?;
    fs::write(out_dir.join("vael-imago.d.ts"), VAEL_IMAGO_DTS)?;

    if let Some(root) = write_tsconfig_root {
        let rel_dir = out_dir
            .strip_prefix(root)
            .unwrap_or(out_dir)
            .to_string_lossy()
            .replace('\\', "/");
        let tsconfig = serde_json::json!({
            "compilerOptions": {
                "target": "ES2023",
                "module": "ESNext",
                "moduleResolution": "bundler",
                "strict": true,
                "checkJs": true,
                "allowImportingTsExtensions": true,
                "noEmit": true,
                "types": [],
                "paths": {
                    "vael:imago": [format!("./{rel_dir}/vael-imago.d.ts")],
                    "vael:imago/*": [format!("./{rel_dir}/vael-imago.d.ts")],
                    "vael:*": [format!("./{rel_dir}/vael/*.d.ts")],
                }
            },
            "include": ["./**/*.ts", "./**/*.vts", "./**/*.mts", "./**/*.js", format!("./{rel_dir}/**/*.d.ts")]
        });
        let text = serde_json::to_string_pretty(&tsconfig).map_err(io::Error::other)?;
        fs::write(root.join("tsconfig.json"), text)?;
    }

    Ok(())
}
