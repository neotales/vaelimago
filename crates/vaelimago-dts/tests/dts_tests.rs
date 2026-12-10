//! Tests for `vaelimago-dts`.

use tempfile::TempDir;
use vaelimago_dts::{EXPECTED_EXPORTS, VAEL_IMAGO_DTS, emit_types_dir};

#[test]
fn dts_declares_every_expected_module_and_export() {
    for contract in EXPECTED_EXPORTS {
        let needle = format!("declare module \"{}\"", contract.specifier);
        assert!(
            VAEL_IMAGO_DTS.contains(&needle),
            "missing module declaration for {}",
            contract.specifier
        );
        for export_name in contract.exports {
            let fn_decl = format!("export function {export_name}");
            assert!(
                VAEL_IMAGO_DTS.contains(&fn_decl),
                "missing export `{export_name}` in {}",
                contract.specifier
            );
        }
    }
}

#[test]
fn emit_types_dir_writes_imago_and_vael_lite_declarations() {
    let dir = TempDir::new().unwrap();
    let types_dir = dir.path().join(".vimg").join("types");
    emit_types_dir(&types_dir, Some(dir.path())).unwrap();

    assert!(types_dir.join("vael-imago.d.ts").is_file());
    assert!(types_dir.join("globals.d.ts").is_file());
    assert!(dir.path().join("tsconfig.json").is_file());
}
