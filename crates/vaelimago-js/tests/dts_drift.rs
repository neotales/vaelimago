//! Live runtime drift gate verifying 1:1 export parity between `vaelimago-dts`
//! (`EXPECTED_EXPORTS`) and `vael:imago*` `HostModule`s inside `vaeljs-lite-core`.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use vaelimago_core::{SecretRedactor, VaultResolver};
use vaelimago_dts::EXPECTED_EXPORTS;
use vaelimago_js::{EvalSecretState, build_imago_host_modules};
use vaeljs_lite_core::{Runtime, RuntimeOptions};
use vaeljs_module_policy::host::{HostModule, HostValue};

#[test]
fn dts_exports_match_live_vaeljs_host_modules() {
    let secret_state = EvalSecretState::new(VaultResolver::new(), SecretRedactor::new());
    let captured = Arc::new(Mutex::new(None));
    let mut modules = build_imago_host_modules(secret_state, captured);

    let observed: Arc<Mutex<BTreeMap<String, Vec<String>>>> = Arc::new(Mutex::new(BTreeMap::new()));
    let observed_ref = Arc::clone(&observed);

    modules.push(HostModule::new("vael:imago-drift-probe").with_sync_fn(
        "record",
        move |_ctx, args| {
            let spec = args[0].as_str().unwrap().to_owned();
            let keys: Vec<String> = args[1]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v.as_str().unwrap().to_owned())
                .collect();
            observed_ref.lock().unwrap().insert(spec, keys);
            Ok(HostValue::Undefined)
        },
    ));

    let mut rt = Runtime::with_options(RuntimeOptions::new().with_host_modules(modules))
        .expect("init runtime");

    let mut script = String::from("import { record } from 'vael:imago-drift-probe';\n");
    for (idx, contract) in EXPECTED_EXPORTS.iter().enumerate() {
        use std::fmt::Write;
        let _ = writeln!(script, "import * as m{idx} from '{}';", contract.specifier);
        let _ = writeln!(
            script,
            "record('{}', Object.keys(m{idx}).sort());",
            contract.specifier
        );
    }

    rt.run_source("drift_check.mjs", &script)
        .expect("run drift check");

    let map = observed.lock().unwrap();
    for contract in EXPECTED_EXPORTS {
        let actual = map
            .get(contract.specifier)
            .unwrap_or_else(|| panic!("missing observed module {}", contract.specifier));
        let mut expected: Vec<String> = contract.exports.iter().map(|s| (*s).to_owned()).collect();
        expected.sort();
        assert_eq!(
            actual, &expected,
            "export drift detected for {}",
            contract.specifier
        );
    }
}
