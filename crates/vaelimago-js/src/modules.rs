//! `HostModule` definitions (`vael:imago*`) registered in `vaeljs-lite-core`
//! exclusively for declarative configuration generation and secret pulling.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use vaelimago_core::{SecretRedactor, SecretStore, VaultResolver, validate_vault_uri};
use vaeljs_module_policy::host::{HostError, HostModule, HostValue};

/// Shared secret-resolution state accessed by `vael:imago/secrets` during JS evaluation.
#[derive(Clone)]
pub struct EvalSecretState {
    /// Vault resolver (supports `nv://` + `env://`).
    pub resolver: Arc<VaultResolver>,
    /// Collected secret values keyed by URI.
    pub store: Arc<Mutex<SecretStore>>,
    /// Redactor populated with every resolved secret.
    pub redactor: SecretRedactor,
}

impl EvalSecretState {
    /// Creates a new [`EvalSecretState`] with a [`VaultResolver`].
    #[must_use]
    pub fn new(resolver: VaultResolver, redactor: SecretRedactor) -> Self {
        Self::with_resolver(Arc::new(resolver), redactor)
    }

    /// Creates a new [`EvalSecretState`] backed by a shared [`Arc<VaultResolver>`].
    #[must_use]
    pub fn with_resolver(resolver: Arc<VaultResolver>, redactor: SecretRedactor) -> Self {
        Self {
            resolver,
            store: Arc::new(Mutex::new(SecretStore::new())),
            redactor,
        }
    }
}

/// Builds all `vael:imago*` [`HostModule`]s plus the internal capture hook used
/// by `eval.rs` to extract the evaluated `ImageConfig`.
#[must_use]
pub fn build_imago_host_modules(
    secrets: EvalSecretState,
    captured_export: Arc<Mutex<Option<HostValue>>>,
) -> Vec<HostModule> {
    vec![
        build_root_module(),
        build_kvm_module(),
        build_proxmox_module(),
        build_hyperv_module(),
        build_virtualbox_module(),
        build_container_module(),
        build_linux_module(),
        build_windows_module(),
        build_secrets_module(secrets),
        build_internal_capture_module(captured_export),
    ]
}

fn build_internal_capture_module(captured: Arc<Mutex<Option<HostValue>>>) -> HostModule {
    HostModule::new("vael:imago-internal").with_sync_fn("__capture", move |_ctx, args| {
        let val = args.into_iter().next().unwrap_or(HostValue::Undefined);
        if let Ok(mut guard) = captured.lock() {
            *guard = Some(val);
        }
        Ok(HostValue::Undefined)
    })
}

fn build_root_module() -> HostModule {
    HostModule::new("vael:imago")
        .with_sync_fn("defineImage", |_ctx, args| {
            let mut obj = expect_object_arg(&args, 0, "defineImage(config)")?;
            obj.entry("schemaVersion".to_owned())
                .or_insert_with(|| HostValue::String("v1".to_owned()));
            Ok(HostValue::Object(obj))
        })
        .with_sync_fn("execStep", |_ctx, args| {
            let id = expect_string_arg(&args, 0, "execStep(id, argv, options?)")?;
            let argv = expect_array_arg(&args, 1, "execStep(id, argv, options?)")?;
            let mut map = optional_object_arg(&args, 2)?;
            map.insert("id".to_owned(), HostValue::String(id));
            map.insert("kind".to_owned(), HostValue::String("exec".to_owned()));
            map.insert("argv".to_owned(), HostValue::Array(argv));
            Ok(HostValue::Object(map))
        })
        .with_sync_fn("shellStep", |_ctx, args| {
            let id = expect_string_arg(&args, 0, "shellStep(id, command, options?)")?;
            let command = expect_string_arg(&args, 1, "shellStep(id, command, options?)")?;
            let mut map = optional_object_arg(&args, 2)?;
            map.insert("id".to_owned(), HostValue::String(id));
            map.insert("kind".to_owned(), HostValue::String("shell".to_owned()));
            map.insert("command".to_owned(), HostValue::String(command));
            Ok(HostValue::Object(map))
        })
        .with_sync_fn("scriptStep", |_ctx, args| {
            let id = expect_string_arg(&args, 0, "scriptStep(id, options)")?;
            let mut map = expect_object_arg(&args, 1, "scriptStep(id, options)")?;
            if !map.contains_key("interpreter") {
                return Err(HostError::type_error(
                    "scriptStep(id, options): options.interpreter is required",
                ));
            }
            map.insert("id".to_owned(), HostValue::String(id));
            map.insert("kind".to_owned(), HostValue::String("script".to_owned()));
            Ok(HostValue::Object(map))
        })
        .with_sync_fn("bashStep", |_ctx, args| {
            build_script_shorthand_step(&args, "bashStep(id, scriptOrOptions, options?)", "bash")
        })
        .with_sync_fn("pwshStep", |_ctx, args| {
            build_script_shorthand_step(&args, "pwshStep(id, scriptOrOptions, options?)", "pwsh")
        })
        .with_sync_fn("pythonStep", |_ctx, args| {
            build_script_shorthand_step(
                &args,
                "pythonStep(id, scriptOrOptions, options?)",
                "python",
            )
        })
        .with_sync_fn("uploadStep", |_ctx, args| {
            let id = expect_string_arg(&args, 0, "uploadStep(id, source, destination, options?)")?;
            let source =
                expect_string_arg(&args, 1, "uploadStep(id, source, destination, options?)")?;
            let destination =
                expect_string_arg(&args, 2, "uploadStep(id, source, destination, options?)")?;
            let mut map = optional_object_arg(&args, 3)?;
            map.insert("id".to_owned(), HostValue::String(id));
            map.insert("kind".to_owned(), HostValue::String("upload".to_owned()));
            map.insert("source".to_owned(), HostValue::String(source));
            map.insert("destination".to_owned(), HostValue::String(destination));
            Ok(HostValue::Object(map))
        })
        .with_sync_fn("templateStep", |_ctx, args| {
            let id =
                expect_string_arg(&args, 0, "templateStep(id, source, destination, options?)")?;
            let source =
                expect_string_arg(&args, 1, "templateStep(id, source, destination, options?)")?;
            let destination =
                expect_string_arg(&args, 2, "templateStep(id, source, destination, options?)")?;
            let mut map = optional_object_arg(&args, 3)?;
            map.insert("id".to_owned(), HostValue::String(id));
            map.insert("kind".to_owned(), HostValue::String("template".to_owned()));
            map.insert("source".to_owned(), HostValue::String(source));
            map.insert("destination".to_owned(), HostValue::String(destination));
            Ok(HostValue::Object(map))
        })
        .with_sync_fn("rebootStep", |_ctx, args| {
            let id = expect_string_arg(&args, 0, "rebootStep(id, options?)")?;
            let mut map = optional_object_arg(&args, 1)?;
            map.insert("id".to_owned(), HostValue::String(id));
            map.insert("kind".to_owned(), HostValue::String("reboot".to_owned()));
            Ok(HostValue::Object(map))
        })
        .with_sync_fn("sealStep", |_ctx, args| {
            let id = match args.first() {
                None | Some(HostValue::Undefined) => "seal".to_owned(),
                Some(HostValue::String(s)) => s.clone(),
                Some(_) => {
                    return Err(HostError::type_error(
                        "sealStep(id?) expects an optional string id",
                    ));
                }
            };
            let mut map = BTreeMap::new();
            map.insert("id".to_owned(), HostValue::String(id));
            map.insert("kind".to_owned(), HostValue::String("seal".to_owned()));
            Ok(HostValue::Object(map))
        })
        .with_sync_fn("sshConfig", |_ctx, args| {
            let mut map = optional_object_arg(&args, 0)?;
            map.entry("authMode".to_owned())
                .or_insert_with(|| HostValue::String("ephemeral-cert".to_owned()));
            map.entry("hostCertVerification".to_owned())
                .or_insert(HostValue::Bool(true));
            Ok(HostValue::Object(map))
        })
        .with_sync_fn("sealConfig", |_ctx, args| {
            let mut map = optional_object_arg(&args, 0)?;
            map.entry("enabled".to_owned())
                .or_insert(HostValue::Bool(true));
            Ok(HostValue::Object(map))
        })
        .with_sync_fn("guestRuntime", |_ctx, args| {
            let mut map = optional_object_arg(&args, 0)?;
            map.entry("tool".to_owned())
                .or_insert_with(|| HostValue::String("vjs-lite".to_owned()));
            map.entry("keep".to_owned())
                .or_insert(HostValue::Bool(false));
            Ok(HostValue::Object(map))
        })
        .with_sync_fn("vjsStep", |_ctx, args| {
            let id = expect_string_arg(&args, 0, "vjsStep(id, scripts, options?)")?;
            let raw_scripts = expect_array_arg(&args, 1, "vjsStep(id, scripts, options?)")?;
            let mut normalized = Vec::with_capacity(raw_scripts.len());
            for item in raw_scripts {
                match item {
                    HostValue::String(s) => {
                        let mut m = BTreeMap::new();
                        if s.starts_with("gh:")
                            || s.starts_with("github:")
                            || s.starts_with("https://")
                            || s.starts_with("http://")
                            || s.starts_with("jsr:")
                        {
                            m.insert("source".to_owned(), HostValue::String("remote".to_owned()));
                            m.insert("specifier".to_owned(), HostValue::String(s));
                        } else {
                            m.insert("source".to_owned(), HostValue::String("local".to_owned()));
                            m.insert("path".to_owned(), HostValue::String(s));
                        }
                        normalized.push(HostValue::Object(m));
                    }
                    HostValue::Object(m) => normalized.push(HostValue::Object(m)),
                    _ => {
                        return Err(HostError::type_error(
                            "vjsStep scripts must be strings or GuestScriptEntry objects",
                        ));
                    }
                }
            }
            let mut map = optional_object_arg(&args, 2)?;
            map.insert("id".to_owned(), HostValue::String(id));
            map.insert("kind".to_owned(), HostValue::String("vjs".to_owned()));
            map.insert("scripts".to_owned(), HostValue::Array(normalized));
            Ok(HostValue::Object(map))
        })
        .with_sync_fn("vaelhearthStep", |_ctx, args| {
            let id = expect_string_arg(&args, 0, "vaelhearthStep(id, actions, options?)")?;
            let raw_actions = expect_array_arg(&args, 1, "vaelhearthStep(id, actions, options?)")?;
            let mut normalized = Vec::with_capacity(raw_actions.len());
            for item in raw_actions {
                match item {
                    HostValue::String(s) => {
                        let mut m = BTreeMap::new();
                        m.insert("action".to_owned(), HostValue::String("run".to_owned()));
                        m.insert("target".to_owned(), HostValue::String(s));
                        normalized.push(HostValue::Object(m));
                    }
                    HostValue::Object(m) => normalized.push(HostValue::Object(m)),
                    _ => {
                        return Err(HostError::type_error(
                            "vaelhearthStep actions must be strings or VaelhearthAction objects",
                        ));
                    }
                }
            }
            let mut map = optional_object_arg(&args, 2)?;
            map.insert("id".to_owned(), HostValue::String(id));
            map.insert(
                "kind".to_owned(),
                HostValue::String("vaelhearth".to_owned()),
            );
            map.insert("actions".to_owned(), HostValue::Array(normalized));
            Ok(HostValue::Object(map))
        })
}

fn build_kvm_module() -> HostModule {
    HostModule::new("vael:imago/kvm")
        .with_sync_fn("kvmIso", |_ctx, args| {
            let mut map = expect_object_arg(&args, 0, "kvmIso(options)")?;
            map.insert("type".to_owned(), HostValue::String("kvm".to_owned()));
            Ok(HostValue::Object(map))
        })
        .with_sync_fn("kvmCloudImage", |_ctx, args| {
            let mut map = expect_object_arg(&args, 0, "kvmCloudImage(options)")?;
            map.insert("type".to_owned(), HostValue::String("kvm".to_owned()));
            Ok(HostValue::Object(map))
        })
        .with_sync_fn("kvmContainer", |_ctx, args| {
            let mut map = expect_object_arg(&args, 0, "kvmContainer(options)")?;
            let mut exec = BTreeMap::new();
            exec.insert("mode".to_owned(), HostValue::String("container".to_owned()));
            if let Some(img) = map.remove("containerImage") {
                exec.insert("image".to_owned(), img);
            }
            if let Some(mount_kvm) = map.remove("mountKvm") {
                exec.insert("mountKvm".to_owned(), mount_kvm);
            }
            if let Some(priv_flag) = map.remove("privileged") {
                exec.insert("privileged".to_owned(), priv_flag);
            }
            map.insert("type".to_owned(), HostValue::String("kvm".to_owned()));
            map.insert("execution".to_owned(), HostValue::Object(exec));
            Ok(HostValue::Object(map))
        })
}

fn build_proxmox_module() -> HostModule {
    HostModule::new("vael:imago/proxmox")
        .with_sync_fn("proxmoxIso", |_ctx, args| {
            let mut map = expect_object_arg(&args, 0, "proxmoxIso(options)")?;
            map.insert("type".to_owned(), HostValue::String("proxmox".to_owned()));
            Ok(HostValue::Object(map))
        })
        .with_sync_fn("proxmoxCloudImage", |_ctx, args| {
            let mut map = expect_object_arg(&args, 0, "proxmoxCloudImage(options)")?;
            map.insert("type".to_owned(), HostValue::String("proxmox".to_owned()));
            Ok(HostValue::Object(map))
        })
}

fn build_hyperv_module() -> HostModule {
    HostModule::new("vael:imago/hyperv")
        .with_sync_fn("hypervIso", |_ctx, args| {
            let mut map = expect_object_arg(&args, 0, "hypervIso(options)")?;
            map.insert("type".to_owned(), HostValue::String("hyperv".to_owned()));
            Ok(HostValue::Object(map))
        })
        .with_sync_fn("hypervVhdx", |_ctx, args| {
            let mut map = expect_object_arg(&args, 0, "hypervVhdx(options)")?;
            map.insert("type".to_owned(), HostValue::String("hyperv".to_owned()));
            Ok(HostValue::Object(map))
        })
}

fn build_virtualbox_module() -> HostModule {
    HostModule::new("vael:imago/virtualbox")
        .with_sync_fn("virtualboxIso", |_ctx, args| {
            let mut map = expect_object_arg(&args, 0, "virtualboxIso(options)")?;
            map.insert(
                "type".to_owned(),
                HostValue::String("virtualbox".to_owned()),
            );
            Ok(HostValue::Object(map))
        })
        .with_sync_fn("virtualboxDisk", |_ctx, args| {
            let mut map = expect_object_arg(&args, 0, "virtualboxDisk(options)")?;
            map.insert(
                "type".to_owned(),
                HostValue::String("virtualbox".to_owned()),
            );
            Ok(HostValue::Object(map))
        })
}

fn build_container_module() -> HostModule {
    HostModule::new("vael:imago/container")
        .with_sync_fn("ociImage", |_ctx, args| {
            let mut map = expect_object_arg(&args, 0, "ociImage(options)")?;
            map.insert("type".to_owned(), HostValue::String("container".to_owned()));
            map.insert("mode".to_owned(), HostValue::String("oci".to_owned()));
            map.entry("outputFormat".to_owned())
                .or_insert_with(|| HostValue::String("oci-tar".to_owned()));
            Ok(HostValue::Object(map))
        })
        .with_sync_fn("rootfsToVm", |_ctx, args| {
            let mut map = expect_object_arg(&args, 0, "rootfsToVm(options)")?;
            map.insert("type".to_owned(), HostValue::String("container".to_owned()));
            map.insert(
                "mode".to_owned(),
                HostValue::String("rootfs-to-vm".to_owned()),
            );
            map.entry("outputFormat".to_owned())
                .or_insert_with(|| HostValue::String("qcow2".to_owned()));
            Ok(HostValue::Object(map))
        })
        .with_sync_fn("kvmInContainer", |_ctx, args| {
            let mut map = expect_object_arg(&args, 0, "kvmInContainer(options)")?;
            map.insert("type".to_owned(), HostValue::String("container".to_owned()));
            map.insert(
                "mode".to_owned(),
                HostValue::String("kvm-in-container".to_owned()),
            );
            map.entry("baseImage".to_owned()).or_insert_with(|| {
                HostValue::String("ghcr.io/neotales/vaelimago-builder:latest".to_owned())
            });
            map.entry("outputFormat".to_owned())
                .or_insert_with(|| HostValue::String("qcow2".to_owned()));
            Ok(HostValue::Object(map))
        })
}

fn build_linux_module() -> HostModule {
    HostModule::new("vael:imago/linux")
        .with_sync_fn("cloudInit", |_ctx, args| {
            let inner = optional_object_arg(&args, 0)?;
            let mut out = BTreeMap::new();
            out.insert("enabled".to_owned(), HostValue::Bool(true));
            out.insert("linux".to_owned(), HostValue::Object(inner));
            Ok(HostValue::Object(out))
        })
        .with_sync_fn("cloudInitUser", |_ctx, args| {
            let mut map = expect_object_arg(&args, 0, "cloudInitUser(options)")?;
            map.entry("lockPasswd".to_owned())
                .or_insert(HostValue::Bool(true));
            Ok(HostValue::Object(map))
        })
        .with_sync_fn("cloudInitFile", |_ctx, args| {
            let map = expect_object_arg(&args, 0, "cloudInitFile(options)")?;
            Ok(HostValue::Object(map))
        })
}

fn build_windows_module() -> HostModule {
    HostModule::new("vael:imago/windows")
        .with_sync_fn("windowsAutounattend", |_ctx, args| {
            let inner = optional_object_arg(&args, 0)?;
            let mut out = BTreeMap::new();
            out.insert("enabled".to_owned(), HostValue::Bool(true));
            out.insert("windows".to_owned(), HostValue::Object(inner));
            Ok(HostValue::Object(out))
        })
        .with_sync_fn("windowsUnattend", |_ctx, args| {
            let inner = optional_object_arg(&args, 0)?;
            let mut out = BTreeMap::new();
            out.insert("enabled".to_owned(), HostValue::Bool(true));
            out.insert("windows".to_owned(), HostValue::Object(inner));
            Ok(HostValue::Object(out))
        })
}

fn build_secrets_module(secrets: EvalSecretState) -> HostModule {
    HostModule::new("vael:imago/secrets")
        .with_sync_fn("secretRef", |_ctx, args| {
            let uri = expect_string_arg(&args, 0, "secretRef(uri)")?;
            validate_vault_uri(&uri).map_err(|e| HostError::type_error(e.to_string()))?;
            Ok(HostValue::String(uri))
        })
        .with_sync_fn("getSecret", move |_ctx, args| {
            let uri = expect_string_arg(&args, 0, "getSecret(uri)")?;
            validate_vault_uri(&uri).map_err(|e| HostError::type_error(e.to_string()))?;
            let mut store = secrets
                .store
                .lock()
                .map_err(|_| HostError::with_code("VIMG_SECRET_LOCK", "secret store poisoned"))?;
            let resolved = secrets
                .resolver
                .resolve_value(&uri, &mut store, &secrets.redactor)
                .map_err(|e| HostError::with_code("VIMG_SECRET_ERROR", e.to_string()))?;
            Ok(HostValue::String(resolved.as_str().to_owned()))
        })
}

fn build_script_shorthand_step(
    args: &[HostValue],
    sig: &str,
    default_interpreter: &str,
) -> Result<HostValue, HostError> {
    let id = expect_string_arg(args, 0, sig)?;
    let mut map = optional_object_arg(args, 2)?;
    match args.get(1) {
        Some(HostValue::String(inline)) => {
            map.insert("inline".to_owned(), HostValue::String(inline.clone()));
        }
        Some(HostValue::Object(src)) => {
            for (k, v) in src {
                map.entry(k.clone()).or_insert_with(|| v.clone());
            }
        }
        _ => {
            return Err(HostError::type_error(format!(
                "{sig}: argument 1 must be an inline script string or {{ path }} object"
            )));
        }
    }
    map.insert("id".to_owned(), HostValue::String(id));
    map.insert("kind".to_owned(), HostValue::String("script".to_owned()));
    map.entry("interpreter".to_owned())
        .or_insert_with(|| HostValue::String(default_interpreter.to_owned()));
    Ok(HostValue::Object(map))
}

fn expect_object_arg(
    args: &[HostValue],
    idx: usize,
    sig: &str,
) -> Result<BTreeMap<String, HostValue>, HostError> {
    match args.get(idx) {
        Some(HostValue::Object(map)) => Ok(map.clone()),
        _ => Err(HostError::type_error(format!(
            "{sig}: argument {idx} must be an object"
        ))),
    }
}

fn optional_object_arg(
    args: &[HostValue],
    idx: usize,
) -> Result<BTreeMap<String, HostValue>, HostError> {
    match args.get(idx) {
        None | Some(HostValue::Undefined | HostValue::Null) => Ok(BTreeMap::new()),
        Some(HostValue::Object(map)) => Ok(map.clone()),
        _ => Err(HostError::type_error(format!(
            "optional argument {idx} must be an object"
        ))),
    }
}

fn expect_string_arg(args: &[HostValue], idx: usize, sig: &str) -> Result<String, HostError> {
    match args.get(idx) {
        Some(HostValue::String(s)) => Ok(s.clone()),
        _ => Err(HostError::type_error(format!(
            "{sig}: argument {idx} must be a string"
        ))),
    }
}

fn expect_array_arg(
    args: &[HostValue],
    idx: usize,
    sig: &str,
) -> Result<Vec<HostValue>, HostError> {
    match args.get(idx) {
        Some(HostValue::Array(arr)) => Ok(arr.clone()),
        _ => Err(HostError::type_error(format!(
            "{sig}: argument {idx} must be an array"
        ))),
    }
}
