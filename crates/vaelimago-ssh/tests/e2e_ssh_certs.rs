//! End-to-end SSH certificate authentication, redaction, and reboot tests.

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, TcpListener};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use neotales_ssh::cert::UserCertificateTrust;
use neotales_ssh::session::{OwnedSessionRequest, SessionDecision, SessionEvent};
use neotales_ssh::{
    ServerAuthPolicy, ServerConfig, ServerSessions, SshClient, authenticate_server,
};
use vaelimago_core::{
    ArtifactConfig, BuilderConfig, GuestArch, GuestOs, GuestRuntimeSpec, GuestToolKind,
    ImageConfig, KvmBuilderConfig, ScriptInterpreter, SealConfig, SecretRedactor, SeedConfig,
    SshAuthMode, SshConfig, VaelhearthAction,
};
use vaelimago_ssh::{
    EphemeralBuildIdentity, GuestRuntimeManager, SshCommunicator, SshTarget,
    build_command_with_env, build_exec_command, build_script_file_command, build_shell_command,
    build_unix_seal_script_with_runtimes, build_vaelhearth_command, build_vjs_command,
    build_windows_seal_script_with_runtimes, format_remote_command, generate_ephemeral_x509,
    reboot_and_wait, resolve_local_tool_binary, staged_script_path,
};
use zeroize::Zeroizing;

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

#[test]
fn ephemeral_ssh_certs_and_pem_round_trip() {
    let id = EphemeralBuildIdentity::generate(
        "build-01",
        "vimg",
        &["admin".to_owned()],
        &["10.0.2.15".to_owned()],
        3600,
    )
    .expect("generate identity");

    let now = now_unix();
    let user_ca_blob = id.user_ca.public_key_blob().unwrap();
    let host_ca_blob = id.host_ca.public_key_blob().unwrap();

    id.user_cert
        .verify("vimg", now, &user_ca_blob)
        .expect("verify primary user principal");
    id.user_cert
        .verify("admin", now, &user_ca_blob)
        .expect("verify extra user principal");
    assert!(id.user_cert.verify("other", now, &user_ca_blob).is_err());

    id.guest_host_cert
        .verify("127.0.0.1", now, &host_ca_blob)
        .expect("verify localhost host cert");
    id.guest_host_cert
        .verify("10.0.2.15", now, &host_ca_blob)
        .expect("verify guest IP host cert");

    // Verify OpenSSH v1 PEM private key round-trips cleanly through neotales_ssh SshClientBuilder::identity_file.
    let pem = id.guest_host_key.to_openssh_pem().expect("PEM encode");
    assert!(pem.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----\n"));
    let tmp = tempfile::NamedTempFile::new().expect("temp key file");
    std::fs::write(tmp.path(), pem.as_bytes()).expect("write pem");
    let _builder = SshClient::builder()
        .identity_file(tmp.path())
        .expect("neotales-ssh identity_file PEM parse");

    // Verify ephemeral X.509 cert via neotales-x509.
    let (cert_pem, key_pem) = generate_ephemeral_x509("vaelimago.local", 3600).expect("x509");
    assert!(cert_pem.contains("BEGIN CERTIFICATE"));
    assert!(key_pem.contains("BEGIN PRIVATE KEY"));
}

#[tokio::test]
async fn e2e_ssh_certificate_auth_exec_redaction_and_reboot() {
    let identity = EphemeralBuildIdentity::generate("e2e", "vimg", &[], &[], 3600)
        .expect("ephemeral identity");

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
    let addr = listener.local_addr().unwrap();

    let identity_srv = identity.clone();
    let server_host_cert = identity.guest_host_cert.wire_blob.clone();
    let user_ca_blob = identity.user_ca.public_key_blob().unwrap();
    let conn_counter = Arc::new(AtomicUsize::new(0));
    let conn_counter_srv = Arc::clone(&conn_counter);

    let server_handle = std::thread::spawn(move || {
        // Expect 3 connections:
        // 1. exec with secret redaction
        // 2. read_boot_id (boot-1) + reboot command
        // 3. post-reboot read_boot_id (boot-2)
        for _ in 0..5 {
            let Ok((stream, _)) = listener.accept() else {
                break;
            };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            let n = conn_counter_srv.fetch_add(1, Ordering::SeqCst);

            let cfg = ServerConfig::new(identity_srv.guest_host_key.to_ssh_signer())
                .with_host_certificate(&server_host_cert)
                .expect("host cert");
            let Ok(mut transport) = cfg.accept(stream) else {
                continue;
            };

            let trust = UserCertificateTrust::new(&user_ca_blob, now_unix, |username, _| {
                (username == "vimg").then(|| "vimg".to_owned())
            });
            let policy = ServerAuthPolicy::new(4)
                .expect("policy")
                .with_user_certificate_trust(trust);
            if authenticate_server(&mut transport, &policy).is_err()
                || !transport.is_authenticated()
            {
                continue;
            }

            let mut sessions =
                ServerSessions::with_policy(transport, |_| SessionDecision::accept(0));
            loop {
                match sessions.dispatch_one() {
                    Ok(SessionEvent::Request {
                        session,
                        accepted: true,
                        request: OwnedSessionRequest::Exec(cmd),
                        ..
                    }) => {
                        let cmd_str = String::from_utf8_lossy(&cmd);
                        let reply = if cmd_str.contains("boot_id") {
                            if n <= 2 {
                                b"boot-id-1111\n".to_vec()
                            } else {
                                b"boot-id-2222\n".to_vec()
                            }
                        } else if cmd_str.contains("reboot") {
                            b"rebooting\n".to_vec()
                        } else {
                            format!("ran:{cmd_str}").into_bytes()
                        };
                        let _ = sessions.send_data(session, &reply);
                        let _ = sessions.send_exit_status(session);
                        let _ = sessions.send_eof(session);
                        let _ = sessions.send_close(session);
                    }
                    Ok(SessionEvent::Close { .. }) | Err(_) => break,
                    Ok(_) => {}
                }
            }
        }
    });

    let redactor = SecretRedactor::new();
    let target = SshTarget {
        host: "127.0.0.1".to_owned(),
        port: addr.port(),
        username: "vimg".to_owned(),
        host_principal: "127.0.0.1".to_owned(),
        os: GuestOs::Linux,
        identity: identity.clone(),
        config: SshConfig {
            auth_mode: SshAuthMode::EphemeralCert,
            host_cert_verification: true,
            connect_timeout_secs: 10,
            command_timeout_secs: 10,
            ..SshConfig::default()
        },
    };
    let comm = SshCommunicator::new(target.clone(), redactor.clone());

    let mut secrets = BTreeMap::new();
    let secret_val = Zeroizing::new("secret-token-9988".to_owned());
    redactor.register(secret_val.as_str());
    secrets.insert("API_TOKEN".to_owned(), secret_val);

    let out = comm
        .exec_checked("echo ok", &BTreeMap::new(), &secrets)
        .await
        .expect("SSH exec over cert auth");
    assert_eq!(out.exit_code, 0);
    assert!(out.stdout.contains("[REDACTED]"));
    assert!(!out.stdout.contains("secret-token-9988"));

    // Verify wrong Host CA is rejected fail-closed!
    let wrong_ca = EphemeralBuildIdentity::generate("wrong", "vimg", &[], &[], 3600).unwrap();
    let mut bad_target = target.clone();
    bad_target.identity.host_ca = wrong_ca.host_ca;
    let bad_comm = SshCommunicator::new(bad_target, redactor.clone());
    assert!(
        bad_comm
            .exec("echo fail", &BTreeMap::new(), &BTreeMap::new())
            .await
            .is_err()
    );

    // Verify reboot_and_wait detects boot-id-1111 -> boot-id-2222 transition!
    reboot_and_wait(&comm, vaelimago_core::GuestOs::Linux, 20)
        .await
        .expect("reboot transition");

    drop(server_handle);
}

#[test]
fn seal_scripts_cover_linux_and_windows_sanitization() {
    let seal = vaelimago_core::SealConfig::default();
    let runtimes = vec![
        GuestRuntimeSpec {
            tool: GuestToolKind::VjsLite,
            keep: false,
            remote_staging_path: Some("/opt/custom/vjs-lite".to_owned()),
            ..GuestRuntimeSpec::default()
        },
        GuestRuntimeSpec {
            tool: GuestToolKind::Vaelhearth,
            keep: true,
            ..GuestRuntimeSpec::default()
        },
    ];
    let linux = build_unix_seal_script_with_runtimes(GuestOs::Linux, &seal, &runtimes);
    assert!(linux.contains("SUDO=\"\""));
    assert!(linux.contains("[ \"$(id -u)\" -ne 0 ] && command -v sudo >/dev/null 2>&1"));
    assert!(linux.contains("$SUDO rm -f /etc/ssh/sshd_config.d/99-vimg-ephemeral.conf"));
    assert!(linux.contains("$SUDO sh -c ': > /etc/machine-id'"));
    assert!(linux.contains("$SUDO cloud-init clean"));
    assert!(linux.contains("$SUDO fstrim -a"));
    assert!(linux.contains("$SUDO rm -f '/opt/custom/vjs-lite'"));
    assert!(linux.contains("ssh_host_*"));
    assert!(linux.contains("/usr/local/bin/vh"));
    assert!(!linux.contains("/usr/local/bin/vjs-lite"));
    assert!(linux.contains("/tmp/.vimg-scripts"));

    let win = build_windows_seal_script_with_runtimes(&seal, &runtimes);
    assert!(win.contains("administrators_authorized_keys"));
    assert!(win.contains("Panther"));
    assert!(win.contains("sysprep.exe /generalize /oobe /shutdown /quiet"));
    assert!(win.contains(r"C:\Program Files\Vael\vh.exe"));
    assert!(win.contains(r"C:\ProgramData\vimg\scripts"));
}

#[test]
fn guest_runtime_resolves_binary_and_formats_ordered_vh_and_vjs_commands() {
    let dir = tempfile::TempDir::new().unwrap();
    let fake_vh = dir.path().join("vh");
    std::fs::write(&fake_vh, b"ELF").unwrap();

    let spec = GuestRuntimeSpec {
        tool: GuestToolKind::Vaelhearth,
        binary_path: Some(fake_vh.clone()),
        ..GuestRuntimeSpec::default()
    };
    let resolved = resolve_local_tool_binary(&spec, GuestOs::Linux, GuestArch::X86_64).unwrap();
    assert_eq!(resolved, fake_vh);

    let cfg = ImageConfig {
        schema_version: "v1".to_owned(),
        name: "test".to_owned(),
        version: "0.1.0".to_owned(),
        description: None,
        os: GuestOs::Linux,
        arch: GuestArch::X86_64,
        labels: BTreeMap::new(),
        variables: BTreeMap::new(),
        builder: BuilderConfig::Kvm(KvmBuilderConfig {
            iso: Some("x.iso".to_owned()),
            ..KvmBuilderConfig::default()
        }),
        ssh: SshConfig::default(),
        seed: SeedConfig::default(),
        guest_runtimes: vec![spec],
        steps: Vec::new(),
        seal: SealConfig::default(),
        artifacts: ArtifactConfig::default(),
    };
    let remote = GuestRuntimeManager::remote_binary_path(&cfg, GuestToolKind::Vaelhearth);
    assert_eq!(remote, "/tmp/.vimg-rt/vh");

    let cmd = format_remote_command(
        GuestOs::Linux,
        &[
            remote,
            "run".to_owned(),
            "gh:neotales/scripts@main/harden.ts".to_owned(),
            "--".to_owned(),
            "--strict".to_owned(),
        ],
        Some("/tmp"),
    );
    assert!(
        cmd.contains("cd '/tmp' && '/tmp/.vimg-rt/vh' 'run' 'gh:neotales/scripts@main/harden.ts'")
    );

    let _action = VaelhearthAction::Run {
        target: "gh:neotales/scripts@main/harden.ts".to_owned(),
        args: vec!["--strict".to_owned()],
    };

    // Pure command construction helpers for vjs & vaelhearth across Unix and Windows
    let vjs_linux = build_vjs_command(
        GuestOs::Linux,
        "/tmp/.vimg-rt/vjs-lite",
        "gh:neotales/scripts@main/base.ts",
        &["--check".to_owned()],
        Some("/opt/work"),
    );
    assert_eq!(
        vjs_linux,
        "cd '/opt/work' && '/tmp/.vimg-rt/vjs-lite' 'run' 'gh:neotales/scripts@main/base.ts' '--check'"
    );

    let vjs_win = build_vjs_command(
        GuestOs::Windows,
        r"C:\ProgramData\vimg\rt\vjs.exe",
        r"C:\ProgramData\vimg\rt\scripts\1_setup.ts",
        &["--prod".to_owned()],
        Some(r"C:\work"),
    );
    assert!(vjs_win.contains("powershell -NoProfile -NonInteractive -Command"));
    assert!(vjs_win.contains("Set-Location"));

    let vh_run = build_vaelhearth_command(
        GuestOs::Linux,
        "/tmp/.vimg-rt/vh",
        &VaelhearthAction::Run {
            target: "gh:neotales/scripts@main/harden.ts".to_owned(),
            args: vec!["--strict".to_owned()],
        },
        None,
        None,
    );
    assert_eq!(
        vh_run,
        "'/tmp/.vimg-rt/vh' 'run' 'gh:neotales/scripts@main/harden.ts' '--' '--strict'"
    );

    let vh_task = build_vaelhearth_command(
        GuestOs::Linux,
        "/tmp/.vimg-rt/vh",
        &VaelhearthAction::Task {
            name: "baseline".to_owned(),
            args: vec!["--dry-run".to_owned()],
        },
        None,
        None,
    );
    assert_eq!(vh_task, "'/tmp/.vimg-rt/vh' 'task' 'baseline' '--dry-run'");

    let vh_args = build_vaelhearth_command(
        GuestOs::Linux,
        "/tmp/.vimg-rt/vh",
        &VaelhearthAction::Args {
            argv: vec!["sys".to_owned(), "info".to_owned()],
        },
        None,
        None,
    );
    assert_eq!(vh_args, "'/tmp/.vimg-rt/vh' 'sys' 'info'");

    let vh_script = build_vaelhearth_command(
        GuestOs::Linux,
        "/tmp/.vimg-rt/vh",
        &VaelhearthAction::Script {
            filename: "prov.ts".to_owned(),
            code: "console.log('hi')".to_owned(),
            args: vec!["--yes".to_owned()],
        },
        Some("/tmp/.vimg-rt/scripts/vh_1_prov.ts"),
        None,
    );
    assert_eq!(
        vh_script,
        "'/tmp/.vimg-rt/vh' 'run' '/tmp/.vimg-rt/scripts/vh_1_prov.ts' '--' '--yes'"
    );

    // Non-existent explicit binary_path errors clearly
    let missing_spec = GuestRuntimeSpec {
        tool: GuestToolKind::VjsLite,
        binary_path: Some(dir.path().join("does-not-exist")),
        ..GuestRuntimeSpec::default()
    };
    assert!(resolve_local_tool_binary(&missing_spec, GuestOs::Linux, GuestArch::X86_64).is_err());
}

#[test]
fn build_shell_command_handles_all_interpreters_on_linux_and_windows() {
    assert_eq!(
        build_shell_command(GuestOs::Linux, "echo hi", None),
        "/bin/sh -euc 'echo hi'"
    );
    assert_eq!(
        build_shell_command(GuestOs::Linux, "echo hi", Some("/bin/sh")),
        "/bin/sh -euc 'echo hi'"
    );
    assert_eq!(
        build_shell_command(GuestOs::Linux, "echo hi", Some("sh")),
        "/bin/sh -euc 'echo hi'"
    );
    assert_eq!(
        build_shell_command(GuestOs::Linux, "set -x; echo hi", Some("bash")),
        "bash -euo pipefail -c 'set -x; echo hi'"
    );
    assert_eq!(
        build_shell_command(GuestOs::Linux, "Write-Host 'ok'", Some("pwsh")),
        "pwsh -NoProfile -NonInteractive -Command 'Write-Host ''ok'''"
    );
    assert_eq!(
        build_shell_command(GuestOs::Windows, "Write-Host 'ok'", None),
        "powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command 'Write-Host ''ok'''"
    );
    assert_eq!(
        build_shell_command(GuestOs::Windows, "Write-Host 'ok'", Some("powershell")),
        "powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command 'Write-Host ''ok'''"
    );
    assert_eq!(
        build_shell_command(GuestOs::Linux, "print(1)", Some("python3")),
        "python3 -c 'print(1)'"
    );
    let py_linux = build_shell_command(GuestOs::Linux, "print(1)", Some("python"));
    assert!(py_linux.contains("command -v python3"));
    assert!(py_linux.contains("command -v python"));
    assert!(py_linux.contains("python/python3 is not installed on guest"));

    let py_win = build_shell_command(GuestOs::Windows, "print(1)", Some("python"));
    assert!(py_win.contains("Get-Command python"));
    assert!(py_win.contains("Get-Command py"));
    assert!(py_win.contains("python/python3 is not installed on guest"));

    assert_eq!(
        build_shell_command(GuestOs::Windows, "echo ok", Some("cmd")),
        r#"cmd.exe /C "echo ok""#
    );
    assert_eq!(
        build_shell_command(GuestOs::Linux, "puts 'hi'", Some("ruby")),
        "ruby -c 'puts '\\''hi'\\'''"
    );
}

#[test]
fn build_script_file_command_and_staging_paths_cover_all_interpreters() {
    assert_eq!(
        staged_script_path(
            GuestOs::Linux,
            "prep/step 1",
            &ScriptInterpreter::Bash,
            None
        ),
        "/tmp/.vimg-scripts/prep_step_1.sh"
    );
    assert_eq!(
        staged_script_path(
            GuestOs::Windows,
            "win-setup",
            &ScriptInterpreter::Pwsh,
            None
        ),
        r"C:\ProgramData\vimg\scripts\win-setup.ps1"
    );
    assert_eq!(
        staged_script_path(GuestOs::Linux, "py-init", &ScriptInterpreter::Python, None),
        "/tmp/.vimg-scripts/py-init.py"
    );
    assert_eq!(
        staged_script_path(GuestOs::Windows, "bat-init", &ScriptInterpreter::Cmd, None),
        r"C:\ProgramData\vimg\scripts\bat-init.cmd"
    );

    let args = vec!["--flag".to_owned(), "two words".to_owned()];

    assert_eq!(
        build_script_file_command(
            GuestOs::Linux,
            &ScriptInterpreter::Sh,
            "/tmp/.vimg-scripts/s.sh",
            &args,
            None
        ),
        "/bin/sh -eu '/tmp/.vimg-scripts/s.sh' '--flag' 'two words'"
    );
    assert_eq!(
        build_script_file_command(
            GuestOs::Linux,
            &ScriptInterpreter::Bash,
            "/tmp/.vimg-scripts/s.sh",
            &args,
            None
        ),
        "bash -euo pipefail '/tmp/.vimg-scripts/s.sh' '--flag' 'two words'"
    );
    let bash_cwd = build_script_file_command(
        GuestOs::Linux,
        &ScriptInterpreter::Bash,
        "/tmp/.vimg-scripts/s.sh",
        &args,
        Some("/opt/app"),
    );
    assert!(bash_cwd.contains("cd"));
    assert!(bash_cwd.contains("/opt/app"));
    assert!(bash_cwd.contains("bash -euo pipefail"));

    assert_eq!(
        build_script_file_command(
            GuestOs::Linux,
            &ScriptInterpreter::Pwsh,
            "/tmp/.vimg-scripts/s.ps1",
            &args,
            None
        ),
        "pwsh -NoProfile -NonInteractive -File '/tmp/.vimg-scripts/s.ps1' '--flag' 'two words'"
    );
    assert_eq!(
        build_script_file_command(
            GuestOs::Windows,
            &ScriptInterpreter::Pwsh,
            r"C:\ProgramData\vimg\scripts\s.ps1",
            &args,
            None
        ),
        r#"pwsh -NoProfile -NonInteractive -File "C:\ProgramData\vimg\scripts\s.ps1" "--flag" "two words""#
    );
    assert_eq!(
        build_script_file_command(
            GuestOs::Windows,
            &ScriptInterpreter::Powershell,
            r"C:\ProgramData\vimg\scripts\s.ps1",
            &args,
            None
        ),
        r#"powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "C:\ProgramData\vimg\scripts\s.ps1" "--flag" "two words""#
    );
    assert_eq!(
        build_script_file_command(
            GuestOs::Linux,
            &ScriptInterpreter::Python3,
            "/tmp/.vimg-scripts/s.py",
            &args,
            None
        ),
        "python3 '/tmp/.vimg-scripts/s.py' '--flag' 'two words'"
    );

    let py_unix = build_script_file_command(
        GuestOs::Linux,
        &ScriptInterpreter::Python,
        "/tmp/.vimg-scripts/s.py",
        &args,
        Some("/work"),
    );
    assert!(py_unix.contains("command -v python3"));
    assert!(py_unix.contains("command -v python"));
    assert!(py_unix.contains("python/python3 is not installed on guest"));
    assert!(py_unix.contains("/work"));

    let py_win = build_script_file_command(
        GuestOs::Windows,
        &ScriptInterpreter::Python,
        r"C:\ProgramData\vimg\scripts\s.py",
        &args,
        Some(r"C:\work"),
    );
    assert!(py_win.contains("Set-Location"));
    assert!(py_win.contains("Get-Command python"));
    assert!(py_win.contains("py -3"));

    assert_eq!(
        build_script_file_command(
            GuestOs::Windows,
            &ScriptInterpreter::Cmd,
            r"C:\ProgramData\vimg\scripts\s.cmd",
            &args,
            None
        ),
        r#"cmd.exe /C "C:\ProgramData\vimg\scripts\s.cmd" "--flag" "two words""#
    );
    assert_eq!(
        build_script_file_command(
            GuestOs::Linux,
            &ScriptInterpreter::Custom("ruby".to_owned()),
            "/tmp/.vimg-scripts/s.rb",
            &args,
            None
        ),
        "ruby '/tmp/.vimg-scripts/s.rb' '--flag' 'two words'"
    );
}

#[test]
fn windows_and_unix_env_and_exec_quoting_are_safe() {
    let env = BTreeMap::from([("PLAIN".to_owned(), "it's ok".to_owned())]);
    let secrets = BTreeMap::from([(
        "SECRET_TOKEN".to_owned(),
        Zeroizing::new("p@ss'word".to_owned()),
    )]);

    let unix_cmd = build_command_with_env(GuestOs::Linux, "echo hi", &env, &secrets);
    assert_eq!(
        unix_cmd.as_str(),
        "PLAIN='it'\\''s ok' SECRET_TOKEN='p@ss'\\''word' echo hi"
    );

    let win_cmd = build_command_with_env(GuestOs::Windows, "& 'hostname'", &env, &secrets);
    assert_eq!(
        win_cmd.as_str(),
        "$env:PLAIN='it''s ok'; $env:SECRET_TOKEN='p@ss''word'; & 'hostname'"
    );

    let argv = vec![
        r"C:\Program Files\tool.exe".to_owned(),
        "arg'1".to_owned(),
        "two words".to_owned(),
    ];
    assert_eq!(
        build_exec_command(GuestOs::Windows, &argv),
        r"& 'C:\Program Files\tool.exe' 'arg''1' 'two words'"
    );
    assert_eq!(
        build_exec_command(GuestOs::Linux, &["/bin/echo".to_owned(), "it's".to_owned()]),
        "'/bin/echo' 'it'\\''s'"
    );
}
