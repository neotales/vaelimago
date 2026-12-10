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
    ImageConfig, KvmBuilderConfig, SealConfig, SecretRedactor, SeedConfig, SshAuthMode, SshConfig,
    VaelhearthAction,
};
use vaelimago_ssh::{
    EphemeralBuildIdentity, GuestRuntimeManager, SshCommunicator, SshTarget,
    build_unix_seal_script_with_runtimes, build_vaelhearth_command, build_vjs_command,
    build_windows_seal_script_with_runtimes, format_remote_command, generate_ephemeral_x509,
    reboot_and_wait, resolve_local_tool_binary,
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
            ..GuestRuntimeSpec::default()
        },
        GuestRuntimeSpec {
            tool: GuestToolKind::Vaelhearth,
            keep: true,
            ..GuestRuntimeSpec::default()
        },
    ];
    let linux = build_unix_seal_script_with_runtimes(GuestOs::Linux, &seal, &runtimes);
    assert!(linux.contains("99-vimg-ephemeral.conf"));
    assert!(linux.contains("/etc/machine-id"));
    assert!(linux.contains("cloud-init clean"));
    assert!(linux.contains("ssh_host_*"));
    assert!(linux.contains("/usr/local/bin/vh"));
    assert!(!linux.contains("/usr/local/bin/vjs-lite"));

    let win = build_windows_seal_script_with_runtimes(&seal, &runtimes);
    assert!(win.contains("administrators_authorized_keys"));
    assert!(win.contains("Panther"));
    assert!(win.contains("sysprep.exe /generalize /oobe /shutdown /quiet"));
    assert!(win.contains(r"C:\Program Files\Vael\vh.exe"));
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
