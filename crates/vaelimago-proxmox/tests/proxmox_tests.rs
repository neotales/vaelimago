//! Unit and mock-server integration tests for `vaelimago-proxmox`.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use vaelimago_core::{
    ArtifactConfig, BuildContext, BuilderConfig, CacheIndex, GuestArch, GuestOs, ImageConfig,
    ImageDriver, ProxmoxBuilderConfig, SealConfig, SecretRedactor, SecretStore, SeedConfig,
    SshConfig, VaultResolver,
};
use vaelimago_proxmox::{
    ProxmoxClient, ProxmoxDriver, ProxmoxError, QgaInterface, QgaIpAddress, build_create_vm_params,
    extract_guest_ipv4,
};
use zeroize::Zeroizing;

fn sample_pve_config() -> ProxmoxBuilderConfig {
    ProxmoxBuilderConfig {
        endpoint: "https://pve.local:8006".to_owned(),
        token_id: "vimg@pam!ci".to_owned(),
        token_secret: "secret".to_owned(),
        insecure_tls: true,
        node: "pve-01".to_owned(),
        vm_id: Some(9000),
        storage: "local-zfs".to_owned(),
        iso_storage: "local".to_owned(),
        iso: Some("local:iso/ubuntu-24.04.iso".to_owned()),
        cloud_image: None,
        virtio_iso: Some("local:iso/virtio-win.iso".to_owned()),
        memory_mb: 4096,
        cores: 4,
        sockets: 2,
        disk_size_gb: 32,
        efi_disk: true,
        tpm: true,
        bridge: "vmbr0".to_owned(),
        vlan_tag: Some(20),
        template_name: Some("noble-tpl".to_owned()),
        template_tags: vec!["vimg".to_owned(), "noble".to_owned()],
        pool: Some("golden".to_owned()),
        agent_timeout_secs: 300,
    }
}

fn sample_image_config(pve: ProxmoxBuilderConfig) -> ImageConfig {
    ImageConfig {
        schema_version: "v1".to_owned(),
        name: "noble".to_owned(),
        version: "1.0.0".to_owned(),
        description: Some("Golden test image".to_owned()),
        os: GuestOs::Linux,
        arch: GuestArch::X86_64,
        labels: BTreeMap::new(),
        variables: BTreeMap::new(),
        builder: BuilderConfig::Proxmox(pve),
        ssh: SshConfig::default(),
        seed: SeedConfig::default(),
        guest_runtimes: Vec::new(),
        steps: Vec::new(),
        seal: SealConfig::default(),
        artifacts: ArtifactConfig::default(),
    }
}

#[test]
fn extract_guest_ipv4_skips_loopback_link_local_and_ipv6() {
    let ifaces = vec![
        QgaInterface {
            name: "lo".to_owned(),
            ip_addresses: vec![QgaIpAddress {
                ip_address_type: "ipv4".to_owned(),
                ip_address: "127.0.0.1".to_owned(),
                prefix: Some(8),
            }],
        },
        QgaInterface {
            name: "Loopback Pseudo-Interface 1".to_owned(),
            ip_addresses: vec![QgaIpAddress {
                ip_address_type: "ipv4".to_owned(),
                ip_address: "10.0.0.99".to_owned(),
                prefix: Some(8),
            }],
        },
        QgaInterface {
            name: "eth0".to_owned(),
            ip_addresses: vec![
                QgaIpAddress {
                    ip_address_type: "ipv6".to_owned(),
                    ip_address: "fe80::1".to_owned(),
                    prefix: Some(64),
                },
                QgaIpAddress {
                    ip_address_type: "ipv4".to_owned(),
                    ip_address: "169.254.1.2".to_owned(),
                    prefix: Some(16),
                },
                QgaIpAddress {
                    ip_address_type: "ipv4".to_owned(),
                    ip_address: "10.42.0.55".to_owned(),
                    prefix: Some(24),
                },
            ],
        },
    ];
    assert_eq!(extract_guest_ipv4(&ifaces).as_deref(), Some("10.42.0.55"));
}

#[test]
fn build_create_vm_params_covers_iso_efi_tpm_vlan_virtio_and_cloud_image() {
    // 1. ISO installation with EFI, TPM, VLAN tag, and VirtIO ISO.
    let pve_iso = sample_pve_config();
    let cfg_iso = sample_image_config(pve_iso.clone());
    let params = build_create_vm_params(&cfg_iso, &pve_iso, 9000, Some("local:iso/seed.iso"));

    assert_eq!(params.get("vmid").map(String::as_str), Some("9000"));
    assert_eq!(params.get("name").map(String::as_str), Some("noble-tpl"));
    assert_eq!(params.get("memory").map(String::as_str), Some("4096"));
    assert_eq!(params.get("cores").map(String::as_str), Some("4"));
    assert_eq!(params.get("sockets").map(String::as_str), Some("2"));
    assert_eq!(
        params.get("scsihw").map(String::as_str),
        Some("virtio-scsi-pci")
    );
    assert_eq!(
        params.get("scsi0").map(String::as_str),
        Some("local-zfs:32,discard=on")
    );
    assert_eq!(
        params.get("ide2").map(String::as_str),
        Some("local:iso/ubuntu-24.04.iso,media=cdrom")
    );
    assert_eq!(
        params.get("ide3").map(String::as_str),
        Some("local:iso/seed.iso,media=cdrom")
    );
    assert_eq!(
        params.get("ide0").map(String::as_str),
        Some("local:iso/virtio-win.iso,media=cdrom")
    );
    assert_eq!(
        params.get("net0").map(String::as_str),
        Some("virtio,bridge=vmbr0,tag=20")
    );
    assert_eq!(params.get("agent").map(String::as_str), Some("1"));
    assert_eq!(params.get("bios").map(String::as_str), Some("ovmf"));
    assert!(
        params
            .get("efidisk0")
            .is_some_and(|v| v.contains("efitype=4m"))
    );
    assert!(
        params
            .get("tpmstate0")
            .is_some_and(|v| v.contains("version=v2.0"))
    );
    assert_eq!(params.get("pool").map(String::as_str), Some("golden"));
    assert_eq!(params.get("tags").map(String::as_str), Some("vimg;noble"));

    // 2. Cloud image (`import-from`) without EFI, TPM, VLAN, or VirtIO ISO.
    let mut pve_cloud = sample_pve_config();
    pve_cloud.iso = None;
    pve_cloud.cloud_image = Some("/var/lib/vz/template/noble.qcow2".to_owned());
    pve_cloud.virtio_iso = None;
    pve_cloud.efi_disk = false;
    pve_cloud.tpm = false;
    pve_cloud.vlan_tag = None;
    pve_cloud.pool = None;
    pve_cloud.template_name = None;
    pve_cloud.template_tags.clear();

    let cfg_cloud = sample_image_config(pve_cloud.clone());
    let cloud_params = build_create_vm_params(&cfg_cloud, &pve_cloud, 9001, None);
    assert_eq!(
        cloud_params.get("name").map(String::as_str),
        Some("noble-1.0.0")
    );
    assert!(
        cloud_params
            .get("scsi0")
            .is_some_and(|v| v.contains("import-from=/var/lib/vz/template/noble.qcow2"))
    );
    assert_eq!(
        cloud_params.get("net0").map(String::as_str),
        Some("virtio,bridge=vmbr0")
    );
    assert!(!cloud_params.contains_key("ide2"));
    assert!(!cloud_params.contains_key("ide3"));
    assert!(!cloud_params.contains_key("ide0"));
    assert!(!cloud_params.contains_key("bios"));
    assert!(!cloud_params.contains_key("efidisk0"));
    assert!(!cloud_params.contains_key("tpmstate0"));
    assert!(!cloud_params.contains_key("pool"));
    assert!(!cloud_params.contains_key("tags"));
}

async fn read_http_request(sock: &mut tokio::net::TcpStream) -> String {
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    let mut header_end = None;
    let mut content_len = 0_usize;

    loop {
        let n = sock.read(&mut buf).await.unwrap_or(0);
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&buf[..n]);
        if header_end.is_none()
            && let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n")
        {
            let end = pos + 4;
            header_end = Some(end);
            let hdr_str = String::from_utf8_lossy(&raw[..end]);
            for line in hdr_str.lines() {
                if let Some((k, v)) = line.split_once(':')
                    && k.trim().eq_ignore_ascii_case("content-length")
                {
                    content_len = v.trim().parse::<usize>().unwrap_or(0);
                }
            }
        }
        if let Some(end) = header_end
            && raw.len() >= end + content_len
        {
            break;
        }
    }
    String::from_utf8_lossy(&raw).into_owned()
}

#[tokio::test]
async fn proxmox_client_full_api_lifecycle_against_mock_http_server() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen_requests = Arc::new(Mutex::new(Vec::<String>::new()));
    let seen_srv = Arc::clone(&seen_requests);
    let task_polls = Arc::new(AtomicUsize::new(0));
    let task_polls_srv = Arc::clone(&task_polls);

    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let req = read_http_request(&mut sock).await;
            if req.is_empty() {
                continue;
            }
            assert!(
                req.lines().any(|l| {
                    l.strip_prefix("authorization: ")
                        .or_else(|| l.strip_prefix("Authorization: "))
                        == Some("PVEAPIToken=vimg@pam!ci=secret-token-value")
                }),
                "missing expected PVEAPIToken header in:\n{req}"
            );

            let first_line = req.lines().next().unwrap_or("").to_owned();
            seen_srv.lock().unwrap().push(req.clone());

            let (status_line, body) = if first_line.starts_with("GET /api2/json/cluster/nextid") {
                ("HTTP/1.1 200 OK", r#"{"data":9123}"#.to_owned())
            } else if first_line.starts_with("GET /api2/json/nodes/pve-01/status") {
                (
                    "HTTP/1.1 200 OK",
                    r#"{"data":{"uptime":12345,"pveversion":"8.2.2"}}"#.to_owned(),
                )
            } else if first_line.contains("/storage/local/upload") {
                assert!(req.contains("name=\"content\""));
                assert!(req.contains("iso"));
                assert!(req.contains("filename=\"seed.iso\""));
                (
                    "HTTP/1.1 200 OK",
                    r#"{"data":"UPID:pve-01:0001:0001:0001:imgcopy:9123:root@pam:"}"#.to_owned(),
                )
            } else if first_line.contains("/tasks/") {
                let n = task_polls_srv.fetch_add(1, Ordering::SeqCst);
                if n == 0 {
                    // First poll returns running -> triggers RetryPolicy polling!
                    (
                        "HTTP/1.1 200 OK",
                        r#"{"data":{"status":"running"}}"#.to_owned(),
                    )
                } else {
                    (
                        "HTTP/1.1 200 OK",
                        r#"{"data":{"status":"stopped","exitstatus":"OK"}}"#.to_owned(),
                    )
                }
            } else if first_line.contains("network-get-interfaces") {
                (
                    "HTTP/1.1 200 OK",
                    r#"{"data":{"result":[{"name":"lo","ip-addresses":[{"ip-address-type":"ipv4","ip-address":"127.0.0.1"}]},{"name":"eth0","ip-addresses":[{"ip-address-type":"ipv4","ip-address":"10.10.10.25"}]}]}}"#.to_owned(),
                )
            } else if first_line.starts_with("PUT /api2/json/nodes/pve-01/qemu/9123/config") {
                ("HTTP/1.1 200 OK", r#"{"data":null}"#.to_owned())
            } else if first_line.starts_with("POST ") || first_line.starts_with("DELETE ") {
                (
                    "HTTP/1.1 200 OK",
                    r#"{"data":"UPID:pve-01:0001:0001:0001:qm:9123:root@pam:"}"#.to_owned(),
                )
            } else {
                ("HTTP/1.1 200 OK", r#"{"data":{}}"#.to_owned())
            };

            let resp = format!(
                "{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });

    let redactor = SecretRedactor::new();
    let client = ProxmoxClient::new(
        &format!("http://{addr}"),
        "vimg@pam!ci",
        Zeroizing::new("secret-token-value".to_owned()),
        false,
        redactor,
    )
    .unwrap();

    // Verify Debug does not leak token_secret.
    let debug_str = format!("{client:?}");
    assert!(!debug_str.contains("secret-token-value"));
    assert!(debug_str.contains("[REDACTED]"));

    assert_eq!(client.next_vmid().await.unwrap(), 9123);
    let node_st = client.node_status("pve-01").await.unwrap();
    assert_eq!(node_st["pveversion"], "8.2.2");

    let volid = client
        .upload_iso("pve-01", "local", "seed.iso", b"ISO-BYTES".to_vec())
        .await
        .unwrap();
    assert_eq!(volid, "local:iso/seed.iso");

    let create_params = BTreeMap::from([
        ("vmid".to_owned(), "9123".to_owned()),
        ("name".to_owned(), "test-vm".to_owned()),
    ]);
    let upid = client.create_vm("pve-01", &create_params).await.unwrap();
    client
        .poll_task("pve-01", &upid, Duration::from_secs(5))
        .await
        .unwrap();
    assert!(task_polls.load(Ordering::SeqCst) >= 2);

    let start_upid = client.start_vm("pve-01", 9123).await.unwrap();
    client
        .poll_task("pve-01", &start_upid, Duration::from_secs(5))
        .await
        .unwrap();

    let ip = client
        .wait_for_guest_ip("pve-01", 9123, Duration::from_secs(5))
        .await
        .unwrap();
    assert_eq!(ip, "10.10.10.25");

    let snap_upid = client
        .create_snapshot("pve-01", 9123, "vimg-step-0", Some("step 0"))
        .await
        .unwrap();
    assert_ne!(snap_upid, "");

    let rb_upid = client
        .rollback_snapshot("pve-01", 9123, "vimg-step-0")
        .await
        .unwrap();
    assert_ne!(rb_upid, "");

    let del_snap_upid = client
        .delete_snapshot("pve-01", 9123, "vimg-step-0")
        .await
        .unwrap();
    assert_ne!(del_snap_upid, "");

    let shut_upid = client.shutdown_vm("pve-01", 9123).await.unwrap();
    assert_ne!(shut_upid, "");

    client
        .set_vm_config(
            "pve-01",
            9123,
            &BTreeMap::from([("delete".to_owned(), "ide3".to_owned())]),
        )
        .await
        .unwrap();

    client.convert_to_template("pve-01", 9123).await.unwrap();

    let del_upid = client.delete_vm("pve-01", 9123).await.unwrap();
    assert_ne!(del_upid, "");

    srv.abort();
    let reqs = seen_requests.lock().unwrap();
    assert!(
        reqs.iter()
            .any(|r| r.contains("GET /api2/json/cluster/nextid"))
    );
    assert!(
        reqs.iter()
            .any(|r| r.contains("GET /api2/json/nodes/pve-01/status"))
    );
    assert!(
        reqs.iter()
            .any(|r| r.contains("POST /api2/json/nodes/pve-01/storage/local/upload"))
    );
    assert!(
        reqs.iter()
            .any(|r| r.contains("POST /api2/json/nodes/pve-01/qemu "))
    );
    assert!(
        reqs.iter()
            .any(|r| r.contains("POST /api2/json/nodes/pve-01/qemu/9123/status/start"))
    );
    assert!(
        reqs.iter()
            .any(|r| r
                .contains("GET /api2/json/nodes/pve-01/qemu/9123/agent/network-get-interfaces"))
    );
    assert!(
        reqs.iter()
            .any(|r| r.contains("POST /api2/json/nodes/pve-01/qemu/9123/snapshot "))
    );
    assert!(reqs.iter().any(|r| {
        r.contains("POST /api2/json/nodes/pve-01/qemu/9123/snapshot/vimg-step-0/rollback")
    }));
    assert!(
        reqs.iter()
            .any(|r| r.contains("DELETE /api2/json/nodes/pve-01/qemu/9123/snapshot/vimg-step-0"))
    );
    assert!(
        reqs.iter()
            .any(|r| r.contains("POST /api2/json/nodes/pve-01/qemu/9123/status/shutdown"))
    );
    assert!(
        reqs.iter()
            .any(|r| r.contains("PUT /api2/json/nodes/pve-01/qemu/9123/config"))
    );
    assert!(
        reqs.iter()
            .any(|r| r.contains("POST /api2/json/nodes/pve-01/qemu/9123/template"))
    );
    assert!(reqs.iter().any(|r| r.contains(
        "DELETE /api2/json/nodes/pve-01/qemu/9123?purge=1&destroy-unreferenced-disks=1"
    )));
}

#[tokio::test]
async fn proxmox_qga_timeout_reports_actionable_diagnostics_and_redacts_secrets() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let req = read_http_request(&mut sock).await;
            let (status_line, body) = if req.contains("network-get-interfaces") {
                (
                    "HTTP/1.1 200 OK",
                    r#"{"data":{"result":[{"name":"lo","ip-addresses":[{"ip-address-type":"ipv4","ip-address":"127.0.0.1"}]}]}}"#,
                )
            } else {
                (
                    "HTTP/1.1 500 Internal Server Error",
                    r#"{"errors":"leaked secret-token-value here"}"#,
                )
            };
            let resp = format!(
                "{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });

    let redactor = SecretRedactor::new();
    let client = ProxmoxClient::new(
        &format!("http://{addr}"),
        "vimg@pam!ci",
        Zeroizing::new("secret-token-value".to_owned()),
        false,
        redactor,
    )
    .unwrap();

    let err = client
        .wait_for_guest_ip("pve-01", 9000, Duration::from_millis(300))
        .await
        .unwrap_err();
    assert!(matches!(err, ProxmoxError::QgaTimeout(_)));
    let msg = err.to_string();
    assert!(msg.contains("qemu-guest-agent"));
    assert!(msg.contains("agent=1"));

    let api_err = client.node_status("pve-01").await.unwrap_err();
    let api_msg = api_err.to_string();
    assert!(!api_msg.contains("secret-token-value"));
    assert!(api_msg.contains("[REDACTED]"));

    srv.abort();
}

#[tokio::test]
async fn proxmox_driver_cleans_up_vm_on_build_failure() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen_paths = Arc::new(Mutex::new(Vec::<String>::new()));
    let seen_srv = Arc::clone(&seen_paths);

    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let req = read_http_request(&mut sock).await;
            let first_line = req.lines().next().unwrap_or("").to_owned();
            seen_srv.lock().unwrap().push(first_line.clone());

            let (status_line, body) = if first_line.contains("/tasks/") {
                (
                    "HTTP/1.1 200 OK",
                    r#"{"data":{"status":"stopped","exitstatus":"OK"}}"#,
                )
            } else if first_line.contains("network-get-interfaces") {
                // Force QGA timeout so build fails after VM creation & start.
                ("HTTP/1.1 200 OK", r#"{"data":{"result":[]}}"#)
            } else if first_line.starts_with("POST ") || first_line.starts_with("DELETE ") {
                (
                    "HTTP/1.1 200 OK",
                    r#"{"data":"UPID:pve-01:0001:0001:0001:qm:9500:root@pam:"}"#,
                )
            } else {
                ("HTTP/1.1 200 OK", r#"{"data":{}}"#)
            };
            let resp = format!(
                "{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });

    let tmp = TempDir::new().unwrap();
    let mut pve = sample_pve_config();
    pve.endpoint = format!("http://{addr}");
    pve.vm_id = Some(9500);
    pve.agent_timeout_secs = 1;
    let mut cfg = sample_image_config(pve);
    cfg.seed.enabled = false;

    let mut ctx = BuildContext {
        config: cfg,
        secrets: SecretStore::new(),
        redactor: SecretRedactor::new(),
        resolver: Arc::new(VaultResolver::new()),
        cache_dir: tmp.path().join("cache"),
        cache: CacheIndex::default(),
        work_dir: tmp.path().join("work"),
        output_dir: tmp.path().join("out"),
        no_cache: true,
        from_step: None,
        unsafe_no_seal: true,
    };

    let err = ProxmoxDriver.build(&mut ctx).await.unwrap_err();
    assert_eq!(err.code(), "VIMG_PVE_QGA_TIMEOUT");

    srv.abort();
    let paths = seen_paths.lock().unwrap();
    assert!(paths.iter().any(|p| p.contains("/qemu/9500/status/start")));
    assert!(paths.iter().any(|p| p.contains("/qemu/9500/status/stop")));
    assert!(
        paths
            .iter()
            .any(|p| p.contains("DELETE /api2/json/nodes/pve-01/qemu/9500?purge=1"))
    );
}
