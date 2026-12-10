//! Direct Proxmox VE HTTPS REST API client (`reqwest` rustls + `PVEAPIToken`).

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::Duration;

use neotales_retry::{Delay, RetryPolicy};
use reqwest::Method;
use reqwest::multipart::{Form, Part};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tracing::{debug, info};
use vaelimago_core::{GuestArch, GuestOs, ImageConfig, ProxmoxBuilderConfig, SecretRedactor};
use zeroize::Zeroizing;

use crate::error::{ProxmoxError, Result};

/// Proxmox VE REST API client authenticated via `PVEAPIToken`.
pub struct ProxmoxClient {
    http: reqwest::Client,
    base_url: String,
    token_id: String,
    token_secret: Zeroizing<String>,
    auth_header: Zeroizing<String>,
    redactor: SecretRedactor,
}

impl std::fmt::Debug for ProxmoxClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProxmoxClient")
            .field("base_url", &self.base_url)
            .field("token_id", &self.token_id)
            .field("token_secret", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Deserialize)]
struct PveEnvelope<T> {
    data: T,
}

#[derive(Debug, Deserialize)]
struct PveTaskStatus {
    status: String,
    #[serde(default)]
    exitstatus: Option<String>,
}

#[derive(Debug, Deserialize)]
struct QgaInterfacesEnvelope {
    #[serde(default)]
    result: Vec<QgaInterface>,
}

/// Single IP address entry reported by QEMU Guest Agent.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct QgaIpAddress {
    /// IP address family (`"ipv4"` or `"ipv6"`).
    #[serde(rename = "ip-address-type")]
    pub ip_address_type: String,
    /// IP address literal.
    #[serde(rename = "ip-address")]
    pub ip_address: String,
    /// Optional CIDR prefix length.
    #[serde(default)]
    pub prefix: Option<u32>,
}

/// Network interface entry returned by Proxmox QGA `network-get-interfaces`.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct QgaInterface {
    /// Interface name inside the guest (e.g. `"eth0"`, `"lo"`).
    pub name: String,
    /// IP addresses bound to this interface.
    #[serde(rename = "ip-addresses", default)]
    pub ip_addresses: Vec<QgaIpAddress>,
}

impl ProxmoxClient {
    /// Creates a new [`ProxmoxClient`] targeting `endpoint` (`/api2/json`).
    ///
    /// `token_secret` is retained in a [`Zeroizing<String>`] buffer, registered
    /// with `redactor`, and never logged.
    pub fn new(
        endpoint: &str,
        token_id: &str,
        token_secret: Zeroizing<String>,
        insecure_tls: bool,
        redactor: SecretRedactor,
    ) -> Result<Self> {
        redactor.register(token_secret.as_str());
        let trimmed = endpoint.trim_end_matches('/');
        let base_url = if trimmed.ends_with("/api2/json") {
            trimmed.to_owned()
        } else {
            format!("{trimmed}/api2/json")
        };

        let http = reqwest::Client::builder()
            .danger_accept_invalid_certs(insecure_tls)
            .timeout(Duration::from_secs(60))
            .build()
            .map_err(|e| ProxmoxError::HttpInit(e.to_string()))?;

        let auth_header =
            Zeroizing::new(format!("PVEAPIToken={token_id}={}", token_secret.as_str()));

        Ok(Self {
            http,
            base_url,
            token_id: token_id.to_owned(),
            token_secret,
            auth_header,
            redactor,
        })
    }

    /// Returns the normalized `/api2/json` base URL.
    #[must_use]
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Returns the non-secret API token identifier (`user@realm!token`).
    #[must_use]
    pub fn token_id(&self) -> &str {
        &self.token_id
    }

    /// Returns the length of the held API token secret without exposing its bytes.
    #[must_use]
    pub fn has_token_secret(&self) -> bool {
        !self.token_secret.is_empty()
    }

    /// Queries `/cluster/nextid` to allocate the next free VMID.
    pub async fn next_vmid(&self) -> Result<u32> {
        let env: PveEnvelope<Value> = self.get_json("/cluster/nextid").await?;
        match env.data {
            Value::Number(n) => n
                .as_u64()
                .and_then(|v| u32::try_from(v).ok())
                .ok_or_else(|| ProxmoxError::Vmid("invalid nextid number".to_owned())),
            Value::String(s) => s
                .parse::<u32>()
                .map_err(|_| ProxmoxError::Vmid(format!("invalid nextid `{s}`"))),
            other => Err(ProxmoxError::Vmid(format!(
                "unexpected nextid response: {other}"
            ))),
        }
    }

    /// Checks node reachability and status via `GET /nodes/{node}/status`.
    pub async fn node_status(&self, node: &str) -> Result<Value> {
        let path = format!("/nodes/{node}/status");
        let env: PveEnvelope<Value> = self.get_json(&path).await?;
        Ok(env.data)
    }

    /// Uploads an ISO file into `storage` on `node` (`POST /nodes/{node}/storage/{storage}/upload`)
    /// and waits for the upload task UPID to finish, returning the resulting volume ID.
    pub async fn upload_iso(
        &self,
        node: &str,
        storage: &str,
        filename: &str,
        bytes: Vec<u8>,
    ) -> Result<String> {
        let url = format!("{}/nodes/{node}/storage/{storage}/upload", self.base_url);
        let part = Part::bytes(bytes)
            .file_name(filename.to_owned())
            .mime_str("application/octet-stream")
            .map_err(|e| ProxmoxError::Upload(e.to_string()))?;
        let form = Form::new().text("content", "iso").part("filename", part);

        let resp = self
            .http
            .post(&url)
            .header("Authorization", self.auth_header.as_str())
            .multipart(form)
            .send()
            .await
            .map_err(|e| ProxmoxError::Upload(self.redactor.redact(&e.to_string())))?;

        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            return Err(ProxmoxError::Upload(format!(
                "PVE ISO upload failed ({status}): {}",
                self.redactor.redact(&text)
            )));
        }
        let env: PveEnvelope<Option<String>> =
            serde_json::from_str(&text).map_err(|e| ProxmoxError::Json {
                path: format!("/nodes/{node}/storage/{storage}/upload"),
                message: e.to_string(),
            })?;
        if let Some(upid) = env.data
            && !upid.is_empty()
        {
            self.poll_task(node, &upid, Duration::from_secs(300))
                .await?;
        }
        Ok(format!("{storage}:iso/{filename}"))
    }

    /// Creates a QEMU VM via `POST /nodes/{node}/qemu`, returning the task UPID.
    pub async fn create_vm(&self, node: &str, params: &BTreeMap<String, String>) -> Result<String> {
        let path = format!("/nodes/{node}/qemu");
        self.send_form_optional_upid(Method::POST, &path, params)
            .await
    }

    /// Updates VM configuration synchronously via `PUT /nodes/{node}/qemu/{vmid}/config`.
    pub async fn set_vm_config(
        &self,
        node: &str,
        vmid: u32,
        params: &BTreeMap<String, String>,
    ) -> Result<()> {
        let path = format!("/nodes/{node}/qemu/{vmid}/config");
        let _ = self
            .send_form_optional_upid(Method::PUT, &path, params)
            .await?;
        Ok(())
    }

    /// Starts a VM (`POST /nodes/{node}/qemu/{vmid}/status/start`), returning the task UPID.
    pub async fn start_vm(&self, node: &str, vmid: u32) -> Result<String> {
        let path = format!("/nodes/{node}/qemu/{vmid}/status/start");
        self.send_form_optional_upid(Method::POST, &path, &BTreeMap::new())
            .await
    }

    /// Sends an ACPI/QGA graceful shutdown (`POST /nodes/{node}/qemu/{vmid}/status/shutdown`).
    pub async fn shutdown_vm(&self, node: &str, vmid: u32) -> Result<String> {
        let path = format!("/nodes/{node}/qemu/{vmid}/status/shutdown");
        self.send_form_optional_upid(Method::POST, &path, &BTreeMap::new())
            .await
    }

    /// Force-stops a VM (`POST /nodes/{node}/qemu/{vmid}/status/stop`).
    pub async fn stop_vm(&self, node: &str, vmid: u32) -> Result<String> {
        let path = format!("/nodes/{node}/qemu/{vmid}/status/stop");
        self.send_form_optional_upid(Method::POST, &path, &BTreeMap::new())
            .await
    }

    /// Deletes a VM and its disks (`DELETE /nodes/{node}/qemu/{vmid}?purge=1&destroy-unreferenced-disks=1`).
    pub async fn delete_vm(&self, node: &str, vmid: u32) -> Result<String> {
        let path = format!("/nodes/{node}/qemu/{vmid}?purge=1&destroy-unreferenced-disks=1");
        let url = format!("{}{}", self.base_url, path);
        let resp = self
            .http
            .delete(&url)
            .header("Authorization", self.auth_header.as_str())
            .send()
            .await
            .map_err(|e| ProxmoxError::Delete(self.redactor.redact(&e.to_string())))?;

        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            return Err(ProxmoxError::Delete(format!(
                "PVE delete VM {vmid} failed ({status}): {}",
                self.redactor.redact(&text)
            )));
        }
        let env: PveEnvelope<Value> =
            serde_json::from_str(&text).map_err(|e| ProxmoxError::Json {
                path,
                message: e.to_string(),
            })?;
        Ok(env.data.as_str().map_or_default(str::to_owned))
    }

    /// Polls `/nodes/{node}/tasks/{upid}/status` until `status == "stopped"` and verifies `exitstatus == "OK"`.
    pub async fn poll_task(&self, node: &str, upid: &str, timeout: Duration) -> Result<()> {
        if upid.trim().is_empty() {
            return Ok(());
        }
        let encoded_upid = upid.replace(':', "%3A");
        let path = format!("/nodes/{node}/tasks/{encoded_upid}/status");

        let policy = RetryPolicy::new(10_000, Delay::Fixed(Duration::from_millis(250)))
            .map_err(|e| ProxmoxError::Retry(e.to_string()))?
            .with_budget(timeout);

        policy
            .run_async(
                || async {
                    let env: PveEnvelope<PveTaskStatus> = self.get_json(&path).await?;
                    if env.data.status == "stopped" {
                        let exit = env.data.exitstatus.unwrap_or_else(|| "OK".to_owned());
                        if exit == "OK" {
                            info!(upid, "Proxmox task completed");
                            return Ok(());
                        }
                        return Err(ProxmoxError::TaskFailed {
                            upid: upid.to_owned(),
                            exitstatus: exit,
                        });
                    }
                    Err(ProxmoxError::TaskTimeout(upid.to_owned()))
                },
                |err| matches!(err, ProxmoxError::TaskTimeout(_)),
                || 0_u64,
                |delay| tokio::time::sleep(delay),
            )
            .await
    }

    /// Queries QEMU Guest Agent `network-get-interfaces` (`GET /nodes/{node}/qemu/{vmid}/agent/network-get-interfaces`).
    pub async fn qga_network_interfaces(&self, node: &str, vmid: u32) -> Result<Vec<QgaInterface>> {
        let path = format!("/nodes/{node}/qemu/{vmid}/agent/network-get-interfaces");
        let env: PveEnvelope<Value> = self.get_json(&path).await?;
        if let Some(arr) = env.data.as_array() {
            return serde_json::from_value::<Vec<QgaInterface>>(Value::Array(arr.clone())).map_err(
                |e| ProxmoxError::Json {
                    path,
                    message: e.to_string(),
                },
            );
        }
        let parsed: QgaInterfacesEnvelope =
            serde_json::from_value(env.data).map_err(|e| ProxmoxError::Json {
                path,
                message: e.to_string(),
            })?;
        Ok(parsed.result)
    }

    /// Polls QEMU Guest Agent until a usable non-loopback, non-link-local IPv4 address appears,
    /// returning actionable diagnostics on timeout.
    pub async fn wait_for_guest_ip(
        &self,
        node: &str,
        vmid: u32,
        timeout: Duration,
    ) -> Result<String> {
        let policy = RetryPolicy::new(
            10_000,
            Delay::Exponential {
                base: Duration::from_millis(250),
                max: Duration::from_secs(3),
            },
        )
        .map_err(|e| ProxmoxError::Retry(e.to_string()))?
        .with_budget(timeout);

        let last_diag = Mutex::new(String::from("no QGA response received"));

        policy
            .run_async(
                || async {
                    match self.qga_network_interfaces(node, vmid).await {
                        Ok(ifaces) => {
                            if let Some(ip) = extract_guest_ipv4(&ifaces) {
                                return Ok(ip);
                            }
                            let names: Vec<&str> =
                                ifaces.iter().map(|i| i.name.as_str()).collect();
                            if let Ok(mut guard) = last_diag.lock() {
                                *guard = format!(
                                    "QGA responded with interfaces [{}] but no routable IPv4 (non-127.*, non-169.254.*)",
                                    names.join(", ")
                                );
                            }
                            Err(ProxmoxError::QgaTimeout(
                                "waiting for guest IPv4".to_owned(),
                            ))
                        }
                        Err(err) => {
                            if let Ok(mut guard) = last_diag.lock() {
                                *guard = err.to_string();
                            }
                            Err(ProxmoxError::QgaTimeout(err.to_string()))
                        }
                    }
                },
                |_| true,
                || 0_u64,
                |delay| {
                    debug!(
                        vmid,
                        node,
                        delay_ms = delay.as_millis(),
                        "waiting for Proxmox QGA IPv4"
                    );
                    tokio::time::sleep(delay)
                },
            )
            .await
            .map_err(|_| {
                let diag = last_diag
                    .lock()
                    .map_or_else(|_| "unknown QGA error".to_owned(), |g| g.clone());
                ProxmoxError::QgaTimeout(format!(
                    "timed out after {}s waiting for QEMU Guest Agent IPv4 on {node}/{vmid} \
                     (ensure `qemu-guest-agent` is installed and running inside the guest, `agent=1` is enabled, \
                     and DHCP/network is active on the bridge); last observation: {diag}",
                    timeout.as_secs()
                ))
            })
    }

    /// Creates a VM snapshot (`POST /nodes/{node}/qemu/{vmid}/snapshot`), returning the task UPID.
    pub async fn create_snapshot(
        &self,
        node: &str,
        vmid: u32,
        snapname: &str,
        description: Option<&str>,
    ) -> Result<String> {
        let path = format!("/nodes/{node}/qemu/{vmid}/snapshot");
        let mut params = BTreeMap::new();
        params.insert("snapname".to_owned(), snapname.to_owned());
        if let Some(desc) = description {
            params.insert("description".to_owned(), desc.to_owned());
        }
        self.send_form_optional_upid(Method::POST, &path, &params)
            .await
    }

    /// Rolls back a VM to a named snapshot (`POST /nodes/{node}/qemu/{vmid}/snapshot/{snapname}/rollback`).
    pub async fn rollback_snapshot(&self, node: &str, vmid: u32, snapname: &str) -> Result<String> {
        let path = format!("/nodes/{node}/qemu/{vmid}/snapshot/{snapname}/rollback");
        self.send_form_optional_upid(Method::POST, &path, &BTreeMap::new())
            .await
    }

    /// Deletes a named snapshot (`DELETE /nodes/{node}/qemu/{vmid}/snapshot/{snapname}`).
    pub async fn delete_snapshot(&self, node: &str, vmid: u32, snapname: &str) -> Result<String> {
        let path = format!("/nodes/{node}/qemu/{vmid}/snapshot/{snapname}");
        let url = format!("{}{}", self.base_url, path);
        let resp = self
            .http
            .delete(&url)
            .header("Authorization", self.auth_header.as_str())
            .send()
            .await
            .map_err(|e| ProxmoxError::Http(self.redactor.redact(&e.to_string())))?;

        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            return Err(ProxmoxError::Api {
                method: "DELETE",
                path,
                status: status.as_u16(),
                body: self.redactor.redact(&text),
            });
        }
        let env: PveEnvelope<Value> =
            serde_json::from_str(&text).map_err(|e| ProxmoxError::Json {
                path,
                message: e.to_string(),
            })?;
        Ok(env.data.as_str().map_or_default(str::to_owned))
    }

    /// Converts a stopped VM into a Proxmox template (`POST /nodes/{node}/qemu/{vmid}/template`).
    pub async fn convert_to_template(&self, node: &str, vmid: u32) -> Result<()> {
        let path = format!("/nodes/{node}/qemu/{vmid}/template");
        let upid = self
            .send_form_optional_upid(Method::POST, &path, &BTreeMap::new())
            .await?;
        if !upid.is_empty() {
            self.poll_task(node, &upid, Duration::from_secs(120))
                .await?;
        }
        Ok(())
    }

    async fn get_json<T: serde::de::DeserializeOwned>(&self, path: &str) -> Result<T> {
        let url = format!("{}{}", self.base_url, path);
        let resp = self
            .http
            .get(&url)
            .header("Authorization", self.auth_header.as_str())
            .send()
            .await
            .map_err(|e| ProxmoxError::Http(self.redactor.redact(&e.to_string())))?;

        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            return Err(ProxmoxError::Api {
                method: "GET",
                path: path.to_owned(),
                status: status.as_u16(),
                body: self.redactor.redact(&text),
            });
        }
        serde_json::from_str(&text).map_err(|e| ProxmoxError::Json {
            path: path.to_owned(),
            message: e.to_string(),
        })
    }

    async fn send_form_optional_upid(
        &self,
        method: Method,
        path: &str,
        params: &BTreeMap<String, String>,
    ) -> Result<String> {
        let url = format!("{}{}", self.base_url, path);
        let method_label = match method {
            Method::POST => "POST",
            Method::PUT => "PUT",
            _ => "REQUEST",
        };
        let resp = self
            .http
            .request(method, &url)
            .header("Authorization", self.auth_header.as_str())
            .form(params)
            .send()
            .await
            .map_err(|e| ProxmoxError::Http(self.redactor.redact(&e.to_string())))?;

        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            return Err(ProxmoxError::Api {
                method: method_label,
                path: path.to_owned(),
                status: status.as_u16(),
                body: self.redactor.redact(&text),
            });
        }
        let env: PveEnvelope<Value> =
            serde_json::from_str(&text).map_err(|e| ProxmoxError::Json {
                path: path.to_owned(),
                message: e.to_string(),
            })?;
        Ok(env.data.as_str().map_or_default(str::to_owned))
    }
}

/// Extracts the first usable non-loopback, non-link-local IPv4 address from QGA interfaces.
#[must_use]
pub fn extract_guest_ipv4(interfaces: &[QgaInterface]) -> Option<String> {
    for iface in interfaces {
        if iface.name == "lo" || iface.name.starts_with("Loopback") {
            continue;
        }
        for addr in &iface.ip_addresses {
            if addr.ip_address_type == "ipv4"
                && !addr.ip_address.starts_with("127.")
                && !addr.ip_address.starts_with("169.254.")
                && addr.ip_address.parse::<std::net::Ipv4Addr>().is_ok()
            {
                return Some(addr.ip_address.clone());
            }
        }
    }
    None
}

/// Pure helper building `POST /api2/json/nodes/{node}/qemu` form parameters for VM creation.
#[must_use]
pub fn build_create_vm_params(
    config: &ImageConfig,
    pve: &ProxmoxBuilderConfig,
    vmid: u32,
    seed_iso_volid: Option<&str>,
) -> BTreeMap<String, String> {
    let mut params = BTreeMap::new();

    let vm_name = pve
        .template_name
        .clone()
        .unwrap_or_else(|| format!("{}-{}", config.name, config.version));
    let ostype = match config.os {
        GuestOs::Windows => "win11",
        GuestOs::Linux => "l26",
        GuestOs::Freebsd | GuestOs::Openbsd => "other",
    };
    let arch = match config.arch {
        GuestArch::X86_64 => "x86_64",
        GuestArch::Aarch64 => "aarch64",
    };

    params.insert("vmid".to_owned(), vmid.to_string());
    params.insert("name".to_owned(), vm_name);
    params.insert("memory".to_owned(), pve.memory_mb.to_string());
    params.insert("cores".to_owned(), pve.cores.to_string());
    params.insert("sockets".to_owned(), pve.sockets.to_string());
    params.insert("ostype".to_owned(), ostype.to_owned());
    params.insert("arch".to_owned(), arch.to_owned());
    params.insert("scsihw".to_owned(), "virtio-scsi-pci".to_owned());
    params.insert("agent".to_owned(), "1".to_owned());

    if let Some(cloud_img) = &pve.cloud_image {
        params.insert(
            "scsi0".to_owned(),
            format!("{}:0,import-from={cloud_img},discard=on", pve.storage),
        );
    } else {
        params.insert(
            "scsi0".to_owned(),
            format!("{}:{},discard=on", pve.storage, pve.disk_size_gb),
        );
    }

    if let Some(iso) = &pve.iso {
        params.insert("ide2".to_owned(), format!("{iso},media=cdrom"));
    }
    if let Some(seed) = seed_iso_volid {
        params.insert("ide3".to_owned(), format!("{seed},media=cdrom"));
    }
    if let Some(virtio) = &pve.virtio_iso {
        params.insert("ide0".to_owned(), format!("{virtio},media=cdrom"));
    }

    let net_val = match pve.vlan_tag {
        Some(tag) => format!("virtio,bridge={},tag={tag}", pve.bridge),
        None => format!("virtio,bridge={}", pve.bridge),
    };
    params.insert("net0".to_owned(), net_val);

    if pve.efi_disk {
        params.insert("bios".to_owned(), "ovmf".to_owned());
        params.insert(
            "efidisk0".to_owned(),
            format!("{}:1,efitype=4m,pre-enrolled-keys=1", pve.storage),
        );
    }
    if pve.tpm {
        params.insert(
            "tpmstate0".to_owned(),
            format!("{}:1,version=v2.0", pve.storage),
        );
    }
    if let Some(pool) = &pve.pool {
        params.insert("pool".to_owned(), pool.clone());
    }
    if !pve.template_tags.is_empty() {
        params.insert("tags".to_owned(), pve.template_tags.join(";"));
    }

    params
}
