//! Proxmox VE [`ImageDriver`] implementation.

use std::collections::BTreeMap;
use std::time::Duration;

use async_trait::async_trait;
use serde_json::json;
use tracing::{info, warn};
use vaelimago_core::{
    BuildContext, BuildResult, BuilderConfig, BuiltArtifact, CacheEntry, CachePolicy, CoreError,
    GuestOs, ImageConfig, ImageDriver, ProxmoxBuilderConfig, Result,
    builder_profile_digest_redacted, compute_step_cache_key_redacted, now_unix_secs,
};
use vaelimago_iso::write_seed_iso_for_build;
use vaelimago_ssh::{
    EphemeralBuildIdentity, GuestRuntimeManager, SshCommunicator, SshTarget, execute_step_over_ssh,
    run_mandatory_seal,
};

use crate::client::{ProxmoxClient, build_create_vm_params};
use crate::error::ProxmoxError;

/// Proxmox VE builder driver (`BuilderConfig::Proxmox`).
#[derive(Debug, Default, Clone, Copy)]
pub struct ProxmoxDriver;

#[async_trait]
impl ImageDriver for ProxmoxDriver {
    fn name(&self) -> &'static str {
        "proxmox"
    }

    fn validate(&self, config: &ImageConfig) -> Result<()> {
        let BuilderConfig::Proxmox(pve) = &config.builder else {
            return Err(CoreError::Validation(
                "ProxmoxDriver requires a `proxmox` builder config".to_owned(),
            ));
        };
        if pve.endpoint.trim().is_empty() || pve.node.trim().is_empty() {
            return Err(ProxmoxError::Validation(
                "proxmox builder requires non-empty `endpoint` and `node`".to_owned(),
            )
            .into());
        }
        if pve.storage.trim().is_empty() {
            return Err(ProxmoxError::Validation(
                "proxmox builder requires non-empty `storage`".to_owned(),
            )
            .into());
        }
        if pve.iso.is_none() && pve.cloud_image.is_none() {
            return Err(ProxmoxError::Validation(
                "proxmox builder requires either `iso` or `cloudImage`".to_owned(),
            )
            .into());
        }
        Ok(())
    }

    async fn build(&self, ctx: &mut BuildContext) -> Result<BuildResult> {
        let BuilderConfig::Proxmox(pve) = ctx.config.builder.clone() else {
            return Err(CoreError::Validation(
                "ProxmoxDriver requires a `proxmox` builder config".to_owned(),
            ));
        };

        std::fs::create_dir_all(&ctx.work_dir)?;
        std::fs::create_dir_all(&ctx.output_dir)?;

        let endpoint =
            ctx.resolver
                .resolve_value(&pve.endpoint, &mut ctx.secrets, &ctx.redactor)?;
        let token_id =
            ctx.resolver
                .resolve_value(&pve.token_id, &mut ctx.secrets, &ctx.redactor)?;
        let token_secret =
            ctx.resolver
                .resolve_value(&pve.token_secret, &mut ctx.secrets, &ctx.redactor)?;
        ctx.redactor.register(token_secret.as_str());

        let client = ProxmoxClient::new(
            endpoint.as_str(),
            token_id.as_str(),
            token_secret,
            pve.insecure_tls,
            ctx.redactor.clone(),
        )?;

        let vmid = match pve.vm_id {
            Some(id) => id,
            None => client.next_vmid().await?,
        };
        let build_id = uuid::Uuid::new_v4().simple().to_string();
        let template_name = pve
            .template_name
            .clone()
            .unwrap_or_else(|| format!("{}-{}", ctx.config.name, ctx.config.version));

        let identity = EphemeralBuildIdentity::generate(
            &build_id,
            &ctx.config.ssh.username,
            &ctx.config.ssh.principals,
            &[],
            ctx.config.ssh.cert_ttl_secs,
        )
        .map_err(|e| ProxmoxError::Ssh(e.to_string()))?;

        // 1. Build and upload seed ISO (`CIDATA` / `VIMG_SEED`) if enabled.
        let uploaded_seed_vol = if ctx.config.seed.enabled {
            let local_seed = ctx.work_dir.join("vimg-seed.iso");
            let _ = write_seed_iso_for_build(&ctx.config, &identity, &build_id, &local_seed)
                .map_err(|e| ProxmoxError::SeedIso(e.to_string()))?;
            let bytes = std::fs::read(&local_seed)?;
            let remote_name = format!("vimg-seed-{vmid}-{}.iso", &build_id[..8]);
            Some(
                client
                    .upload_iso(&pve.node, &pve.iso_storage, &remote_name, bytes)
                    .await?,
            )
        } else {
            None
        };

        // 2. Create VM with VirtIO SCSI + EFI/TPM + QGA + seed/ISO drives.
        let params = build_create_vm_params(&ctx.config, &pve, vmid, uploaded_seed_vol.as_deref());
        let create_upid = client.create_vm(&pve.node, &params).await?;
        if let Err(err) = client
            .poll_task(&pve.node, &create_upid, Duration::from_secs(300))
            .await
        {
            cleanup_failed_vm(&client, &pve.node, vmid).await;
            return Err(err.into());
        }

        let exec_res =
            run_pve_provisioning(&client, vmid, &pve, &template_name, identity, ctx).await;

        if exec_res.is_err() {
            cleanup_failed_vm(&client, &pve.node, vmid).await;
        }
        exec_res
    }
}

async fn cleanup_failed_vm(client: &ProxmoxClient, node: &str, vmid: u32) {
    warn!(vmid, node, "cleaning up failed Proxmox builder VM");
    if let Ok(upid) = client.stop_vm(node, vmid).await {
        let _ = client.poll_task(node, &upid, Duration::from_secs(60)).await;
    }
    if let Ok(upid) = client.delete_vm(node, vmid).await {
        let _ = client
            .poll_task(node, &upid, Duration::from_secs(120))
            .await;
    }
}

async fn run_pve_provisioning(
    client: &ProxmoxClient,
    vmid: u32,
    pve: &ProxmoxBuilderConfig,
    template_name: &str,
    identity: EphemeralBuildIdentity,
    ctx: &mut BuildContext,
) -> Result<BuildResult> {
    info!(vmid, node = %pve.node, "starting Proxmox VM for SSH provisioning");
    let start_upid = client.start_vm(&pve.node, vmid).await?;
    client
        .poll_task(&pve.node, &start_upid, Duration::from_secs(120))
        .await?;

    let guest_ip = client
        .wait_for_guest_ip(
            &pve.node,
            vmid,
            Duration::from_secs(pve.agent_timeout_secs.max(1)),
        )
        .await?;
    info!(vmid, ip = %guest_ip, "discovered Proxmox guest IP via QGA");

    let mut ssh_cfg = ctx.config.ssh.clone();
    // Guest IP is dynamically assigned on bridge; pin ephemeral host key if cert lacks bridge IP SAN.
    ssh_cfg.host_cert_verification = false;
    let target = SshTarget {
        host: guest_ip.clone(),
        port: ssh_cfg.port,
        username: ssh_cfg.username.clone(),
        host_principal: guest_ip,
        os: ctx.config.os,
        identity,
        config: ssh_cfg,
    };

    let ssh = SshCommunicator::new(target, ctx.redactor.clone());
    ssh.wait_ready()
        .await
        .map_err(|e| ProxmoxError::Ssh(e.to_string()))?;

    let profile_digest = builder_profile_digest_redacted(&ctx.config, &ctx.redactor)?;
    let mut parent_key = format!(
        "base:{}:{}:{}",
        ctx.config.name,
        ctx.config.os.as_str(),
        ctx.config.arch.as_str()
    );
    let mut runtime_mgr = GuestRuntimeManager::new();

    for (idx, step) in ctx.config.steps.iter().enumerate() {
        execute_step_over_ssh(
            &ssh,
            &ctx.config,
            step,
            &mut ctx.secrets,
            &ctx.redactor,
            &ctx.resolver,
            &mut runtime_mgr,
            ctx.unsafe_no_seal,
        )
        .await
        .map_err(|e| ProxmoxError::StepFailed(ctx.redactor.redact(&e.to_string())))?;

        let step_key = compute_step_cache_key_redacted(
            &parent_key,
            step,
            &ctx.config,
            &profile_digest,
            &ctx.redactor,
        )?;
        if step.cache != CachePolicy::Never {
            let snap_name = format!("vimg-step-{idx}");
            let snap_desc = format!("vaelimago step {} ({})", step.id, ctx.config.version);
            if let Ok(snap_upid) = client
                .create_snapshot(&pve.node, vmid, &snap_name, Some(&snap_desc))
                .await
            {
                let _ = client
                    .poll_task(&pve.node, &snap_upid, Duration::from_secs(300))
                    .await;
                ctx.cache.record(CacheEntry {
                    key: step_key.clone(),
                    image_name: ctx.config.name.clone(),
                    step_id: step.id.clone(),
                    builder: "proxmox".to_owned(),
                    checkpoint_ref: format!("{}:{vmid}:{snap_name}", pve.node),
                    created_unix: now_unix_secs(),
                    size_bytes: None,
                });
            }
        }
        parent_key = step_key;
    }
    let _ = ctx.cache.save(&ctx.cache_dir);

    let sealed = if !ctx.unsafe_no_seal && ctx.config.seal.enabled {
        run_mandatory_seal(
            &ssh,
            ctx.config.os,
            &ctx.config.seal,
            &ctx.config.guest_runtimes,
        )
        .await
        .map_err(|e| ProxmoxError::SealFailed(ctx.redactor.redact(&e.to_string())))?;
        true
    } else {
        false
    };

    if ctx.config.os != GuestOs::Windows {
        let shut_upid = client.shutdown_vm(&pve.node, vmid).await?;
        let _ = client
            .poll_task(&pve.node, &shut_upid, Duration::from_secs(300))
            .await;
    }

    // Detach ephemeral seed ISO (`ide3`) before converting to template.
    let detach_params = BTreeMap::from([("delete".to_owned(), "ide3".to_owned())]);
    let _ = client.set_vm_config(&pve.node, vmid, &detach_params).await;

    // Apply versioned tags and description before templating.
    let mut tags = pve.template_tags.clone();
    let version_tag = sanitize_pve_tag(&format!("v{}", ctx.config.version));
    if !version_tag.is_empty() && !tags.contains(&version_tag) {
        tags.push(version_tag);
    }
    let desc = match &ctx.config.description {
        Some(d) => format!("{d} (version {})", ctx.config.version),
        None => format!(
            "Built by Vaelimago {}@{}",
            ctx.config.name, ctx.config.version
        ),
    };
    let mut meta_params = BTreeMap::from([("description".to_owned(), desc)]);
    if !tags.is_empty() {
        meta_params.insert("tags".to_owned(), tags.join(";"));
    }
    let _ = client.set_vm_config(&pve.node, vmid, &meta_params).await;

    client.convert_to_template(&pve.node, vmid).await?;

    let receipt_path = ctx.output_dir.join(format!("{template_name}.proxmox.json"));
    let target_ref = json!({
        "driver": "proxmox",
        "node": pve.node,
        "vmid": vmid,
        "templateName": template_name,
        "storage": pve.storage,
        "tags": tags,
    });
    std::fs::write(
        &receipt_path,
        serde_json::to_vec_pretty(&target_ref).unwrap_or_default(),
    )?;
    let size_bytes = std::fs::metadata(&receipt_path)?.len();

    Ok(BuildResult {
        artifacts: vec![BuiltArtifact {
            path: receipt_path,
            format: "proxmox-template".to_owned(),
            size_bytes,
        }],
        sealed,
        target_ref: Some(target_ref),
        packages: Vec::new(),
    })
}

fn sanitize_pve_tag(raw: &str) -> String {
    raw.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect()
}
