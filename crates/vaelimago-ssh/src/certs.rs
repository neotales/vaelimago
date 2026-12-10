//! Ephemeral per-build Ed25519 SSH CA, OpenSSH v01 User & Host certificate
//! issuance, OpenSSH PEM key formatting, and ephemeral X.509 certificate helper.

use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use ed25519_dalek::{Signer, SigningKey};
use neotales_ssh::Writer;
use neotales_ssh::hostkey::Ed25519Signer;
use neotales_x509::ssh_cert::{
    CertificateType, SSH_ED25519, SSH_ED25519_CERT_V01, VerifiedCertificate, verify_certificate,
};
use neotales_x509::{CertificateBuilder, DistinguishedName};
use zeroize::Zeroizing;

use crate::error::{Result, SshError};

/// RAM-only ephemeral Ed25519 keypair wrapped in `Zeroizing`.
#[derive(Clone)]
pub struct EphemeralEd25519Key {
    seed: Zeroizing<[u8; 32]>,
    public_bytes: [u8; 32],
    comment: String,
}

impl std::fmt::Debug for EphemeralEd25519Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EphemeralEd25519Key")
            .field("comment", &self.comment)
            .field("public_key_line", &self.openssh_public_line())
            .finish_non_exhaustive()
    }
}

impl EphemeralEd25519Key {
    /// Generates a fresh cryptographic Ed25519 keypair from OS entropy.
    pub fn generate(comment: impl Into<String>) -> Result<Self> {
        let mut seed = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *seed)
            .map_err(|e| SshError::Certificate(format!("RNG failure generating SSH key: {e}")))?;
        let signing = SigningKey::from_bytes(&seed);
        let public_bytes = signing.verifying_key().to_bytes();
        Ok(Self {
            seed,
            public_bytes,
            comment: comment.into(),
        })
    }

    /// Creates a `neotales_ssh::hostkey::Ed25519Signer` cloned from this key's seed.
    #[must_use]
    pub fn to_ssh_signer(&self) -> Ed25519Signer {
        let mut seed_copy = Zeroizing::new(*self.seed);
        Ed25519Signer::from_seed(&mut seed_copy)
    }

    /// Returns the raw 32-byte Ed25519 public key.
    #[must_use]
    pub const fn public_bytes(&self) -> &[u8; 32] {
        &self.public_bytes
    }

    /// Encodes the SSH wire public key blob (`string "ssh-ed25519" || string pubkey`).
    pub fn public_key_blob(&self) -> Result<Vec<u8>> {
        let mut w = Writer::new();
        w.write_string(SSH_ED25519)
            .map_err(|e| SshError::Certificate(e.to_string()))?;
        w.write_string(&self.public_bytes)
            .map_err(|e| SshError::Certificate(e.to_string()))?;
        Ok(w.into_bytes())
    }

    /// Formats the single-line OpenSSH public key (`ssh-ed25519 <b64> <comment>`).
    #[must_use]
    pub fn openssh_public_line(&self) -> String {
        let blob = self.public_key_blob().unwrap_or_default();
        let b64 = BASE64_STD.encode(blob);
        if self.comment.is_empty() {
            format!("{SSH_ED25519} {b64}")
        } else {
            format!("{SSH_ED25519} {b64} {}", self.comment)
        }
    }

    /// Encodes an unencrypted OpenSSH v1 private key PEM (`-----BEGIN OPENSSH PRIVATE KEY-----`).
    pub fn to_openssh_pem(&self) -> Result<Zeroizing<String>> {
        // Unencrypted ephemeral key; derive checkint from public key bytes for deterministic seed ISOs.
        let check = u32::from_be_bytes([
            self.public_bytes[0],
            self.public_bytes[1],
            self.public_bytes[2],
            self.public_bytes[3],
        ]);

        let pub_blob = self.public_key_blob()?;

        let mut priv_sec = Zeroizing::new(Vec::with_capacity(160));
        priv_sec.extend_from_slice(&check.to_be_bytes());
        priv_sec.extend_from_slice(&check.to_be_bytes());
        write_ssh_string(&mut priv_sec, SSH_ED25519.as_bytes());
        write_ssh_string(&mut priv_sec, &self.public_bytes);
        let mut seed_and_pub = Zeroizing::new([0u8; 64]);
        seed_and_pub[..32].copy_from_slice(&*self.seed);
        seed_and_pub[32..].copy_from_slice(&self.public_bytes);
        write_ssh_string(&mut priv_sec, &*seed_and_pub);
        write_ssh_string(&mut priv_sec, self.comment.as_bytes());
        // Pad to cipher block size (8 bytes for "none").
        let mut pad: u8 = 1;
        while priv_sec.len() % 8 != 0 {
            priv_sec.push(pad);
            pad = pad.wrapping_add(1);
        }

        let mut body = Zeroizing::new(Vec::with_capacity(256));
        body.extend_from_slice(b"openssh-key-v1\0");
        write_ssh_string(&mut body, b"none"); // ciphername
        write_ssh_string(&mut body, b"none"); // kdfname
        write_ssh_string(&mut body, b""); // kdfoptions
        body.extend_from_slice(&1u32.to_be_bytes()); // nkeys = 1
        write_ssh_string(&mut body, &pub_blob);
        write_ssh_string(&mut body, &priv_sec);

        let b64 = Zeroizing::new(BASE64_STD.encode(&*body));
        let mut pem = Zeroizing::new(String::from("-----BEGIN OPENSSH PRIVATE KEY-----\n"));
        for chunk in b64.as_bytes().chunks(70) {
            if let Ok(line) = std::str::from_utf8(chunk) {
                pem.push_str(line);
                pem.push('\n');
            }
        }
        pem.push_str("-----END OPENSSH PRIVATE KEY-----\n");
        Ok(pem)
    }

    fn sign_raw(&self, data: &[u8]) -> [u8; 64] {
        let sk = SigningKey::from_bytes(&self.seed);
        sk.sign(data).to_bytes()
    }
}

fn write_ssh_string(buf: &mut Vec<u8>, bytes: &[u8]) {
    #[allow(clippy::cast_possible_truncation)]
    let len = bytes.len() as u32;
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(bytes);
}

/// Issued OpenSSH v01 Ed25519 certificate (`ssh-ed25519-cert-v01@openssh.com`).
#[derive(Debug, Clone)]
pub struct IssuedSshCertificate {
    /// Raw OpenSSH certificate wire blob.
    pub wire_blob: Vec<u8>,
    /// Key ID embedded in the certificate.
    pub key_id: String,
    /// Certificate type (`User` or `Host`).
    pub cert_type: CertificateType,
    /// Validity start (Unix seconds).
    pub valid_after: u64,
    /// Validity end (Unix seconds).
    pub valid_before: u64,
}

impl IssuedSshCertificate {
    /// Formats a single-line `ssh-ed25519-cert-v01@openssh.com <b64> <key_id>` certificate string.
    #[must_use]
    pub fn to_openssh_cert_line(&self) -> String {
        format!(
            "{SSH_ED25519_CERT_V01} {} {}",
            BASE64_STD.encode(&self.wire_blob),
            self.key_id
        )
    }

    /// Verifies this certificate using `neotales_x509::ssh_cert::verify_certificate`.
    pub fn verify(
        &self,
        principal: &str,
        now_unix: u64,
        ca_public_blob: &[u8],
    ) -> Result<VerifiedCertificate> {
        verify_certificate(
            &self.wire_blob,
            self.cert_type,
            principal,
            now_unix,
            &[],
            ca_public_blob,
        )
        .map_err(|e| SshError::Certificate(format!("certificate verification failed: {e:?}")))
    }
}

/// Ephemeral per-build Ed25519 SSH Certificate Authority + issued User/Host identities.
#[derive(Debug, Clone)]
pub struct EphemeralBuildIdentity {
    /// Ephemeral User CA keypair (used to sign per-build user certs; guest trusts its public key).
    pub user_ca: EphemeralEd25519Key,
    /// Ephemeral Host CA keypair (used to sign guest host cert; client trusts via `@cert-authority`).
    pub host_ca: EphemeralEd25519Key,
    /// Ephemeral client user keypair.
    pub user_key: EphemeralEd25519Key,
    /// Signed OpenSSH User Certificate (`cert_type = 1`).
    pub user_cert: IssuedSshCertificate,
    /// Ephemeral guest SSH host keypair (injected into guest `/etc/ssh/vimg_host_ed25519_key`).
    pub guest_host_key: EphemeralEd25519Key,
    /// Signed OpenSSH Host Certificate (`cert_type = 2`) for `guest_host_key`.
    pub guest_host_cert: IssuedSshCertificate,
}

impl EphemeralBuildIdentity {
    /// Generates a fresh per-build SSH CA pair, user keypair + user cert, and
    /// guest host keypair + host cert valid for `ttl_secs`.
    pub fn generate(
        build_id: &str,
        username: &str,
        extra_user_principals: &[String],
        host_principals: &[String],
        ttl_secs: u64,
    ) -> Result<Self> {
        let now = current_unix_secs();
        // Backdate valid_after by 60s to tolerate small clock skew during early boot.
        let valid_after = now.saturating_sub(60);
        let valid_before = now.saturating_add(ttl_secs);

        let user_ca = EphemeralEd25519Key::generate(format!("vimg-user-ca-{build_id}"))?;
        let host_ca = EphemeralEd25519Key::generate(format!("vimg-host-ca-{build_id}"))?;
        let user_key = EphemeralEd25519Key::generate(format!("vimg-user-{build_id}"))?;
        let guest_host_key = EphemeralEd25519Key::generate(format!("vimg-host-{build_id}"))?;

        let mut user_principals = vec![username.to_owned()];
        for p in extra_user_principals {
            if !p.is_empty() && !user_principals.contains(p) {
                user_principals.push(p.clone());
            }
        }

        let user_cert = issue_ed25519_cert(
            &user_ca,
            &user_key,
            CertificateType::User,
            &format!("vimg-build-{build_id}-{username}"),
            &user_principals,
            valid_after,
            valid_before,
            1,
        )?;
        user_cert.verify(username, now, &user_ca.public_key_blob()?)?;

        let mut host_list = host_principals.to_vec();
        for default_h in ["127.0.0.1", "localhost"] {
            if !host_list.iter().any(|h| h == default_h) {
                host_list.push(default_h.to_owned());
            }
        }
        let guest_host_cert = issue_ed25519_cert(
            &host_ca,
            &guest_host_key,
            CertificateType::Host,
            &format!("vimg-guest-{build_id}"),
            &host_list,
            valid_after,
            valid_before,
            2,
        )?;
        guest_host_cert.verify("127.0.0.1", now, &host_ca.public_key_blob()?)?;

        Ok(Self {
            user_ca,
            host_ca,
            user_key,
            user_cert,
            guest_host_key,
            guest_host_cert,
        })
    }

    /// Formats an OpenSSH `known_hosts` `@cert-authority` line trusting `host_ca` for any build host.
    #[must_use]
    pub fn known_hosts_cert_authority(&self) -> String {
        format!("@cert-authority * {}\n", self.host_ca.openssh_public_line())
    }

    /// Formats an OpenSSH `known_hosts` line pinning `guest_host_key` for `[host]:port` (raw fallback).
    #[must_use]
    pub fn known_hosts_host_pin(&self, host: &str, port: u16) -> String {
        if port == 22 {
            format!("{host} {}\n", self.guest_host_key.openssh_public_line())
        } else {
            format!(
                "[{host}]:{port} {}\n",
                self.guest_host_key.openssh_public_line()
            )
        }
    }
}

/// Signs and returns an OpenSSH v01 Ed25519 certificate (`ssh-ed25519-cert-v01@openssh.com`).
#[allow(clippy::too_many_arguments)]
pub fn issue_ed25519_cert(
    ca_key: &EphemeralEd25519Key,
    subject_key: &EphemeralEd25519Key,
    cert_type: CertificateType,
    key_id: &str,
    principals: &[String],
    valid_after: u64,
    valid_before: u64,
    serial: u64,
) -> Result<IssuedSshCertificate> {
    let mut nonce = [0u8; 32];
    getrandom::fill(&mut nonce)
        .map_err(|e| SshError::Certificate(format!("RNG failure generating cert nonce: {e}")))?;

    let mut principals_buf = Writer::new();
    for principal in principals {
        principals_buf
            .write_string(principal)
            .map_err(|e| SshError::Certificate(e.to_string()))?;
    }

    // Standard OpenSSH user extensions (lexicographically ordered per PROTOCOL.certkeys).
    let mut extensions_buf = Writer::new();
    if cert_type == CertificateType::User {
        for ext in ["permit-pty", "permit-user-rc"] {
            extensions_buf
                .write_string(ext)
                .map_err(|e| SshError::Certificate(e.to_string()))?;
            extensions_buf
                .write_string(b"")
                .map_err(|e| SshError::Certificate(e.to_string()))?;
        }
    }

    let ca_blob = ca_key.public_key_blob()?;

    let mut cert = Writer::new();
    cert.write_string(SSH_ED25519_CERT_V01)
        .map_err(|e| SshError::Certificate(e.to_string()))?;
    cert.write_string(&nonce)
        .map_err(|e| SshError::Certificate(e.to_string()))?;
    cert.write_string(subject_key.public_bytes())
        .map_err(|e| SshError::Certificate(e.to_string()))?;
    cert.write_uint64(serial);
    cert.write_uint32(cert_type.as_u32());
    cert.write_string(key_id)
        .map_err(|e| SshError::Certificate(e.to_string()))?;
    cert.write_string(principals_buf.as_bytes())
        .map_err(|e| SshError::Certificate(e.to_string()))?;
    cert.write_uint64(valid_after);
    cert.write_uint64(valid_before);
    cert.write_string(b"") // critical options (empty)
        .map_err(|e| SshError::Certificate(e.to_string()))?;
    cert.write_string(extensions_buf.as_bytes())
        .map_err(|e| SshError::Certificate(e.to_string()))?;
    cert.write_string(b"") // reserved
        .map_err(|e| SshError::Certificate(e.to_string()))?;
    cert.write_string(&ca_blob)
        .map_err(|e| SshError::Certificate(e.to_string()))?;

    let raw_sig = ca_key.sign_raw(cert.as_bytes());
    let mut sig_wire = Writer::new();
    sig_wire
        .write_string(SSH_ED25519)
        .map_err(|e| SshError::Certificate(e.to_string()))?;
    sig_wire
        .write_string(&raw_sig)
        .map_err(|e| SshError::Certificate(e.to_string()))?;

    cert.write_string(sig_wire.as_bytes())
        .map_err(|e| SshError::Certificate(e.to_string()))?;

    Ok(IssuedSshCertificate {
        wire_blob: cert.into_bytes(),
        key_id: key_id.to_owned(),
        cert_type,
        valid_after,
        valid_before,
    })
}

/// Generates a short-lived self-signed X.509 certificate PEM pair via `neotales-x509`
/// for ephemeral HTTPS/mTLS endpoints if needed by a build.
pub fn generate_ephemeral_x509(
    common_name: &str,
    ttl_secs: i64,
) -> Result<(String, Zeroizing<String>)> {
    let now = time::OffsetDateTime::now_utc();
    let end = now + time::Duration::seconds(ttl_secs.max(60));
    let built = CertificateBuilder::new()
        .subject(DistinguishedName::new().common_name(common_name))
        .validity(now, end)
        .not_ca()
        .generate_ed25519()
        .map_err(|e| SshError::Certificate(format!("X.509 builder error: {e}")))?
        .build()
        .map_err(|e| SshError::Certificate(format!("X.509 build error: {e}")))?;

    Ok((built.certificate.pem, built.private_key.pem))
}

#[must_use]
pub(crate) fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}
