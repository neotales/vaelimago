//! Validators for `cloud-init` (`user-data` / `network-config`) and Windows
//! `Autounattend.xml` seed files (`vimg seed validate`).

use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::{IsoError, Result};

/// Kind of seed document validated.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum SeedFileKind {
    /// Linux `cloud-init` `#cloud-config` or YAML metadata/network-config.
    CloudInit,
    /// Windows `Autounattend.xml` / `unattend.xml`.
    WindowsAutounattend,
}

/// Validation report returned by [`validate_seed_file`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SeedValidationReport {
    /// Detected seed format.
    pub kind: SeedFileKind,
    /// Non-fatal warnings (e.g. plaintext OOBE password before Sysprep).
    pub warnings: Vec<String>,
}

/// Validates a `cloud-init` YAML file or Windows `Autounattend.xml` file offline.
pub fn validate_seed_file(path: &Path) -> Result<SeedValidationReport> {
    let text = std::fs::read_to_string(path)?;
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map_or_default(str::to_ascii_lowercase);

    if ext == "xml" || text.trim_start().starts_with('<') {
        validate_autounattend_xml(path, &text)
    } else {
        validate_cloud_init_yaml(path, &text)
    }
}

fn validate_cloud_init_yaml(path: &Path, text: &str) -> Result<SeedValidationReport> {
    let mut warnings = Vec::new();
    let filename = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default();

    let is_meta_or_net = filename.contains("meta-data") || filename.contains("network-config");
    if !is_meta_or_net && !text.trim_start().starts_with("#cloud-config") {
        return Err(IsoError::Iso(
            "cloud-init user-data must begin with `#cloud-config` header".to_owned(),
        ));
    }

    let parsed: Value = serde_saphyr::from_str(text)
        .map_err(|e| IsoError::Iso(format!("invalid cloud-init YAML: {e}")))?;
    let Some(obj) = parsed.as_object() else {
        return Err(IsoError::Iso(
            "cloud-init seed YAML must have a top-level mapping/object".to_owned(),
        ));
    };

    if obj.get("ssh_pwauth").and_then(Value::as_bool) == Some(true) {
        warnings.push(
            "`ssh_pwauth: true` enables password SSH auth; prefer ephemeral keys/certs".to_owned(),
        );
    }

    for forbidden in ["password", "plain_text_passwd"] {
        if let Some(val) = obj.get(forbidden).and_then(Value::as_str)
            && !val.trim().is_empty()
        {
            return Err(IsoError::Iso(format!(
                "plaintext cloud-init `{forbidden}` is disallowed; use hashed `passwd` or SSH keys"
            )));
        }
    }

    if let Some(users) = obj.get("users").and_then(Value::as_array) {
        for user in users {
            if let Some(u) = user.as_object() {
                for forbidden in ["password", "plain_text_passwd"] {
                    if let Some(val) = u.get(forbidden).and_then(Value::as_str)
                        && !val.trim().is_empty()
                    {
                        return Err(IsoError::Iso(format!(
                            "plaintext cloud-init user `{forbidden}` is disallowed; use hashed `passwd` or `lock_passwd: true`"
                        )));
                    }
                }
                if let Some(passwd) = u.get("passwd").and_then(Value::as_str)
                    && !is_hashed_or_locked_passwd(passwd)
                {
                    return Err(IsoError::Iso(
                        "cloud-init user `passwd` appears unhashed; use a crypt hash (`$6$...`) or `lock_passwd: true`"
                            .to_owned(),
                    ));
                }
            }
        }
    }

    if let Some(chpasswd) = obj.get("chpasswd").and_then(Value::as_object) {
        if chpasswd.get("type").and_then(Value::as_str) == Some("text") {
            return Err(IsoError::Iso(
                "plaintext `chpasswd.type: text` is disallowed in cloud-init seed".to_owned(),
            ));
        }
        if let Some(list) = chpasswd.get("list").and_then(Value::as_str) {
            for line in list.lines().filter(|l| !l.trim().is_empty()) {
                if let Some((_, pw)) = line.split_once(':')
                    && !pw.eq_ignore_ascii_case("RANDOM")
                    && !is_hashed_or_locked_passwd(pw)
                {
                    return Err(IsoError::Iso(
                        "plaintext password entry in `chpasswd.list` is disallowed".to_owned(),
                    ));
                }
            }
        }
    }

    Ok(SeedValidationReport {
        kind: SeedFileKind::CloudInit,
        warnings,
    })
}

fn is_hashed_or_locked_passwd(value: &str) -> bool {
    let trimmed = value.trim();
    trimmed.is_empty()
        || trimmed == "*"
        || trimmed == "!"
        || trimmed == "!!"
        || trimmed.starts_with('$')
}

fn validate_autounattend_xml(path: &Path, text: &str) -> Result<SeedValidationReport> {
    let mut warnings = Vec::new();
    if !text.contains("<unattend") || !text.contains("</unattend>") {
        return Err(IsoError::Iso(
            "Windows unattend XML must contain `<unattend>...</unattend>` root element".to_owned(),
        ));
    }
    check_balanced_xml_tags(text)?;

    if !text.contains("urn:schemas-microsoft-com:unattend") {
        warnings.push("missing standard Microsoft unattend XML namespace".to_owned());
    }

    let filename = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    let has_pe = text.contains("pass=\"windowsPE\"") || text.contains("pass='windowsPE'");
    let has_oobe = text.contains("pass=\"oobeSystem\"") || text.contains("pass='oobeSystem'");

    if !has_oobe {
        return Err(IsoError::Iso(
            "Windows unattend XML must include an `oobeSystem` settings pass".to_owned(),
        ));
    }
    if !filename.contains("sysprep") && !has_pe {
        return Err(IsoError::Iso(
            "Windows Autounattend.xml must include a `windowsPE` settings pass".to_owned(),
        ));
    }

    if text.contains("<PlainText>true</PlainText>") {
        warnings.push(
            "`Autounattend.xml` contains `<PlainText>true</PlainText>` credentials; ensure passwords are ephemeral and scrubbed before Sysprep"
                .to_owned(),
        );
    }

    Ok(SeedValidationReport {
        kind: SeedFileKind::WindowsAutounattend,
        warnings,
    })
}

fn check_balanced_xml_tags(xml: &str) -> Result<()> {
    let bytes = xml.as_bytes();
    let mut i = 0;
    let mut stack: Vec<String> = Vec::new();
    let mut saw_root = false;

    while i < bytes.len() {
        if bytes[i] != b'<' {
            i += 1;
            continue;
        }
        let rest = &xml[i..];
        if rest.starts_with("<!--") {
            let Some(end) = rest.find("-->") else {
                return Err(IsoError::Iso("unclosed XML comment".to_owned()));
            };
            i += end + 3;
            continue;
        }
        if rest.starts_with("<?") {
            let Some(end) = rest.find("?>") else {
                return Err(IsoError::Iso(
                    "unclosed XML processing instruction".to_owned(),
                ));
            };
            i += end + 2;
            continue;
        }
        if rest.starts_with("<![CDATA[") {
            let Some(end) = rest.find("]]>") else {
                return Err(IsoError::Iso("unclosed XML CDATA section".to_owned()));
            };
            i += end + 3;
            continue;
        }

        let Some(end_rel) = find_tag_end(rest) else {
            return Err(IsoError::Iso("unclosed XML tag `<`".to_owned()));
        };
        let inside = rest[1..end_rel].trim();
        i += end_rel + 1;

        if inside.is_empty() || inside.starts_with('!') {
            continue;
        }
        if let Some(close_name) = inside.strip_prefix('/') {
            let tag = close_name.split_whitespace().next().unwrap_or("");
            let Some(expected) = stack.pop() else {
                return Err(IsoError::Iso(format!(
                    "unexpected closing XML tag `</{tag}>`"
                )));
            };
            if expected != tag {
                return Err(IsoError::Iso(format!(
                    "mismatched XML closing tag `</{tag}>`; expected `</{expected}>`"
                )));
            }
        } else {
            let self_closing = inside.ends_with('/');
            let name_part = inside.trim_end_matches('/').trim();
            let tag = name_part.split_whitespace().next().unwrap_or("");
            if tag.is_empty() {
                return Err(IsoError::Iso("empty XML element name".to_owned()));
            }
            if stack.is_empty() {
                if saw_root {
                    return Err(IsoError::Iso(format!(
                        "multiple XML root elements encountered (`<{tag}>`)"
                    )));
                }
                saw_root = true;
            }
            if !self_closing {
                stack.push(tag.to_owned());
            }
        }
    }

    if let Some(unclosed) = stack.last() {
        return Err(IsoError::Iso(format!(
            "unclosed XML element `<{unclosed}>`"
        )));
    }
    if !saw_root {
        return Err(IsoError::Iso("missing XML root element".to_owned()));
    }
    Ok(())
}

fn find_tag_end(s: &str) -> Option<usize> {
    let mut quote: Option<u8> = None;
    for (idx, b) in s.bytes().enumerate() {
        match quote {
            Some(q) if b == q => quote = None,
            None if b == b'"' || b == b'\'' => quote = Some(b),
            None if b == b'>' => return Some(idx),
            Some(_) | None => {}
        }
    }
    None
}
