//! Configuration parsing, serialization, and JSON Schema generation for
//! JSON, YAML, and TOML declarative formats.

use std::path::Path;

use crate::config::ImageConfig;
use crate::error::{CoreError, Result};

/// Supported declarative configuration file formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ConfigFormat {
    /// JSON (`.json`).
    Json,
    /// YAML (`.yaml` / `.yml`).
    Yaml,
    /// TOML (`.toml`).
    Toml,
}

impl ConfigFormat {
    /// Infers configuration format from a file extension.
    #[must_use]
    pub fn from_path(path: &Path) -> Option<Self> {
        let ext = path.extension()?.to_str()?.to_ascii_lowercase();
        match ext.as_str() {
            "json" => Some(Self::Json),
            "yaml" | "yml" => Some(Self::Yaml),
            "toml" => Some(Self::Toml),
            _ => None,
        }
    }

    /// Parses format from a CLI flag string (`json`, `yaml`, `yml`, `toml`).
    pub fn parse_name(name: &str) -> Result<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "json" => Ok(Self::Json),
            "yaml" | "yml" => Ok(Self::Yaml),
            "toml" => Ok(Self::Toml),
            other => Err(CoreError::parse(
                "VIMG_UNSUPPORTED_FORMAT",
                format!("unsupported config format `{other}`; expected json, yaml, or toml"),
            )),
        }
    }

    /// Canonical lowercase format name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::Yaml => "yaml",
            Self::Toml => "toml",
        }
    }
}

/// Parses an [`ImageConfig`] from raw text in the specified [`ConfigFormat`].
pub fn parse_config(input: &str, format: ConfigFormat) -> Result<ImageConfig> {
    match format {
        ConfigFormat::Json => serde_json::from_str(input)
            .map_err(|e| CoreError::parse("VIMG_JSON_PARSE", e.to_string())),
        ConfigFormat::Yaml => serde_saphyr::from_str(input)
            .map_err(|e| CoreError::parse("VIMG_YAML_PARSE", e.to_string())),
        ConfigFormat::Toml => {
            toml::from_str(input).map_err(|e| CoreError::parse("VIMG_TOML_PARSE", e.to_string()))
        }
    }
}

/// Renders an [`ImageConfig`] into JSON, YAML, or TOML text.
pub fn render_config(config: &ImageConfig, format: ConfigFormat) -> Result<String> {
    match format {
        ConfigFormat::Json => serde_json::to_string_pretty(config)
            .map_err(|e| CoreError::parse("VIMG_JSON_RENDER", e.to_string())),
        ConfigFormat::Yaml => serde_saphyr::to_string(config)
            .map_err(|e| CoreError::parse("VIMG_YAML_RENDER", e.to_string())),
        ConfigFormat::Toml => toml::to_string_pretty(config)
            .map_err(|e| CoreError::parse("VIMG_TOML_RENDER", e.to_string())),
    }
}

/// Generates the JSON Schema (Draft 2020-12) for [`ImageConfig`].
pub fn generate_json_schema() -> Result<String> {
    let schema = schemars::schema_for!(ImageConfig);
    serde_json::to_string_pretty(&schema)
        .map_err(|e| CoreError::parse("VIMG_SCHEMA_RENDER", e.to_string()))
}
