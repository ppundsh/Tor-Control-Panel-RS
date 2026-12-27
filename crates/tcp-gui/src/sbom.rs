use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use crate::platform::tor_binary::detect_tor_version;
use tcp_core::tools::file_sha256_hex;

const EMBEDDED_SBOM_JSON: &str = include_str!(concat!(env!("OUT_DIR"), "/sbom_data.json"));

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SbomPackage {
    pub name: String,
    pub version: String,
    pub license: String,
    pub repository: String,
    pub description: String,
    /// SHA-256 from Cargo.lock (what cargo checked the download against).
    #[serde(default)]
    pub checksum: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExternalComponentInfo {
    pub name: String,
    pub role: String,
    pub path: String,
    pub exists: bool,
    pub version: String,
    pub sha256: String,
}

pub fn load_embedded_sbom() -> Vec<SbomPackage> {
    serde_json::from_str(EMBEDDED_SBOM_JSON).unwrap_or_default()
}

pub fn inspect_external_components(exe_dir: &Path, tor_dir: &Path) -> Vec<ExternalComponentInfo> {
    let pt_dir = [
        tor_dir.join("Pluggable_Transports"),
        tor_dir.join("PluggableTransports"),
        tor_dir.to_path_buf(),
    ]
    .into_iter()
    .find(|d| d.exists())
    .unwrap_or_else(|| tor_dir.to_path_buf());

    let data_dir = exe_dir.join("Data");

    let candidates: [(&str, &str, PathBuf); 5] = [
        (crate::platform::TOR_EXE_NAME, "Tor Core Daemon (C Tor)", tor_dir.join(crate::platform::TOR_EXE_NAME)),
        (
            "lyrebird.exe",
            "Unified Pluggable Transport (obfs4/webtunnel/snowflake/meek)",
            pt_dir.join("lyrebird.exe"),
        ),
        (
            "conjure-client.exe",
            "Conjure Pluggable Transport",
            pt_dir.join("conjure-client.exe"),
        ),
        (
            "geoip",
            "Tor IPv4 GeoIP Database",
            [data_dir.join("geoip"), tor_dir.join("geoip")]
                .into_iter()
                .find(|p| p.exists())
                .unwrap_or_else(|| data_dir.join("geoip")),
        ),
        (
            "geoip6",
            "Tor IPv6 GeoIP Database",
            [data_dir.join("geoip6"), tor_dir.join("geoip6")]
                .into_iter()
                .find(|p| p.exists())
                .unwrap_or_else(|| data_dir.join("geoip6")),
        ),
    ];

    candidates
        .into_iter()
        .map(|(fname, role, full)| {
            let exists = full.exists();
            let version = if exists && fname == crate::platform::TOR_EXE_NAME {
                detect_tor_version(&full)
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "Unknown".to_string())
            } else {
                "-".to_string()
            };
            let sha256 = if exists {
                file_sha256_hex(&full).unwrap_or_else(|| "Error".to_string())
            } else {
                "Not found".to_string()
            };
            ExternalComponentInfo {
                name: fname.to_string(),
                role: role.to_string(),
                path: full.to_string_lossy().to_string(),
                exists,
                version,
                sha256,
            }
        })
        .chain(std::iter::once(embedded_flags()))
        .collect()
}

/// Embedded in the executable: flag-icons (MIT License, Panayiotis Lipiridis),
/// rasterised into assets/flags_48x36.png.
fn embedded_flags() -> ExternalComponentInfo {
    ExternalComponentInfo {
        name: "flag-icons (MIT)".to_string(),
        role: "Country flags (embedded)".to_string(),
        path: "embedded: assets/flags_48x36.png".to_string(),
        exists: true,
        version: "7.8.0".to_string(),
        sha256: "bab5f001b0a15b7f48e06d16a70bc0cfa18ec1bfe2168796566e5562efc02734".to_string(),
    }
}

/// The CycloneDX file of a release: what is inside the program, without the components
/// found on this computer.
pub fn release_cyclonedx_json() -> Result<String, String> {
    let crates = load_embedded_sbom();
    if crates.is_empty() {
        return Err("this build has no package list".into());
    }
    Ok(export_cyclonedx_json(&crates, &[embedded_flags()]))
}

/// Target triple the crate list was resolved for (set by build.rs).
pub const SBOM_TARGET: &str = env!("SBOM_TARGET");

/// CycloneDX license entry: a single SPDX id, or an expression ("MIT OR Apache-2.0").
fn license_entry(spdx: &str) -> serde_json::Value {
    let s = spdx.trim();
    if s.is_empty() || s == "Unknown" {
        serde_json::json!({ "license": { "name": "Unknown" } })
    } else if s.contains(' ') || s.contains('/') || s.contains('(') {
        serde_json::json!({ "expression": s.replace('/', " OR ") })
    } else {
        serde_json::json!({ "license": { "id": s } })
    }
}

pub fn export_cyclonedx_json(
    crates: &[SbomPackage],
    externals: &[ExternalComponentInfo],
) -> String {
    let components: Vec<serde_json::Value> = crates
        .iter()
        .map(|c| {
            serde_json::json!({
                "type": "library",
                "name": c.name,
                "version": c.version,
                "licenses": [license_entry(&c.license)],
                "description": c.description,
                "purl": format!("pkg:cargo/{}@{}", c.name, c.version),
                "hashes": if c.checksum.is_empty() {
                    serde_json::json!([])
                } else {
                    serde_json::json!([{ "alg": "SHA-256", "content": c.checksum }])
                },
            })
        })
        .chain(externals.iter().filter(|e| e.exists).map(|e| {
            serde_json::json!({
                "type": "application",
                "name": e.name,
                "version": e.version,
                "hashes": [{ "alg": "SHA-256", "content": e.sha256 }],
                "description": e.role,
            })
        }))
        .collect();

    let doc = serde_json::json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "component": {
                "type": "application",
                "name": "tor-control-panel-rs",
                "version": env!("CARGO_PKG_VERSION"),
                "licenses": [license_entry(env!("CARGO_PKG_LICENSE"))],
            },
            "properties": [{ "name": "build:target", "value": SBOM_TARGET }],
        },
        "components": components,
    });
    serde_json::to_string_pretty(&doc).unwrap_or_else(|_| "{}".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_release_file_lists_what_is_inside_the_program() {
        let doc: serde_json::Value = serde_json::from_str(&release_cyclonedx_json().unwrap()).unwrap();
        assert_eq!(doc["bomFormat"], "CycloneDX");
        let names: Vec<&str> = doc["components"].as_array().unwrap().iter().filter_map(|c| c["name"].as_str()).collect();
        assert!(names.contains(&"egui") && names.contains(&"flag-icons (MIT)"));
        assert!(!names.contains(&crate::platform::TOR_EXE_NAME));
    }
}
