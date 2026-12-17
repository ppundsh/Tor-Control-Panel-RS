use serde::Serialize;
use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

#[derive(Serialize)]
struct SbomPackage {
    name: String,
    version: String,
    license: String,
    repository: String,
    description: String,
    /// SHA-256 of the downloaded crate as recorded in Cargo.lock (empty for path crates).
    checksum: String,
}

/// (name, version) -> checksum from the workspace Cargo.lock.
fn lock_checksums() -> std::collections::HashMap<(String, String), String> {
    let mut out = std::collections::HashMap::new();
    let Ok(text) = fs::read_to_string("../../Cargo.lock") else {
        return out;
    };
    let val = |l: &str, k: &str| -> Option<String> {
        l.strip_prefix(k)?.trim().strip_prefix('=')?.trim().trim_matches('"').to_string().into()
    };
    for block in text.split("[[package]]").skip(1) {
        let (mut name, mut ver, mut sum) = (None, None, None);
        for l in block.lines() {
            let l = l.trim();
            if l.starts_with("name ") || l.starts_with("name=") {
                name = val(l, "name");
            } else if l.starts_with("version ") || l.starts_with("version=") {
                ver = val(l, "version");
            } else if l.starts_with("checksum ") || l.starts_with("checksum=") {
                sum = val(l, "checksum");
            }
        }
        if let (Some(n), Some(v), Some(c)) = (name, ver, sum) {
            out.insert((n, v), c);
        }
    }
    out
}

/// Crates actually compiled into this program for the current target: the normal
/// (non-dev, non-build) dependency tree of tcp-gui with features resolved the same way
/// as the build (`cargo tree`), filled in with license / repository / description from
/// `cargo metadata`. Falls back to the platform-filtered metadata graph if `cargo tree`
/// is unavailable.
fn collect_sbom_packages() -> Vec<SbomPackage> {
    let cargo = env::var("CARGO").unwrap_or_else(|_| "cargo".to_string());
    let target = env::var("TARGET").unwrap_or_default();

    let mut meta_args = vec!["metadata", "--format-version", "1", "--offline"];
    if !target.is_empty() {
        meta_args.extend(["--filter-platform", target.as_str()]);
    }
    let Some(meta) = Command::new(&cargo)
        .args(&meta_args)
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| serde_json::from_slice::<serde_json::Value>(&o.stdout).ok())
    else {
        return Vec::new();
    };
    let empty = Vec::new();
    let pkgs = meta.get("packages").and_then(|v| v.as_array()).unwrap_or(&empty);
    let field = |p: &serde_json::Value, k: &str| p.get(k).and_then(|v| v.as_str()).unwrap_or("").to_string();

    // name + version pairs from `cargo tree` (feature-resolved, target-specific).
    let mut tree_args = vec!["tree", "--offline", "-e", "normal", "-p", "tcp-gui", "--prefix", "none", "-f", "{p}"];
    if !target.is_empty() {
        tree_args.extend(["--target", target.as_str()]);
    }
    let mut wanted: BTreeSet<(String, String)> = BTreeSet::new();
    if let Some(out) = Command::new(&cargo).args(&tree_args).output().ok().filter(|o| o.status.success()) {
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            let mut it = line.split_whitespace();
            if let (Some(name), Some(ver)) = (it.next(), it.next()) {
                wanted.insert((name.to_string(), ver.trim_start_matches('v').to_string()));
            }
        }
    }
    if wanted.is_empty() {
        // Fallback: walk normal dependencies of tcp-gui in the filtered resolve graph.
        let nodes = meta.pointer("/resolve/nodes").and_then(|v| v.as_array()).unwrap_or(&empty);
        let root = pkgs.iter().find(|p| field(p, "name") == "tcp-gui").map(|p| field(p, "id"));
        let mut stack: Vec<String> = root.into_iter().collect();
        let mut seen: BTreeSet<String> = BTreeSet::new();
        while let Some(id) = stack.pop() {
            if !seen.insert(id.clone()) {
                continue;
            }
            let Some(node) = nodes.iter().find(|n| field(n, "id") == id) else { continue };
            for dep in node.get("deps").and_then(|v| v.as_array()).unwrap_or(&empty) {
                let normal = dep
                    .get("dep_kinds")
                    .and_then(|v| v.as_array())
                    .is_some_and(|ks| ks.iter().any(|k| k.get("kind").is_none_or(|v| v.is_null())));
                if normal {
                    stack.push(field(dep, "pkg"));
                }
            }
        }
        for p in pkgs {
            if seen.contains(&field(p, "id")) {
                wanted.insert((field(p, "name"), field(p, "version")));
            }
        }
    }

    let sums = lock_checksums();
    let mut packages: Vec<SbomPackage> = pkgs
        .iter()
        .filter(|p| wanted.contains(&(field(p, "name"), field(p, "version"))))
        .map(|p| SbomPackage {
            name: field(p, "name"),
            version: field(p, "version"),
            license: {
                let l = field(p, "license");
                if l.is_empty() { "Unknown".to_string() } else { l }
            },
            repository: field(p, "repository"),
            description: field(p, "description"),
            checksum: sums.get(&(field(p, "name"), field(p, "version"))).cloned().unwrap_or_default(),
        })
        .collect();
    packages.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.version.cmp(&b.version)));
    packages.dedup_by(|a, b| a.name == b.name && a.version == b.version);
    packages
}

fn main() {
    // The settings pages are deep (cards in cards in scroll areas) and a level change
    // draws two of them: give the main thread more stack than Windows' default 1 MB.
    if env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        if env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
            println!("cargo:rustc-link-arg-bins=/STACK:16777216");
        } else {
            println!("cargo:rustc-link-arg-bins=-Wl,--stack,16777216");
        }
    }
    println!("cargo:rerun-if-changed=../../Cargo.lock");
    println!("cargo:rerun-if-changed=../../Cargo.toml");
    println!("cargo:rerun-if-changed=Cargo.toml");
    println!("cargo:rerun-if-changed=../tcp-core/Cargo.toml");
    println!("cargo:rerun-if-changed=../tcp-win32/Cargo.toml");

    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    let sbom_path = out_dir.join("sbom_data.json");

    println!("cargo:rustc-env=SBOM_TARGET={}", env::var("TARGET").unwrap_or_default());
    let packages = collect_sbom_packages();
    let json = serde_json::to_string_pretty(&packages).unwrap_or_else(|_| "[]".to_string());
    let _ = fs::write(sbom_path, json);

    if env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        println!("cargo:rerun-if-changed=../../assets/app.ico");
        println!("cargo:rerun-if-changed=../../assets/app.manifest");
        let mut res = winresource::WindowsResource::new();
        res.set_icon("../../assets/app.ico");
        res.set_manifest_file("../../assets/app.manifest");
        res.set("ProductName", "Tor Control Panel RS");
        res.set("FileDescription", "Tor Control Panel RS");
        res.set("InternalName", "TorControlPanel-RS");
        res.set("OriginalFilename", "TorControlPanel-RS.exe");
        res.set("LegalCopyright", "GPL-3.0-or-later");
        if let Err(e) = res.compile() {
            println!("cargo:warning=Failed to embed Windows icon/manifest: {e}");
        }
    }
}
