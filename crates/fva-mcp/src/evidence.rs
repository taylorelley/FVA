//! Security and supply-chain evidence in the bundle (issue #9).
//!
//! At export time:
//! - `sbom.cdx.json`: a CycloneDX 1.5 SBOM of the project's Rust
//!   (Cargo.lock) and npm (package-lock.json) dependencies, plus C/C++
//!   components the project declares in `sbom-extra.json` (FVA cannot
//!   infer those from a C build, so it never pretends to);
//! - `provenance.intoto.json`: an in-toto Statement carrying SLSA v1
//!   provenance for the verification run: the source commit, the pinned
//!   toolchain revision, the open-pdd revision, and every bundle file as a
//!   subject with its SHA-256. It is unsigned: at most SLSA Build L1;
//! - `hashes` in the manifest: SHA-256 of every bundle file.
//!
//! `fva-mcp replay` checks all three before re-running any gate: every
//! hash matches, every provenance subject matches, and the SBOM's
//! components regenerate identically from the bundled project.

use crate::core::{pinned, sha256_hex, toolchain_revision};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub const SBOM_FILE: &str = "sbom.cdx.json";
pub const PROVENANCE_FILE: &str = "provenance.intoto.json";
pub const SBOM_EXTRA: &str = "sbom-extra.json";

/// Find the Cargo.lock that governs a project: in the directory or the
/// nearest parent (a workspace member's lock lives at the root).
pub fn find_cargo_lock(dir: &Path) -> Option<PathBuf> {
    let mut cur = Some(dir);
    while let Some(d) = cur {
        let p = d.join("Cargo.lock");
        if p.is_file() {
            return Some(p);
        }
        cur = d.parent();
    }
    None
}

/// Components from a Cargo.lock (v3/v4 format: `[[package]]` tables).
pub fn cargo_components(lock: &str) -> Vec<Value> {
    let mut out = Vec::new();
    for block in lock.split("[[package]]").skip(1) {
        let field = |k: &str| {
            block.lines().find_map(|l| {
                let (key, v) = l.split_once('=')?;
                (key.trim() == k).then(|| v.trim().trim_matches('"').to_string())
            })
        };
        let (Some(name), Some(version)) = (field("name"), field("version")) else {
            continue;
        };
        let mut c = json!({
            "type": "library",
            "bom-ref": format!("pkg:cargo/{name}@{version}"),
            "name": name,
            "version": version,
            "purl": format!("pkg:cargo/{name}@{version}"),
        });
        match field("source") {
            Some(src) => {
                c["externalReferences"] = json!([{"type": "distribution", "url": src}]);
            }
            None => {
                // A path or workspace member: part of the project itself.
                c["type"] = "application".into();
                c["properties"] = json!([{"name": "fva:origin", "value": "local"}]);
            }
        }
        if let Some(sum) = field("checksum") {
            c["hashes"] = json!([{"alg": "SHA-256", "content": sum}]);
        }
        out.push(c);
    }
    out
}

/// Components from an npm package-lock.json (lockfileVersion 2/3).
pub fn npm_components(lock: &Value) -> Vec<Value> {
    let mut out = Vec::new();
    let Some(pkgs) = lock["packages"].as_object() else {
        return out;
    };
    for (path, p) in pkgs {
        let Some(name) = path
            .rsplit("node_modules/")
            .next()
            .filter(|_| !path.is_empty())
        else {
            continue;
        };
        let Some(version) = p["version"].as_str() else {
            continue;
        };
        let mut c = json!({
            "type": "library",
            "bom-ref": format!("pkg:npm/{name}@{version}"),
            "name": name,
            "version": version,
            "purl": format!("pkg:npm/{name}@{version}"),
        });
        if p["dev"].as_bool() == Some(true) {
            c["scope"] = "excluded".into();
        }
        if let Some(integrity) = p["integrity"].as_str() {
            c["properties"] = json!([{"name": "npm:integrity", "value": integrity}]);
        }
        out.push(c);
    }
    out
}

/// The deterministic part of the SBOM: sorted, de-duplicated components
/// and the notes on what is not covered.
pub fn sbom_components(project: &Path) -> (Vec<Value>, Vec<String>) {
    let mut by_ref: BTreeMap<String, Value> = BTreeMap::new();
    let mut notes = Vec::new();
    match find_cargo_lock(project) {
        Some(lock) => {
            let text = std::fs::read_to_string(&lock).unwrap_or_default();
            for c in cargo_components(&text) {
                by_ref.insert(c["bom-ref"].as_str().unwrap_or("").to_string(), c);
            }
        }
        None => notes.push("no Cargo.lock found: Rust dependencies not listed".to_string()),
    }
    if let Ok(t) = std::fs::read_to_string(project.join("package-lock.json")) {
        if let Ok(v) = serde_json::from_str::<Value>(&t) {
            for c in npm_components(&v) {
                by_ref.insert(c["bom-ref"].as_str().unwrap_or("").to_string(), c);
            }
        }
    }
    match std::fs::read_to_string(project.join(SBOM_EXTRA)) {
        Ok(t) => match serde_json::from_str::<Value>(&t) {
            Ok(v) => {
                for c in v["components"].as_array().cloned().unwrap_or_default() {
                    let r = c["bom-ref"]
                        .as_str()
                        .or(c["purl"].as_str())
                        .map(String::from)
                        .unwrap_or_else(|| {
                            format!(
                                "declared:{}@{}",
                                c["name"].as_str().unwrap_or("?"),
                                c["version"].as_str().unwrap_or("?")
                            )
                        });
                    let mut c = c;
                    c["bom-ref"] = r.clone().into();
                    by_ref.insert(r, c);
                }
            }
            Err(e) => notes.push(format!("{SBOM_EXTRA} is not valid JSON: {e}")),
        },
        Err(_) => notes.push(format!(
            "C/C++ components: none declared ({SBOM_EXTRA} absent); the SBOM does not cover the C/C++ build"
        )),
    }
    (by_ref.into_values().collect(), notes)
}

/// The SBOM document for a project.
pub fn sbom(project: &Path, project_name: &str) -> Value {
    let (components, notes) = sbom_components(project);
    let digest = sha256_hex(
        serde_json::to_string(&components)
            .unwrap_or_default()
            .as_bytes(),
    );
    json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": format!(
            "urn:uuid:{}-{}-{}-{}-{}",
            &digest[0..8], &digest[8..12], &digest[12..16], &digest[16..20], &digest[20..32]
        ),
        "version": 1,
        "metadata": {
            "tools": {"components": [{"type": "application", "name": "fva-mcp", "version": env!("CARGO_PKG_VERSION")}]},
            "component": {"type": "application", "name": project_name, "bom-ref": "project"},
            "properties": notes.iter().map(|n| json!({"name": "fva:coverage-note", "value": n})).collect::<Vec<_>>(),
        },
        "components": components,
    })
}

/// SHA-256 of every regular file under `dir` (relative paths, sorted),
/// skipping the given names at the top level.
pub fn hash_tree(dir: &Path, skip: &[&str]) -> Result<BTreeMap<String, String>, String> {
    let mut out = BTreeMap::new();
    fn walk(
        base: &Path,
        d: &Path,
        skip: &[&str],
        out: &mut BTreeMap<String, String>,
    ) -> Result<(), String> {
        for e in std::fs::read_dir(d).map_err(|e| format!("cannot read {d:?}: {e}"))? {
            let e = e.map_err(|e| e.to_string())?;
            let p = e.path();
            let rel = p
                .strip_prefix(base)
                .map_err(|e| e.to_string())?
                .to_string_lossy()
                .replace('\\', "/");
            if d == base && skip.contains(&rel.as_str()) {
                continue;
            }
            if e.file_type().map_err(|e| e.to_string())?.is_dir() {
                walk(base, &p, skip, out)?;
            } else {
                let bytes = std::fs::read(&p).map_err(|e| format!("cannot read {p:?}: {e}"))?;
                out.insert(rel, sha256_hex(&bytes));
            }
        }
        Ok(())
    }
    walk(dir, dir, skip, &mut out)?;
    Ok(out)
}

/// The git commit of a directory, and whether its tree is dirty.
fn git_state(dir: &Path) -> (Option<String>, Option<bool>) {
    let run = |args: &[&str]| {
        std::process::Command::new("git")
            .args(args)
            .current_dir(dir)
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
    };
    let commit = run(&["rev-parse", "HEAD"]);
    let dirty = run(&["status", "--porcelain", "--", "."]).map(|s| !s.is_empty());
    (commit, dirty)
}

/// SLSA v1 provenance (in-toto Statement v1) for the verification run.
pub fn provenance(
    config_dir: &Path,
    subjects: &BTreeMap<String, String>,
    started_on: &str,
) -> Value {
    let (commit, dirty) = git_state(config_dir);
    let mut deps = vec![json!({
        "uri": "fva:toolchain/versions.env",
        "digest": {"sha256": toolchain_revision().trim_start_matches("sha256:")},
    })];
    if let Some(rev) = pinned("OPEN_PDD_REV") {
        deps.push(json!({
            "uri": "git+https://github.com/taylorelley/open-pdd",
            "digest": {"gitCommit": rev},
        }));
    }
    if let Some(c) = &commit {
        deps.push(json!({"uri": "git+source", "digest": {"gitCommit": c}}));
    }
    json!({
        "_type": "https://in-toto.io/Statement/v1",
        "subject": subjects.iter().map(|(name, sha)| json!({"name": name, "digest": {"sha256": sha}})).collect::<Vec<_>>(),
        "predicateType": "https://slsa.dev/provenance/v1",
        "predicate": {
            "buildDefinition": {
                "buildType": "https://fva.dev/verification-run/v1",
                "externalParameters": {
                    "config": config_dir.display().to_string(),
                    "source": {"commit": commit, "dirty": dirty},
                },
                "internalParameters": {"toolchain_revision": toolchain_revision()},
                "resolvedDependencies": deps,
            },
            "runDetails": {
                "builder": {"id": format!("https://fva.dev/fva-mcp@{}", env!("CARGO_PKG_VERSION"))},
                "metadata": {"startedOn": started_on},
                "byproducts": [{"name": "signature", "content": "unsigned: this statement is not signed, so it supports SLSA Build L1 at most"}],
            },
        },
    })
}

/// Write the SBOM and provenance, then return the manifest hashes of
/// every bundle file (manifest.json itself excluded).
pub fn write_bundle_evidence(
    config_dir: &Path,
    out_dir: &Path,
    project_name: &str,
) -> Result<BTreeMap<String, String>, String> {
    let sbom = sbom(&out_dir.join("project"), project_name);
    std::fs::write(
        out_dir.join(SBOM_FILE),
        serde_json::to_string_pretty(&sbom).map_err(|e| e.to_string())? + "\n",
    )
    .map_err(|e| format!("cannot write the SBOM: {e}"))?;
    let subjects = hash_tree(out_dir, &["manifest.json", PROVENANCE_FILE])?;
    let started = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let prov = provenance(config_dir, &subjects, &format!("unix:{started}"));
    std::fs::write(
        out_dir.join(PROVENANCE_FILE),
        serde_json::to_string_pretty(&prov).map_err(|e| e.to_string())? + "\n",
    )
    .map_err(|e| format!("cannot write the provenance: {e}"))?;
    hash_tree(out_dir, &["manifest.json"])
}

/// Paths a replay itself writes inside the bundled project (gate results,
/// build output, the differential re-run). They are never sealed, so
/// their appearance is not tampering; every sealed file is still checked.
fn replay_owned(rel: &str) -> bool {
    ["project/pdd/", "project/target/", "project/diff/results/"]
        .iter()
        .any(|p| rel.starts_with(p))
}

/// Verify a bundle's hashes, provenance subjects and SBOM. Returns the
/// problems found (empty = verified) and what was checked.
pub fn verify_bundle(dir: &Path) -> Result<(Vec<String>, Vec<String>), String> {
    let manifest: Value = serde_json::from_str(
        &std::fs::read_to_string(dir.join("manifest.json"))
            .map_err(|e| format!("no manifest.json in the bundle: {e}"))?,
    )
    .map_err(|e| format!("manifest.json: {e}"))?;
    let mut problems = Vec::new();
    let mut checked = Vec::new();
    let Some(hashes) = manifest["hashes"].as_object() else {
        return Ok((
            vec!["manifest has no hashes (bundle format < 3): integrity not verifiable".into()],
            checked,
        ));
    };
    // Generated by replay itself; never part of the sealed bundle.
    let skip = ["manifest.json", "replay-report.json", "replay-diff.json"];
    let now = hash_tree(dir, &skip)?;
    for (f, want) in hashes {
        match now.get(f) {
            None => problems.push(format!("{f}: listed in the manifest but missing")),
            Some(got) if Some(got.as_str()) != want.as_str() => {
                problems.push(format!("{f}: content changed since export"))
            }
            _ => {}
        }
    }
    for f in now.keys() {
        if !hashes.contains_key(f) && !replay_owned(f) {
            problems.push(format!("{f}: not in the manifest (added after export)"));
        }
    }
    checked.push(format!("{} file hashes", hashes.len()));

    match std::fs::read_to_string(dir.join(PROVENANCE_FILE)) {
        Err(_) => problems.push(format!("{PROVENANCE_FILE} missing")),
        Ok(t) => {
            let prov: Value =
                serde_json::from_str(&t).map_err(|e| format!("{PROVENANCE_FILE}: {e}"))?;
            if prov["predicateType"] != "https://slsa.dev/provenance/v1" {
                problems.push("provenance is not SLSA v1".into());
            }
            let subjects = prov["subject"].as_array().cloned().unwrap_or_default();
            for s in &subjects {
                let name = s["name"].as_str().unwrap_or("?");
                if now.get(name).map(String::as_str) != s["digest"]["sha256"].as_str() {
                    problems.push(format!(
                        "provenance subject {name} does not match the bundle"
                    ));
                }
            }
            checked.push(format!("{} provenance subjects", subjects.len()));
        }
    }

    match std::fs::read_to_string(dir.join(SBOM_FILE)) {
        Err(_) => problems.push(format!("{SBOM_FILE} missing")),
        Ok(t) => {
            let sbom: Value = serde_json::from_str(&t).map_err(|e| format!("{SBOM_FILE}: {e}"))?;
            let (regen, _) = sbom_components(&dir.join("project"));
            let want = sbom["components"].as_array().cloned().unwrap_or_default();
            if want != regen {
                problems.push(format!(
                    "SBOM components ({}) do not regenerate from the bundled project ({})",
                    want.len(),
                    regen.len()
                ));
            }
            checked.push(format!("SBOM ({} components) regenerated", want.len()));
        }
    }
    Ok((problems, checked))
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOCK: &str = r#"
version = 4

[[package]]
name = "demo"
version = "0.1.0"

[[package]]
name = "serde"
version = "1.0.200"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "abc123"
"#;

    #[test]
    fn cargo_lock_components() {
        let c = cargo_components(LOCK);
        assert_eq!(c.len(), 2);
        assert_eq!(c[0]["type"], "application");
        assert_eq!(c[1]["purl"], "pkg:cargo/serde@1.0.200");
        assert_eq!(c[1]["hashes"][0]["content"], "abc123");
    }

    #[test]
    fn npm_lock_components_skip_the_root() {
        let v = json!({"packages": {
            "": {"name": "root", "version": "1.0.0"},
            "node_modules/@scope/x": {"version": "2.0.0", "dev": true, "integrity": "sha512-x"}
        }});
        let c = npm_components(&v);
        assert_eq!(c.len(), 1);
        assert_eq!(c[0]["purl"], "pkg:npm/@scope/x@2.0.0");
        assert_eq!(c[0]["scope"], "excluded");
    }

    #[test]
    fn undeclared_c_components_are_noted_never_assumed() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("Cargo.lock"), LOCK).unwrap();
        let (_, notes) = sbom_components(d.path());
        assert!(notes.iter().any(|n| n.contains("C/C++")), "{notes:?}");
        std::fs::write(
            d.path().join(SBOM_EXTRA),
            r#"{"components":[{"type":"library","name":"libfoo","version":"2.1"}]}"#,
        )
        .unwrap();
        let (c, notes) = sbom_components(d.path());
        assert!(c.iter().any(|x| x["bom-ref"] == "declared:libfoo@2.1"));
        assert!(notes.is_empty(), "{notes:?}");
    }

    fn bundle() -> tempfile::TempDir {
        let d = tempfile::tempdir().unwrap();
        let p = d.path();
        std::fs::create_dir_all(p.join("project")).unwrap();
        std::fs::write(p.join("project/Cargo.lock"), LOCK).unwrap();
        std::fs::write(p.join("receipt.json"), "{}").unwrap();
        let hashes = write_bundle_evidence(p, p, "demo").unwrap();
        std::fs::write(
            p.join("manifest.json"),
            serde_json::to_string(&json!({"hashes": hashes})).unwrap(),
        )
        .unwrap();
        d
    }

    #[test]
    fn a_fresh_bundle_verifies() {
        let d = bundle();
        let (problems, checked) = verify_bundle(d.path()).unwrap();
        assert!(problems.is_empty(), "{problems:?}");
        assert_eq!(checked.len(), 3);
    }

    #[test]
    fn tampering_is_detected() {
        let d = bundle();
        std::fs::write(d.path().join("receipt.json"), "{\"forged\":1}").unwrap();
        let (problems, _) = verify_bundle(d.path()).unwrap();
        assert!(problems
            .iter()
            .any(|p| p.contains("receipt.json: content changed")));
        assert!(problems
            .iter()
            .any(|p| p.contains("provenance subject receipt.json")));
    }

    #[test]
    fn replay_outputs_are_not_tampering_but_new_sealed_files_are() {
        let d = bundle();
        std::fs::create_dir_all(d.path().join("project/target/debug")).unwrap();
        std::fs::write(d.path().join("project/target/debug/x.o"), "obj").unwrap();
        assert!(verify_bundle(d.path()).unwrap().0.is_empty());
        std::fs::write(d.path().join("project/extra.rs"), "fn injected() {}").unwrap();
        let (problems, _) = verify_bundle(d.path()).unwrap();
        assert!(problems
            .iter()
            .any(|p| p.contains("project/extra.rs: not in the manifest")));
    }

    #[test]
    fn a_changed_dependency_breaks_the_sbom_check() {
        let d = bundle();
        let lock = LOCK.replace("1.0.200", "1.0.201");
        std::fs::write(d.path().join("project/Cargo.lock"), lock).unwrap();
        let (problems, _) = verify_bundle(d.path()).unwrap();
        assert!(
            problems.iter().any(|p| p.contains("SBOM components")),
            "{problems:?}"
        );
    }
}
