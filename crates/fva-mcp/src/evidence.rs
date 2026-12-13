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

/// Find the Cargo.lock that governs a project, searching from `dir` up
/// to and including `boundary` — never above it. Verification passes the
/// bundled project as both, so it can never escape the bundle boundary
/// and read an unrelated lock from wherever the bundle was moved.
pub fn find_cargo_lock(dir: &Path, boundary: &Path) -> Option<PathBuf> {
    let dir = dir.canonicalize().unwrap_or_else(|_| dir.to_path_buf());
    let boundary = boundary
        .canonicalize()
        .unwrap_or_else(|_| boundary.to_path_buf());
    let mut cur = Some(dir.as_path());
    while let Some(d) = cur {
        let p = d.join("Cargo.lock");
        if p.is_file() {
            return Some(p);
        }
        if d == boundary {
            break;
        }
        cur = d.parent().filter(|parent| parent.starts_with(&boundary));
    }
    None
}

/// The Cargo.lock governing a source project at export time: search
/// from the project up to (and including) its repository root — the
/// nearest ancestor containing `.git` — or only the project itself when
/// it is not in a repository. A lock above the repository root is never
/// adopted, so export cannot pick up an unrelated ancestor either.
fn governing_cargo_lock(config_dir: &Path) -> Option<PathBuf> {
    let start = config_dir
        .canonicalize()
        .unwrap_or_else(|_| config_dir.to_path_buf());
    let mut repo_root = start.clone();
    let mut cur = Some(start.as_path());
    while let Some(d) = cur {
        if d.join(".git").exists() {
            repo_root = d.to_path_buf();
            break;
        }
        cur = d.parent();
    }
    find_cargo_lock(&start, &repo_root)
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
        let purl = format!("pkg:cargo/{name}@{version}");
        // Cargo package identity includes the source: same name+version
        // from two sources must not collapse onto one bom-ref (the SBOM
        // map is keyed by bom-ref), while identical packages still
        // deduplicate. The purl stays canonical; the source rides along
        // in the bom-ref.
        let bom_ref = match field("source") {
            Some(src) => format!("{purl}?source={src}"),
            None => purl.clone(),
        };
        let mut c = json!({
            "type": "library",
            "bom-ref": bom_ref,
            "name": name,
            "version": version,
            "purl": purl,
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

/// Percent-encode an npm package name for a PURL: a scoped name's `@`
/// becomes `%40` (the separators `/` and the version `@` stay raw).
fn npm_purl_name(name: &str) -> String {
    name.replace('@', "%40")
}

/// Components from an npm package-lock.json (lockfileVersion 2/3).
pub fn npm_components(lock: &Value) -> Vec<Value> {
    let mut out = Vec::new();
    let Some(pkgs) = lock["packages"].as_object() else {
        return out;
    };
    // Workspace link entries carry no version/name of their own, only
    // `resolved` pointing at the workspace package: map each resolved
    // target to its install name, so an unnamed workspace record can
    // adopt the name it is installed under (`node_modules/foo`).
    let mut link_names: std::collections::BTreeMap<String, String> = Default::default();
    for (path, p) in pkgs {
        if p["link"].as_bool() == Some(true) {
            if let (Some(resolved), Some(install)) = (
                p["resolved"].as_str(),
                path.rsplit("node_modules/")
                    .next()
                    .filter(|n| !n.is_empty())
                    .map(String::from),
            ) {
                link_names.insert(resolved.to_string(), install);
            }
        }
    }
    for (path, p) in pkgs {
        // The empty path is the root package, never a component.
        if path.is_empty() {
            continue;
        }
        let Some(version) = p["version"].as_str() else {
            continue;
        };
        // The declared name wins (workspace records like `packages/fva`
        // declare `@fva/harness`); an unnamed workspace record adopts
        // its link's install name; infer from the install path only
        // when neither is available.
        let Some(name) = p["name"]
            .as_str()
            .filter(|n| !n.is_empty())
            .map(String::from)
            .or_else(|| link_names.get(path).cloned())
            .or_else(|| {
                path.rsplit("node_modules/")
                    .next()
                    .filter(|n| !n.is_empty())
                    .map(String::from)
            })
        else {
            continue;
        };
        let encoded = npm_purl_name(&name);
        let mut c = json!({
            "type": "library",
            "bom-ref": format!("pkg:npm/{encoded}@{version}"),
            "name": name,
            "version": version,
            "purl": format!("pkg:npm/{encoded}@{version}"),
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
    // Bounded to the project itself: at verification time `project` is
    // the bundled copy, and its governing lock was bundled inside it at
    // export (see write_bundle_evidence). Never read above it.
    match find_cargo_lock(project, project) {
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

/// RFC 3339 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`) for a Unix time, for
/// SLSA `startedOn` (a date-time, not a `unix:`-prefixed count).
fn rfc3339_from_unix(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let tod = secs % 86_400;
    let (hour, minute, second) = (tod / 3600, (tod % 3600) / 60, tod % 60);
    // Civil-from-days (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// SLSA v1 provenance (in-toto Statement v1) for the verification run.
/// `started_on` is an RFC 3339 timestamp when the start time is known;
/// when it is `None` the optional `startedOn` field is omitted.
pub fn provenance(
    config_dir: &Path,
    subjects: &BTreeMap<String, String>,
    started_on: Option<&str>,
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
    let mut statement = json!({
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
                "metadata": {},
                "byproducts": [{"name": "signature", "content": "unsigned: this statement is not signed, so it supports SLSA Build L1 at most"}],
            },
        },
    });
    if let Some(started) = started_on {
        statement["predicate"]["runDetails"]["metadata"]["startedOn"] = started.into();
    }
    statement
}

/// Write the SBOM and provenance, then return the manifest hashes of
/// every bundle file (manifest.json itself excluded).
pub fn write_bundle_evidence(
    config_dir: &Path,
    out_dir: &Path,
    project_name: &str,
) -> Result<BTreeMap<String, String>, String> {
    // The bundled Cargo.lock always comes from the SOURCE project, never
    // from whatever a previous export left in the destination: the
    // project's own lock when it has one, else the governing ancestor
    // lock (a workspace member's, repo-root bounded). It is copied over
    // any stale bundled lock (same-dir re-export after the root lock
    // changed must not keep sealing the old one), so verification reads
    // only the bundle, never whatever sits above wherever it was moved.
    let dest_project = out_dir.join("project");
    std::fs::create_dir_all(&dest_project)
        .map_err(|e| format!("cannot create {dest_project:?}: {e}"))?;
    let source_lock = if config_dir.join("Cargo.lock").is_file() {
        Some(config_dir.join("Cargo.lock"))
    } else {
        governing_cargo_lock(config_dir)
    };
    match source_lock {
        Some(src) => {
            let dest = dest_project.join("Cargo.lock");
            let same_file = src
                .canonicalize()
                .ok()
                .zip(dest.canonicalize().ok())
                .is_some_and(|(a, b)| a == b);
            if !same_file {
                std::fs::copy(&src, &dest).map_err(|e| {
                    format!(
                        "cannot bundle the governing Cargo.lock {}: {e}",
                        src.display()
                    )
                })?;
            }
        }
        None => {
            // The source no longer has a governing lock: a stale bundled
            // lock from a previous export into this directory must not
            // be sealed (the SBOM would bless dependencies that are no
            // longer part of the project). NotFound is success; any
            // other removal failure aborts before sealing.
            let dest = dest_project.join("Cargo.lock");
            match std::fs::remove_file(&dest) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    return Err(format!(
                        "cannot remove the stale bundled Cargo.lock {}: {e}",
                        dest.display()
                    ))
                }
            }
        }
    }
    let sbom = sbom(&dest_project, project_name);
    std::fs::write(
        out_dir.join(SBOM_FILE),
        serde_json::to_string_pretty(&sbom).map_err(|e| e.to_string())? + "\n",
    )
    .map_err(|e| format!("cannot write the SBOM: {e}"))?;
    // Replay outputs are generated by replay itself and always excluded
    // from both sealed hash sets (export into a replayed directory must
    // stay clean); every sealed evidence file is still hashed.
    let subjects = hash_tree(
        out_dir,
        &[
            "manifest.json",
            PROVENANCE_FILE,
            "replay-report.json",
            "replay-diff.json",
        ],
    )?;
    let started = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .map(|d| rfc3339_from_unix(d.as_secs()));
    let prov = provenance(config_dir, &subjects, started.as_deref());
    std::fs::write(
        out_dir.join(PROVENANCE_FILE),
        serde_json::to_string_pretty(&prov).map_err(|e| e.to_string())? + "\n",
    )
    .map_err(|e| format!("cannot write the provenance: {e}"))?;
    hash_tree(
        out_dir,
        &["manifest.json", "replay-report.json", "replay-diff.json"],
    )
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
            vec![
                "manifest has no hashes (bundle format < 3): integrity not verifiable; \
                 for a trusted format-2 bundle only, run its replay.sh manually \
                 (see docs/diff.md, 'Legacy format-2 bundles'); format-3 strict \
                 verification is the default and has no unverified mode"
                    .into(),
            ],
            checked,
        ));
    };
    // Generated by replay itself; never part of the sealed bundle.
    let skip = ["manifest.json", "replay-report.json", "replay-diff.json"];
    let now = hash_tree(dir, &skip)?;
    for (f, want) in hashes {
        // Replay outputs are never sealed evidence; bundles exported
        // before they were excluded may list them — absence is not
        // tampering (they are regenerated by every replay).
        if f == "replay-report.json" || f == "replay-diff.json" {
            continue;
        }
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
                // Mirror the hash loop: replay outputs are never sealed
                // evidence, so bundles exported before they were excluded
                // may list them as subjects — not tampering.
                if name == "replay-report.json" || name == "replay-diff.json" {
                    continue;
                }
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
                    "SBOM components ({}) do not regenerate from the bundled project ({}); \
                     bundles exported before the governing Cargo.lock was bundled may lack it — re-export fixes this",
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
        // Scoped names are percent-encoded in PURLs (Codex P2).
        assert_eq!(c[0]["purl"], "pkg:npm/%40scope/x@2.0.0");
        assert_eq!(c[0]["bom-ref"], "pkg:npm/%40scope/x@2.0.0");
        assert_eq!(c[0]["scope"], "excluded");
    }

    #[test]
    fn npm_declared_workspace_name_wins_over_the_path() {
        let v = json!({"packages": {
            "": {"name": "root", "version": "1.0.0"},
            "packages/fva": {"name": "@fva/harness", "version": "0.1.0"},
            "node_modules/@fva/harness": {},
            "node_modules/plain": {"version": "3.2.1"}
        }});
        let c = npm_components(&v);
        let names: Vec<&str> = c.iter().filter_map(|x| x["name"].as_str()).collect();
        assert!(names.contains(&"@fva/harness"), "{names:?}");
        assert!(names.contains(&"plain"), "{names:?}");
        let ws = &c[names.iter().position(|n| *n == "@fva/harness").unwrap()];
        assert_eq!(ws["purl"], "pkg:npm/%40fva/harness@0.1.0");
    }

    #[test]
    fn cargo_same_name_version_from_different_sources_stays_distinct() {
        let lock = r#"
[[package]]
name = "shared"
version = "0.1.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "aaa"

[[package]]
name = "shared"
version = "0.1.0"
source = "registry+https://example.com/index"
checksum = "bbb"

[[package]]
name = "shared"
version = "0.1.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "aaa"
"#;
        let c = cargo_components(lock);
        assert_eq!(c.len(), 3);
        assert_ne!(
            c[0]["bom-ref"], c[1]["bom-ref"],
            "distinct sources, distinct refs"
        );
        assert_eq!(
            c[0]["bom-ref"], c[2]["bom-ref"],
            "identical package still dedups"
        );
        assert_eq!(c[0]["purl"], "pkg:cargo/shared@0.1.0");
        assert_eq!(c[1]["purl"], "pkg:cargo/shared@0.1.0");
        // And the SBOM map keeps both sources.
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("Cargo.lock"), lock).unwrap();
        let (comps, _) = sbom_components(d.path());
        assert_eq!(comps.len(), 2, "{comps:?}");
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
        // The source project's own lock (config_dir here is the bundle
        // root in this synthetic layout; the real source lock lives at
        // config_dir/Cargo.lock and is bundled into project/).
        std::fs::write(p.join("Cargo.lock"), LOCK).unwrap();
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
    fn provenance_started_on_is_rfc3339_not_unix_prefixed() {
        let d = bundle();
        let prov: Value =
            serde_json::from_str(&std::fs::read_to_string(d.path().join(PROVENANCE_FILE)).unwrap())
                .unwrap();
        let started = prov["predicate"]["runDetails"]["metadata"]["startedOn"]
            .as_str()
            .unwrap_or("MISSING");
        assert!(!started.starts_with("unix:"), "{started}");
        assert!(started.contains('T'), "{started}");
        assert!(started.ends_with('Z'), "{started}");
        assert_eq!(started.len(), "2026-01-02T03:04:05Z".len(), "{started}");
    }

    #[test]
    fn replay_reports_are_excluded_from_both_export_hash_sets() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path();
        std::fs::create_dir_all(p.join("project")).unwrap();
        std::fs::write(p.join("Cargo.lock"), LOCK).unwrap();
        std::fs::write(p.join("project/Cargo.lock"), LOCK).unwrap();
        // Stale replay outputs from a previous replay into this directory.
        std::fs::write(p.join("replay-report.json"), "{}").unwrap();
        std::fs::write(p.join("replay-diff.json"), "{}").unwrap();
        let hashes = write_bundle_evidence(p, p, "demo").unwrap();
        assert!(!hashes.contains_key("replay-report.json"), "{hashes:?}");
        assert!(!hashes.contains_key("replay-diff.json"), "{hashes:?}");
        let prov: Value =
            serde_json::from_str(&std::fs::read_to_string(p.join(PROVENANCE_FILE)).unwrap())
                .unwrap();
        let subjects: Vec<&str> = prov["subject"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|s| s["name"].as_str())
            .collect();
        assert!(!subjects.contains(&"replay-report.json"), "{subjects:?}");
        assert!(!subjects.contains(&"replay-diff.json"), "{subjects:?}");
        std::fs::write(
            p.join("manifest.json"),
            serde_json::to_string(&json!({"hashes": hashes})).unwrap(),
        )
        .unwrap();
        let (problems, _) = verify_bundle(p).unwrap();
        assert!(problems.is_empty(), "{problems:?}");
    }

    #[test]
    fn governing_lock_is_bundled_and_verification_never_escapes_the_bundle() {
        // Source layout: repo/member (the exported project), Cargo.lock at
        // the repo root, .git at the repo root.
        let d = tempfile::tempdir().unwrap();
        let repo = d.path().join("repo");
        let member = repo.join("member");
        std::fs::create_dir_all(&member).unwrap();
        std::fs::create_dir_all(repo.join(".git")).unwrap();
        std::fs::write(repo.join("Cargo.lock"), LOCK).unwrap();
        let out = d.path().join("bundle");
        std::fs::create_dir_all(out.join("project")).unwrap();
        let hashes = write_bundle_evidence(&member, &out, "member").unwrap();
        // The governing lock is bundled inside the project, sealed by hash.
        assert!(out.join("project/Cargo.lock").is_file());
        assert!(hashes.contains_key("project/Cargo.lock"), "{hashes:?}");
        std::fs::write(
            out.join("manifest.json"),
            serde_json::to_string(&json!({"hashes": hashes})).unwrap(),
        )
        .unwrap();
        // Moving the bundle cannot change verification: no ancestor lock
        // is consulted (there is one in the temp parent chain? no — we
        // also plant a decoy next to the moved bundle).
        let moved = d.path().join("elsewhere");
        std::fs::create_dir_all(&moved).unwrap();
        std::fs::write(moved.join("Cargo.lock"), LOCK.replace("1.0.200", "9.9.9")).unwrap();
        let dest = moved.join("bundle");
        std::fs::rename(&out, &dest).unwrap();
        let (problems, _) = verify_bundle(&dest).unwrap();
        assert!(problems.is_empty(), "{problems:?}");
    }

    #[test]
    fn reexport_refreshes_the_bundled_governing_lock_from_the_source() {
        let d = tempfile::tempdir().unwrap();
        let repo = d.path().join("repo");
        let member = repo.join("member");
        std::fs::create_dir_all(&member).unwrap();
        std::fs::create_dir_all(repo.join(".git")).unwrap();
        std::fs::write(repo.join("Cargo.lock"), LOCK).unwrap();
        let out = d.path().join("bundle");
        std::fs::create_dir_all(out.join("project")).unwrap();
        write_bundle_evidence(&member, &out, "member").unwrap();
        assert_eq!(
            std::fs::read_to_string(out.join("project/Cargo.lock")).unwrap(),
            LOCK
        );
        // Root dependencies change; re-export into the same directory.
        let updated = LOCK.replace("1.0.200", "1.0.201");
        std::fs::write(repo.join("Cargo.lock"), &updated).unwrap();
        let hashes = write_bundle_evidence(&member, &out, "member").unwrap();
        // The bundled lock must reflect the CURRENT source lock, not the
        // stale copy from the first export.
        assert_eq!(
            std::fs::read_to_string(out.join("project/Cargo.lock")).unwrap(),
            updated,
            "stale governing lock survived same-dir re-export"
        );
        let sbom: Value =
            serde_json::from_str(&std::fs::read_to_string(out.join(SBOM_FILE)).unwrap()).unwrap();
        let serde = sbom["components"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == "serde")
            .unwrap();
        assert_eq!(serde["version"], "1.0.201");
        std::fs::write(
            out.join("manifest.json"),
            serde_json::to_string(&json!({"hashes": hashes})).unwrap(),
        )
        .unwrap();
        let (problems, _) = verify_bundle(&out).unwrap();
        assert!(problems.is_empty(), "{problems:?}");
    }

    #[test]
    fn source_lock_always_overwrites_a_stale_bundled_lock() {
        let d = tempfile::tempdir().unwrap();
        let member = d.path().join("member");
        std::fs::create_dir_all(&member).unwrap();
        std::fs::write(member.join("Cargo.lock"), LOCK).unwrap();
        let out = d.path().join("bundle");
        std::fs::create_dir_all(out.join("project")).unwrap();
        // Stale lock left by a previous export.
        std::fs::write(
            out.join("project/Cargo.lock"),
            LOCK.replace("1.0.200", "9.9.9"),
        )
        .unwrap();
        write_bundle_evidence(&member, &out, "member").unwrap();
        assert_eq!(
            std::fs::read_to_string(out.join("project/Cargo.lock")).unwrap(),
            LOCK
        );
    }

    #[test]
    fn pre_fix_provenance_subjects_for_replay_reports_are_tolerated() {
        let d = bundle();
        // Simulate a pre-fix bundle: replay reports listed as provenance
        // subjects (hash loop already tolerates them in the manifest).
        let prov_path = d.path().join(PROVENANCE_FILE);
        let mut prov: Value =
            serde_json::from_str(&std::fs::read_to_string(&prov_path).unwrap()).unwrap();
        for name in ["replay-report.json", "replay-diff.json"] {
            prov["subject"].as_array_mut().unwrap().push(json!({
                "name": name,
                "digest": {"sha256": "0".repeat(64)}
            }));
        }
        std::fs::write(&prov_path, serde_json::to_string(&prov).unwrap()).unwrap();
        // Re-seal the edited provenance file in the manifest, as the
        // pre-fix exporter would have (it hashed the file it wrote).
        let manifest_path = d.path().join("manifest.json");
        let mut manifest: Value =
            serde_json::from_str(&std::fs::read_to_string(&manifest_path).unwrap()).unwrap();
        manifest["hashes"][PROVENANCE_FILE] =
            sha256_hex(&std::fs::read(&prov_path).unwrap()).into();
        std::fs::write(&manifest_path, serde_json::to_string(&manifest).unwrap()).unwrap();
        let (problems, _) = verify_bundle(d.path()).unwrap();
        assert!(
            problems.is_empty(),
            "replay-report subjects tolerated: {problems:?}"
        );
        // A tampered REAL subject still fails.
        let mut prov: Value =
            serde_json::from_str(&std::fs::read_to_string(&prov_path).unwrap()).unwrap();
        for s in prov["subject"].as_array_mut().unwrap() {
            if s["name"] == "receipt.json" {
                s["digest"]["sha256"] = "f".repeat(64).into();
            }
        }
        std::fs::write(&prov_path, serde_json::to_string(&prov).unwrap()).unwrap();
        let (problems, _) = verify_bundle(d.path()).unwrap();
        assert!(
            problems
                .iter()
                .any(|p| p.contains("provenance subject receipt.json")),
            "{problems:?}"
        );
    }

    #[test]
    fn reexport_removes_bundled_lock_when_source_has_no_governing_lock() {
        let d = tempfile::tempdir().unwrap();
        let repo = d.path().join("repo");
        let member = repo.join("member");
        std::fs::create_dir_all(&member).unwrap();
        std::fs::create_dir_all(repo.join(".git")).unwrap();
        std::fs::write(repo.join("Cargo.lock"), LOCK).unwrap();
        let out = d.path().join("bundle");
        std::fs::create_dir_all(out.join("project")).unwrap();
        write_bundle_evidence(&member, &out, "member").unwrap();
        assert!(out.join("project/Cargo.lock").is_file());
        // Governing lock deleted; re-export must not keep sealing it.
        std::fs::remove_file(repo.join("Cargo.lock")).unwrap();
        write_bundle_evidence(&member, &out, "member").unwrap();
        assert!(
            !out.join("project/Cargo.lock").exists(),
            "stale bundled lock must be removed when source has none"
        );
    }

    #[test]
    fn npm_unnamed_workspace_uses_the_link_install_name() {
        let v = json!({"packages": {
            "": {"name": "root", "version": "1.0.0"},
            "packages/foo": {"version": "1.0.0"},
            "node_modules/foo": {"resolved": "packages/foo", "link": true},
            "packages/bar": {"version": "2.0.0"},
            "node_modules/@scope/bar": {"resolved": "packages/bar", "link": true}
        }});
        let c = npm_components(&v);
        let names: Vec<&str> = c.iter().filter_map(|x| x["name"].as_str()).collect();
        assert!(names.contains(&"foo"), "{names:?}");
        assert!(names.contains(&"@scope/bar"), "{names:?}");
        assert!(!names.iter().any(|n| n.contains("packages/")), "{names:?}");
        let foo = &c[names.iter().position(|n| *n == "foo").unwrap()];
        assert_eq!(foo["purl"], "pkg:npm/foo@1.0.0");
        let bar = &c[names.iter().position(|n| *n == "@scope/bar").unwrap()];
        assert_eq!(bar["purl"], "pkg:npm/%40scope/bar@2.0.0");
    }

    #[test]
    fn sbom_components_do_not_read_a_lock_above_the_project() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("Cargo.lock"), LOCK).unwrap();
        let project = d.path().join("project");
        std::fs::create_dir_all(&project).unwrap();
        let (comps, notes) = sbom_components(&project);
        assert!(comps.is_empty(), "{comps:?}");
        assert!(
            notes.iter().any(|n| n.contains("no Cargo.lock")),
            "{notes:?}"
        );
    }

    #[test]
    fn rfc3339_conversion_and_started_on_omission() {
        assert_eq!(rfc3339_from_unix(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339_from_unix(1_700_000_000), "2023-11-14T22:13:20Z");
        assert_eq!(rfc3339_from_unix(951_782_400), "2000-02-29T00:00:00Z");
        let d = tempfile::tempdir().unwrap();
        let none = provenance(d.path(), &BTreeMap::new(), None);
        assert!(
            none["predicate"]["runDetails"]["metadata"]
                .get("startedOn")
                .is_none(),
            "{none}"
        );
        let some = provenance(d.path(), &BTreeMap::new(), Some("2026-01-02T03:04:05Z"));
        assert_eq!(
            some["predicate"]["runDetails"]["metadata"]["startedOn"],
            "2026-01-02T03:04:05Z"
        );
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
        // The mismatch message hints that re-export fixes pre-fix bundles.
        assert!(
            problems.iter().any(|p| p.contains("re-export")),
            "{problems:?}"
        );
    }
}
