//! The fva-mcp command core: the open-pdd wrapper, the prover-result
//! mapping and the approval tokens. Both the MCP server and the CLI twin
//! run on this; there is no second implementation of any policy here.
//!
//! Policy anchors (BUILD_BRIEF.md §3):
//! - a verdict is only ever reported with the identity of the prover that
//!   produced it (the result schema requires it);
//! - every writing action needs a valid approval token (HMAC with the
//!   harness secret, single action+target, short lifetime);
//! - nothing here calls the network.

use fva_schema::{FvaProverResult, Prover};
use serde_json::Value;
use sha2::Sha256;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

/// The toolchain of record this binary was built against (issue #4):
/// toolchain/versions.env, embedded at compile time.
pub const TOOLCHAIN_PINS: &str = include_str!("../../../toolchain/versions.env");

/// `sha256:<hex>` of the embedded pins. Bundles, diff runs and other
/// records name it so a verdict can be traced to one toolchain revision.
pub fn toolchain_revision() -> String {
    format!("sha256:{}", sha256_hex(TOOLCHAIN_PINS.as_bytes()))
}

/// Hex SHA-256 of some bytes.
pub fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::Digest;
    let d = Sha256::digest(bytes);
    d.iter().map(|b| format!("{b:02x}")).collect()
}

/// One pin from the embedded versions.env, when present.
pub fn pinned(key: &str) -> Option<String> {
    TOOLCHAIN_PINS.lines().find_map(|l| {
        let (k, v) = l.split_once('=')?;
        (k == key).then(|| v.to_string())
    })
}

/// How long an approval token stays valid, seconds.
pub const TOKEN_LIFETIME_SECS: u64 = 600;

/// Where the core finds open-pdd and the approval secret.
#[derive(Debug, Clone)]
pub struct Core {
    /// The open-pdd binary, from OPEN_PDD_BIN or PATH.
    pub open_pdd: PathBuf,
    /// The approval secret file (.fva/secret by default).
    pub secret_path: PathBuf,
}

impl Core {
    pub fn discover(secret_path: Option<PathBuf>) -> Result<Self, String> {
        let open_pdd = match std::env::var_os("OPEN_PDD_BIN") {
            Some(p) => PathBuf::from(p),
            None => PathBuf::from("open-pdd"),
        };
        let secret_path = secret_path.unwrap_or_else(|| {
            std::env::var_os("FVA_SECRET_FILE")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from(".fva/secret"))
        });
        Ok(Self {
            open_pdd,
            secret_path,
        })
    }

    fn run_open_pdd(&self, args: &[&str], cwd: &Path) -> Result<std::process::Output, String> {
        Command::new(&self.open_pdd)
            .args(args)
            .current_dir(cwd)
            .output()
            .map_err(|e| format!("could not run open-pdd at {}: {e}", self.open_pdd.display()))
    }

    /// `open-pdd check --json` (plus any gate selection), parsed.
    pub fn check(&self, config_dir: &Path, gates: &[String], all: bool) -> Result<Value, String> {
        let mut args = vec![
            "--config".to_string(),
            config_dir.display().to_string(),
            "check".to_string(),
        ];
        if all {
            args.push("--all".to_string());
        }
        for g in gates {
            args.push("--gate".to_string());
            args.push(g.clone());
        }
        args.push("--json".to_string());
        let arg_refs: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
        let out = self
            .run_open_pdd(&arg_refs, &std::env::current_dir().unwrap_or_default())
            .map_err(|e| e.to_string())?;
        if !out.stdout.is_empty() {
            return serde_json::from_slice(&out.stdout)
                .map_err(|e| format!("open-pdd printed no JSON: {e}"));
        }
        Err(format!(
            "open-pdd check failed: {}",
            String::from_utf8_lossy(&out.stderr)
        ))
    }

    /// Run the verify gate and map its outcome to the unified result
    /// schema. The mapping is deliberately conservative:
    /// - gate pass -> proved (with the prover identity open-pdd recorded);
    /// - gate fail mentioning undecided goals/timeout -> timeout;
    /// - gate fail because the tool did not run -> unknown;
    /// - any other gate fail -> failed, with the findings as the
    ///   counterexample input (best effort until M4's triage extracts real
    ///   counterexamples).
    pub fn prove(&self, config_dir: &Path) -> Result<FvaProverResult, String> {
        let report = self.check(config_dir, &["verify".to_string()], false)?;
        let gates = report["gates"].as_array().ok_or("no gates in the report")?;
        let verify = gates
            .iter()
            .find(|g| g["gate"].as_str() == Some("verify"))
            .ok_or("the verify gate did not run")?;
        let status = verify["status"].as_str().unwrap_or("fail");
        let summary = verify["summary"].as_str().unwrap_or("").to_string();
        let data = &verify["data"];
        let prover_name = data["prover"]
            .as_str()
            .or(data["prover_name"].as_str())
            .unwrap_or("unknown")
            .to_string();
        let prover_version = data["prover_version"]
            .as_str()
            .or(data["verus_version"].as_str())
            .unwrap_or("unknown")
            .to_string();
        let findings: Vec<String> = verify["findings"]
            .as_array()
            .map(|fs| {
                fs.iter()
                    .filter_map(|f| f["message"].as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default();
        let findings_text = findings.join("; ");
        let lower = findings_text.to_lowercase();

        let verdict = if status == "pass" {
            "proved"
        } else if lower.contains("undecided") || lower.contains("timeout") {
            "timeout"
        } else if lower.contains("did not run") || lower.contains("not available") {
            "unknown"
        } else {
            "failed"
        };

        let counterexample = if verdict == "failed" {
            Some(fva_schema::Counterexample {
                input: if findings_text.is_empty() {
                    "no finding text recorded".to_string()
                } else {
                    findings_text.clone()
                },
                trace: None,
                replayable_test: None,
            })
        } else {
            None
        };

        // The raw prover log lives in the config's results directory.
        let log_path = format!("{}/verify-output.txt", config_dir.display());
        Ok(FvaProverResult {
            verdict: match verdict {
                "proved" => fva_schema::Verdict::Proved,
                "failed" => fva_schema::Verdict::Failed,
                "unknown" => fva_schema::Verdict::Unknown,
                _ => fva_schema::Verdict::Timeout,
            },
            prover: Prover {
                name: prover_name,
                version: prover_version,
            },
            assumptions: Vec::new(),
            coverage: fva_schema::Coverage { summary },
            log_path,
            counterexample,
            gates: vec![],
            differential: None,
        })
    }

    /// Writing actions. Each verifies an approval token first; a missing,
    /// malformed, wrong-action or expired token is a refusal, never a
    /// partial action.
    pub fn lock(&self, config_dir: &Path, token: &str) -> Result<String, String> {
        self.require_approval(token, "lock", &config_dir.display().to_string())?;
        let out = self.run_open_pdd(
            &["--config", &config_dir.display().to_string(), "lock"],
            &std::env::current_dir().unwrap_or_default(),
        )?;
        if out.status.success() {
            Ok(String::from_utf8_lossy(&out.stdout).into_owned())
        } else {
            Err(format!(
                "open-pdd lock failed: {}",
                String::from_utf8_lossy(&out.stderr)
            ))
        }
    }

    /// Apply a unified diff after approval. The diff is applied with
    /// `git apply` inside the config directory; nothing is committed.
    pub fn apply_repair(
        &self,
        config_dir: &Path,
        token: &str,
        diff: &str,
    ) -> Result<String, String> {
        self.require_approval(token, "repair", &config_dir.display().to_string())?;
        let mut child = Command::new("git")
            .args(["apply", "-"])
            .current_dir(config_dir)
            .stdin(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .map_err(|e| format!("git apply could not run: {e}"))?;
        use std::io::Write;
        child
            .stdin
            .take()
            .ok_or("git apply stdin unavailable")?
            .write_all(diff.as_bytes())
            .map_err(|e| format!("could not write the diff: {e}"))?;
        let out = child
            .wait_with_output()
            .map_err(|e| format!("git apply: {e}"))?;
        if out.status.success() {
            Ok("repair applied (uncommitted)".into())
        } else {
            Err(format!(
                "git apply refused the diff: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ))
        }
    }

    /// Export an evidence bundle after approval: receipt with results, the
    /// gate results and a manifest naming every file and the replay
    /// command (the full one-command replay lands with M7).
    pub fn export_evidence(
        &self,
        config_dir: &Path,
        token: &str,
        out_dir: &Path,
    ) -> Result<String, String> {
        self.require_approval(token, "export", &out_dir.display().to_string())?;
        std::fs::create_dir_all(out_dir).map_err(|e| format!("cannot create {out_dir:?}: {e}"))?;
        // open-pdd resolves relative output paths against the config
        // directory, so hand it an absolute one.
        let out_dir = &out_dir
            .canonicalize()
            .map_err(|e| format!("cannot resolve {out_dir:?}: {e}"))?;
        let cfg = config_dir.display().to_string();
        let out = self.run_open_pdd(
            &[
                "--config",
                &cfg,
                "receipt",
                "--with-results",
                "--out",
                &out_dir.join("receipt.md").display().to_string(),
                "--json",
                &out_dir.join("receipt.json").display().to_string(),
            ],
            &std::env::current_dir().unwrap_or_default(),
        )?;
        if !out.status.success() {
            return Err(format!(
                "receipt failed: {}",
                String::from_utf8_lossy(&out.stderr)
            ));
        }
        // Copy the gate results next to the receipt.
        let results = config_dir.join("pdd/results");
        if results.is_dir() {
            copy_dir_recursive(&results, &out_dir.join("results"))?;
        }
        // The project as verified (minus the results dir): replay re-runs
        // the gates on this copy and compares every verdict.
        copy_project(config_dir, &out_dir.join("project"))?;
        // A differential run (issue #2), when the project has one: the
        // record goes next to the receipt and replay re-runs it.
        let diff_run = config_dir.join("diff").join(crate::diff::RUN_FILE);
        let mut contents = vec![
            "receipt.md",
            "receipt.json",
            "results/",
            "project/",
            "replay.sh",
            "compare.py",
            "manifest.json",
        ];
        // The project copy keeps the diff config, never its old results:
        // replay writes a fresh run there.
        let _ = std::fs::remove_dir_all(out_dir.join("project/diff/results"));
        if diff_run.is_file() {
            std::fs::create_dir_all(out_dir.join("diff")).map_err(|e| format!("{e}"))?;
            std::fs::copy(&diff_run, out_dir.join("diff/diff-run.json"))
                .map_err(|e| format!("cannot copy the diff run: {e}"))?;
            contents.push("diff/diff-run.json");
        }
        write_replay_scripts(out_dir)?;
        // Supply-chain evidence (issue #9): SBOM, SLSA provenance and the
        // hash of every file, all checked by `fva-mcp replay`.
        let project_name = config_dir
            .canonicalize()
            .ok()
            .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
            .unwrap_or_else(|| "project".into());
        let hashes = crate::evidence::write_bundle_evidence(config_dir, out_dir, &project_name)?;
        contents.push(crate::evidence::SBOM_FILE);
        contents.push(crate::evidence::PROVENANCE_FILE);
        let manifest = serde_json::json!({
            "format": "fva-evidence-bundle",
            "format_version": 3,
            "hashes": hashes,
            "provenance_note": "provenance.intoto.json is unsigned (SLSA Build L1 at most)",
            "config": cfg,
            "contents": contents,
            "replay": "sh replay.sh  (re-runs every gate on the bundled project and compares all verdicts; exit 0 = reproduced)",
            "open_pdd": self.open_pdd.display().to_string(),
            "open_pdd_rev": pinned("OPEN_PDD_REV"),
            "toolchain_revision": toolchain_revision(),
        });
        std::fs::write(
            out_dir.join("manifest.json"),
            serde_json::to_string_pretty(&manifest).unwrap_or_default(),
        )
        .map_err(|e| format!("cannot write the manifest: {e}"))?;
        Ok(format!("evidence bundle written to {}", out_dir.display()))
    }

    /// `fva-mcp replay <bundle>`: a tarball is extracted to a temp dir; a
    /// directory is used in place. One command for the reviewer.
    pub fn replay_bundle(&self, bundle: &Path) -> Result<i32, String> {
        let dir = if bundle.to_string_lossy().ends_with(".tar.gz")
            || bundle.to_string_lossy().ends_with(".tgz")
        {
            let tmp = std::env::temp_dir().join(format!("fva-replay-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&tmp);
            std::fs::create_dir_all(&tmp).map_err(|e| format!("cannot create {tmp:?}: {e}"))?;
            let status = Command::new("tar")
                .args([
                    "xzf",
                    &bundle.to_string_lossy(),
                    "-C",
                    &tmp.to_string_lossy(),
                ])
                .status()
                .map_err(|e| format!("tar failed: {e}"))?;
            if !status.success() {
                return Err("cannot extract the bundle".into());
            }
            // tar may or may not keep a top-level dir; find replay.sh.
            find_replay(&tmp).ok_or("no replay.sh in the bundle")?
        } else {
            bundle.to_path_buf()
        };
        // Integrity first (issue #9): hashes, provenance subjects and the
        // SBOM must all check out before any verdict is re-run.
        let (problems, checked) = crate::evidence::verify_bundle(&dir)?;
        println!("replay: integrity checked: {}", checked.join(", "));
        if !problems.is_empty() {
            for p in &problems {
                println!("MISMATCH integrity {p}");
            }
            println!(
                "replay: bundle integrity not verified ({} problem(s))",
                problems.len()
            );
            return Ok(1);
        }
        // Run from inside the bundle, so the script path is relative to it.
        let out = Command::new("sh")
            .arg("replay.sh")
            .current_dir(&dir)
            .status()
            .map_err(|e| format!("sh replay.sh: {e}"))?;
        Ok(out.code().unwrap_or(-1))
    }

    fn secret(&self) -> Result<Vec<u8>, String> {
        if let Ok(s) = std::env::var("FVA_APPROVAL_SECRET") {
            return Ok(s.into_bytes());
        }
        std::fs::read(&self.secret_path)
            .map(|b| {
                String::from_utf8_lossy(&b)
                    .trim_end()
                    .as_bytes()
                    .to_vec()
            })
            .map_err(|e| {
                format!(
                    "no approval secret at {} ({e}); the harness issues it, or set FVA_APPROVAL_SECRET",
                    self.secret_path.display()
                )
            })
    }

    /// HMAC-SHA256(secret, "action|target|unix") as hex, plus the unix time.
    pub fn issue_token(&self, action: &str, target: &str) -> Result<String, String> {
        let secret = self.secret()?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|e| format!("clock error: {e}"))?
            .as_secs();
        Ok(hmac_hex(&secret, &format!("{action}|{target}|{now}")) + "|" + &now.to_string())
    }

    /// Verify a token for one action+target inside the lifetime window.
    pub fn require_approval(&self, token: &str, action: &str, target: &str) -> Result<(), String> {
        let (sig, when) = token
            .split_once('|')
            .ok_or_else(|| "approval token refused: malformed".to_string())?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|e| format!("clock error: {e}"))?
            .as_secs();
        let issued: u64 = when
            .parse()
            .map_err(|_| "approval token refused: malformed timestamp".to_string())?;
        if now.saturating_sub(issued) > TOKEN_LIFETIME_SECS {
            return Err("approval token refused: expired".into());
        }
        let secret = self.secret()?;
        let expected = hmac_hex(&secret, &format!("{action}|{target}|{issued}"));
        if !constant_time_eq(sig.as_bytes(), expected.as_bytes()) {
            return Err(format!(
                "approval token refused: not valid for {action} on {target}"
            ));
        }
        Ok(())
    }
}

fn hmac_hex(secret: &[u8], message: &str) -> String {
    use hmac::Mac;
    let mut mac = <hmac::Hmac<Sha256> as digest::KeyInit>::new_from_slice(secret)
        .expect("HMAC accepts any key length");
    mac.update(message.as_bytes());
    let out = mac.finalize().into_bytes();
    out.iter().map(|b| format!("{b:02x}")).collect()
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Copy the verified project (everything except the generated results).
fn copy_project(config_dir: &Path, to: &Path) -> Result<(), String> {
    std::fs::create_dir_all(to).map_err(|e| format!("cannot create {to:?}: {e}"))?;
    for e in
        std::fs::read_dir(config_dir).map_err(|e| format!("cannot read {config_dir:?}: {e}"))?
    {
        let e = e.map_err(|e| format!("{e}"))?;
        let name = e.file_name().to_string_lossy().into_owned();
        if name == "pdd" || name == ".fva" || name == "target" {
            continue;
        }
        let dest = to.join(&name);
        if e.file_type().map_err(|e| format!("{e}"))?.is_dir() {
            copy_dir_recursive(&e.path(), &dest)?;
        } else {
            std::fs::copy(e.path(), &dest).map_err(|e| format!("cannot copy to {dest:?}: {e}"))?;
        }
    }
    Ok(())
}

/// The single replay command and its comparator (python3: present on
/// every FVA development machine and runner; no extra runtime deps).
fn write_replay_scripts(out_dir: &Path) -> Result<(), String> {
    let sh = r#"#!/bin/sh
# Reproduce every verdict in this evidence bundle. One command:
#   sh replay.sh
# Requires: open-pdd (the pinned trusted core) on PATH, python3.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
# The pinned trusted core: OPEN_PDD_BIN when set (the harness sets it),
# otherwise open-pdd on PATH.
PDD=${OPEN_PDD_BIN:-open-pdd}
if ! command -v "$PDD" >/dev/null 2>&1; then
  echo "replay: open-pdd not found (OPEN_PDD_BIN or PATH; pinned revision recorded in manifest.json)" >&2
  exit 2
fi
# check exits non-zero when a gate fails; the comparison below decides
# whether that reproduces the bundle, so its status is not fatal here.
"$PDD" --config "$HERE/project" check --all --json > "$HERE/replay-report.json" || true
python3 "$HERE/compare.py" "$HERE/replay-report.json" "$HERE/receipt.json"
# Differential evidence (fva diff): re-run the corpus against both
# targets and compare every case outcome with the bundled run.
if [ -f "$HERE/diff/diff-run.json" ]; then
  MCP=${FVA_MCP_BIN:-fva-mcp}
  "$MCP" diff --config "$HERE/project/diff" --json > "$HERE/replay-diff.json" || true
  python3 "$HERE/compare.py" --diff "$HERE/replay-diff.json" "$HERE/diff/diff-run.json"
fi
"#;
    std::fs::write(out_dir.join("replay.sh"), sh)
        .map_err(|e| format!("cannot write replay.sh: {e}"))?;
    let py = r#"#!/usr/bin/env python3
"""Compare a replayed gate report with the bundled receipt's results.

Every verdict in the bundle must be reproduced: same gate, same status.
The verify gate's prover version must also match (the pinned prover
produced both runs). Exit 0 = reproduced, 1 = a verdict differs.
"""
import json
import sys

if sys.argv[1] == "--diff":
    # Differential runs: every case must reproduce the same outcome
    # under the same locked normalisers.
    got = json.load(open(sys.argv[2]))
    want = json.load(open(sys.argv[3]))
    outcomes = lambda r: {c["case_id"]: c["result"]["differential"]["outcome"] for c in r.get("cases", [])}
    g, w = outcomes(got), outcomes(want)
    bad = [f"{k}: bundle says {v}, replay says {g.get(k, 'missing')}" for k, v in sorted(w.items()) if g.get(k) != v]
    if got.get("normalisers_sha256") != want.get("normalisers_sha256"):
        bad.append("normalisers differ from the bundled run")
    for line in bad:
        print("MISMATCH diff", line)
    if bad:
        print(f"replay: {len(bad)} of {len(w)} differential cases not reproduced")
        sys.exit(1)
    print(f"replay: all {len(w)} differential cases reproduced")
    sys.exit(0)

replay = json.load(open(sys.argv[1]))
receipt = json.load(open(sys.argv[2]))

replay_gates = {g["gate"]: g for g in replay.get("gates", [])}
# The receipt's --with-results --json form carries the run under "run":
# {gates: [{gate, status, summary}], verus_version, locked}.
run = receipt.get("run") or {}
receipt_gates = {}
for g in run.get("gates", []):
    if isinstance(g, dict) and "gate" in g:
        receipt_gates[g["gate"]] = g

failures = []
checked = 0
for name, rg in sorted(receipt_gates.items()):
    want = rg.get("status")
    if want not in ("pass", "fail"):
        continue
    checked += 1
    got_gate = replay_gates.get(name)
    got = got_gate.get("status") if got_gate else "missing"
    if got != want:
        failures.append(f"{name}: bundle says {want}, replay says {got}")

# The pinned prover produced both runs: its recorded version must match.
wv = run.get("verus_version")
gv = (replay_gates.get("verify", {}).get("data") or {}).get("verus_version") \
     or (replay_gates.get("verify", {}).get("data") or {}).get("prover_version")
if wv and gv and wv != gv:
    failures.append(f"verify: prover version differs (bundle {wv}, replay {gv})")

for line in failures:
    print("MISMATCH", line)
if failures:
    print(f"replay: {len(failures)} of {checked} verdicts not reproduced")
    sys.exit(1)
print(f"replay: all {checked} verdicts reproduced")
sys.exit(0)
"#;
    std::fs::write(out_dir.join("compare.py"), py)
        .map_err(|e| format!("cannot write compare.py: {e}"))?;
    Ok(())
}

fn find_replay(dir: &Path) -> Option<PathBuf> {
    if dir.join("replay.sh").is_file() {
        return Some(dir.to_path_buf());
    }
    for e in std::fs::read_dir(dir).ok()? {
        let e = e.ok()?;
        if e.file_type().ok()?.is_dir() {
            if let Some(found) = find_replay(&e.path()) {
                return Some(found);
            }
        }
    }
    None
}

fn copy_dir_recursive(from: &Path, to: &Path) -> Result<(), String> {
    std::fs::create_dir_all(to).map_err(|e| format!("cannot create {to:?}: {e}"))?;
    for e in std::fs::read_dir(from).map_err(|e| format!("cannot read {from:?}: {e}"))? {
        let e = e.map_err(|e| format!("{e}"))?;
        let dest = to.join(e.file_name());
        if e.file_type().map_err(|e| format!("{e}"))?.is_dir() {
            copy_dir_recursive(&e.path(), &dest)?;
        } else {
            std::fs::copy(e.path(), &dest).map_err(|e| format!("cannot copy to {dest:?}: {e}"))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn core_with_secret(dir: &Path) -> Core {
        let secret_path = dir.join("secret");
        std::fs::write(&secret_path, "test-secret-value").unwrap();
        Core {
            open_pdd: PathBuf::from("open-pdd"),
            secret_path,
        }
    }

    #[test]
    fn toolchain_revision_names_the_embedded_pins() {
        let rev = toolchain_revision();
        assert!(rev.starts_with("sha256:") && rev.len() == 7 + 64, "{rev}");
        assert!(pinned("KANI_RELEASE").is_some_and(|v| !v.is_empty()));
        assert!(pinned("NO_SUCH_PIN").is_none());
    }

    #[test]
    fn token_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let core = core_with_secret(dir.path());
        let token = core.issue_token("lock", "examples/rust-generic").unwrap();
        core.require_approval(&token, "lock", "examples/rust-generic")
            .unwrap();
    }

    #[test]
    fn token_for_another_action_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let core = core_with_secret(dir.path());
        let token = core.issue_token("lock", "examples/rust-generic").unwrap();
        let err = core
            .require_approval(&token, "export", "examples/rust-generic")
            .unwrap_err();
        assert!(err.contains("refused"), "{err}");
    }

    #[test]
    fn token_for_another_target_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let core = core_with_secret(dir.path());
        let token = core.issue_token("lock", "examples/rust-generic").unwrap();
        assert!(core.require_approval(&token, "lock", "other").is_err());
    }

    #[test]
    fn expired_token_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let core = core_with_secret(dir.path());
        // Forge an old timestamp: the signature must match the old time,
        // which only the secret holder can do — the window check still
        // refuses it.
        let secret = core.secret().unwrap();
        let old = 1_000_000u64;
        let sig = hmac_hex(&secret, &format!("lock|t|{old}"));
        let token = format!("{sig}|{old}");
        let err = core.require_approval(&token, "lock", "t").unwrap_err();
        assert!(err.contains("expired"), "{err}");
    }

    #[test]
    fn missing_secret_is_a_clear_error() {
        let dir = tempfile::tempdir().unwrap();
        let core = Core {
            open_pdd: PathBuf::from("open-pdd"),
            secret_path: dir.path().join("nope"),
        };
        std::env::remove_var("FVA_APPROVAL_SECRET");
        assert!(core.issue_token("lock", "t").is_err());
        assert!(core.require_approval("x|1", "lock", "t").is_err());
    }

    #[test]
    fn malformed_tokens_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let core = core_with_secret(dir.path());
        assert!(core.require_approval("nonsense", "lock", "t").is_err());
        assert!(core
            .require_approval("aaaa|not-a-number", "lock", "t")
            .is_err());
    }
}
