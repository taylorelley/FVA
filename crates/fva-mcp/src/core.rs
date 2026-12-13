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
        // Copy the gate results next to the receipt. A re-export into the
        // same directory first clears the previous results tree, so files
        // the current run no longer produces cannot be sealed by mistake;
        // a removal failure (other than NotFound) aborts the export
        // rather than sealing a tree replay may not be able to rewrite.
        let results = config_dir.join("pdd/results");
        remove_tree_strict(&out_dir.join("results"))?;
        if results.is_dir() {
            copy_dir_recursive(&results, &out_dir.join("results"))?;
        }
        // The project as verified (minus the results dir): replay re-runs
        // the gates on this copy and compares every verdict.
        copy_project(config_dir, &out_dir.join("project"))?;
        let mut contents = vec![
            "receipt.md",
            "receipt.json",
            "results/",
            "project/",
            "replay.sh",
            "compare.py",
            "manifest.json",
        ];
        // The project copy keeps the diff config, never replay-owned
        // output (diff results, gate results, build output): replay
        // regenerates those in place, and verify treats them as
        // never-sealed. Removal failure aborts before anything is sealed.
        for stale in ["project/diff/results", "project/pdd", "project/target"] {
            remove_tree_strict(&out_dir.join(stale))?;
        }
        // A differential run (issue #2), when the project has one: the
        // record goes next to the receipt and replay re-runs it — but
        // only if it describes the snapshot being exported. When the
        // current export has no diff run, any stale record from a
        // previous export into this directory is removed before sealing.
        if sync_diff_run(config_dir, out_dir)? {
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

    /// Like [`Self::issue_token`], but the token also commits to a digest
    /// of the reviewed artifact (e.g. the normalisers file for
    /// `lock-normalisers`): `sig|unix|digest`, with the signature over
    /// `action|target|digest|unix`. A token minted for one digest cannot
    /// authorise locking a different one (see
    /// [`Self::require_approval_bound`]). The legacy two-field format
    /// stays valid for the other actions.
    pub fn issue_token_bound(
        &self,
        action: &str,
        target: &str,
        digest: &str,
    ) -> Result<String, String> {
        if digest.is_empty() || digest.contains('|') {
            return Err("approval token refused: malformed digest".into());
        }
        let secret = self.secret()?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|e| format!("clock error: {e}"))?
            .as_secs();
        Ok(
            hmac_hex(&secret, &format!("{action}|{target}|{digest}|{now}"))
                + "|"
                + &now.to_string()
                + "|"
                + digest,
        )
    }

    fn verify_token(
        &self,
        token: &str,
        action: &str,
        target: &str,
        digest: Option<&str>,
    ) -> Result<(), String> {
        let parts: Vec<&str> = token.split('|').collect();
        let want_parts = if digest.is_some() { 3 } else { 2 };
        if parts.len() != want_parts {
            return Err("approval token refused: malformed".into());
        }
        let (sig, when) = (parts[0], parts[1]);
        if let Some(want_digest) = digest {
            if parts[2] != want_digest {
                return Err(format!(
                    "approval token refused: minted for digest {}, not the presented digest {want_digest}",
                    parts[2]
                ));
            }
        }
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
        let message = match digest {
            Some(d) => format!("{action}|{target}|{d}|{issued}"),
            None => format!("{action}|{target}|{issued}"),
        };
        let expected = hmac_hex(&secret, &message);
        if !constant_time_eq(sig.as_bytes(), expected.as_bytes()) {
            return Err(format!(
                "approval token refused: not valid for {action} on {target}"
            ));
        }
        Ok(())
    }

    /// Verify a token for one action+target inside the lifetime window.
    pub fn require_approval(&self, token: &str, action: &str, target: &str) -> Result<(), String> {
        self.verify_token(token, action, target, None)
    }

    /// Verify a digest-bound token (see [`Self::issue_token_bound`]):
    /// the token must have been minted for exactly `digest`, so approval
    /// of a reviewed artifact cannot be spent on a later edit of it.
    pub fn require_approval_bound(
        &self,
        token: &str,
        action: &str,
        target: &str,
        digest: &str,
    ) -> Result<(), String> {
        self.verify_token(token, action, target, Some(digest))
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

/// Remove a file or directory tree, treating NotFound as success and
/// every other failure as fatal: export must never seal a stale or
/// unrewritable tree under the illusion that it was cleaned.
fn remove_tree_strict(path: &Path) -> Result<(), String> {
    match std::fs::remove_dir_all(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => match std::fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(format!("cannot remove {}: {e}", path.display())),
        },
    }
}

/// Verify a diff run record describes the diff snapshot currently in
/// `config_dir/diff`: the normaliser digest, the config and corpus
/// digests, the included case ids and every per-case digest must match
/// the inputs on disk. A record without binding fields (written before
/// they existed) cannot be verified and is refused the same way. The
/// error always tells the user to rerun the diff.
fn verify_diff_run_binding(config_dir: &Path, record: &Value) -> Result<(), String> {
    let diff_dir = config_dir.join("diff");
    let rerun = format!(
        "rerun `fva-mcp diff --config {}` before exporting",
        diff_dir.display()
    );
    let setup = crate::diff::DiffSetup::load(&diff_dir).map_err(|e| {
        format!("cannot verify the diff run record against the current snapshot ({e}); {rerun}")
    })?;
    let field = |name: &str| -> Result<String, String> {
        record[name].as_str().map(String::from).ok_or_else(|| {
            format!(
                "diff run record carries no {name} binding (stale or pre-binding record); {rerun}"
            )
        })
    };
    let check = |name: &str, want: &str| -> Result<(), String> {
        let got = field(name)?;
        if got != want {
            return Err(format!(
                "diff run record does not describe the current diff snapshot: \
                 {name} is {got}, current snapshot is {want}; {rerun}"
            ));
        }
        Ok(())
    };
    check("normalisers_sha256", &setup.normalisers_sha256)?;
    check("config_sha256", &setup.config_sha256())?;
    check("corpus_sha256", &setup.corpus_sha256())?;
    let recorded_ids: Vec<String> = record["case_ids"].as_array().ok_or_else(|| {
        format!("diff run record carries no case_ids binding (stale or pre-binding record); {rerun}")
    })?.iter().filter_map(|v| v.as_str().map(String::from)).collect();
    let current_ids: Vec<String> = setup.cases.iter().map(|c| c.id.clone()).collect();
    if recorded_ids.len() != current_ids.len()
        || recorded_ids.iter().any(|id| !current_ids.contains(id))
    {
        return Err(format!(
            "diff run record does not describe the current diff snapshot: \
             it covers cases {recorded_ids:?}, current corpus is {current_ids:?}; {rerun}"
        ));
    }
    let recorded_cases = record["cases"]
        .as_array()
        .ok_or_else(|| format!("diff run record carries no cases; {rerun}"))?;
    for case in &setup.cases {
        let want = crate::diff::DiffSetup::case_sha256(case);
        let got = recorded_cases
            .iter()
            .find(|c| c["case_id"].as_str() == Some(case.id.as_str()))
            .and_then(|c| c["case_sha256"].as_str());
        match got {
            Some(g) if g == want => {}
            Some(g) => {
                return Err(format!(
                    "diff run record does not describe the current diff snapshot: \
                     case {} is {g} in the record, current snapshot is {want}; {rerun}",
                    case.id
                ))
            }
            None => {
                return Err(format!(
                    "diff run record does not describe the current diff snapshot: \
                     case {} is missing from the record; {rerun}",
                    case.id
                ))
            }
        }
    }
    Ok(())
}

/// Copy the current diff run record into the bundle (after verifying it
/// binds to the snapshot being exported), or remove a stale record from
/// a previous export into the same directory when this export has none.
/// Returns whether a record was copied.
fn sync_diff_run(config_dir: &Path, out_dir: &Path) -> Result<bool, String> {
    let diff_run = config_dir.join("diff").join(crate::diff::RUN_FILE);
    let dest = out_dir.join("diff/diff-run.json");
    if diff_run.is_file() {
        let text = std::fs::read_to_string(&diff_run)
            .map_err(|e| format!("cannot read the diff run {}: {e}", diff_run.display()))?;
        let record: Value = serde_json::from_str(&text).map_err(|e| {
            format!(
                "diff run record is not valid JSON ({e}); rerun `fva-mcp diff --config {}` before exporting",
                config_dir.join("diff").display()
            )
        })?;
        verify_diff_run_binding(config_dir, &record)?;
        std::fs::create_dir_all(dest.parent().expect("has parent")).map_err(|e| format!("{e}"))?;
        std::fs::copy(&diff_run, &dest).map_err(|e| format!("cannot copy the diff run: {e}"))?;
        Ok(true)
    } else {
        remove_tree_strict(&dest)?;
        Ok(false)
    }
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
# Both checks always run: a gate mismatch must not skip the differential
# check. Collect both results; exit nonzero if either fails.
STATUS=0
python3 "$HERE/compare.py" "$HERE/replay-report.json" "$HERE/receipt.json" || STATUS=1
# Differential evidence (fva diff): re-run the corpus against both
# targets and compare every case outcome with the bundled run.
if [ -f "$HERE/diff/diff-run.json" ]; then
  MCP=${FVA_MCP_BIN:-fva-mcp}
  DIFF_RUN_STATUS=0
  "$MCP" diff --config "$HERE/project/diff" --json > "$HERE/replay-diff.json" || DIFF_RUN_STATUS=$?
  if [ "$DIFF_RUN_STATUS" -ne 0 ] && [ "$DIFF_RUN_STATUS" -ne 1 ]; then
    # Exit codes 0/1 can carry a valid run record (1 = diverged or
    # oracle-failed cases); anything else means no record was produced.
    echo "replay: differential replay could not run (fva-mcp diff exited $DIFF_RUN_STATUS)" >&2
    STATUS=1
  else
    python3 "$HERE/compare.py" --diff "$HERE/replay-diff.json" "$HERE/diff/diff-run.json" || STATUS=1
  fi
fi
exit $STATUS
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
    try:
        got = json.load(open(sys.argv[2]))
    except Exception as e:
        # No valid report: the runner was missing or refused (e.g.
        # unlocked normalisers). That is "could not run", not a traceback
        # and never a pass. (Status 1 with a valid record still compares.)
        print(f"replay: differential replay could not run (no valid report from fva-mcp diff: {e})")
        sys.exit(1)
    if not isinstance(got, dict) or not isinstance(got.get("cases"), list):
        print("replay: differential replay could not run (report has no cases)")
        sys.exit(1)
    want = json.load(open(sys.argv[3]))
    def outcomes(r):
        out = {}
        for c in r.get("cases", []):
            try:
                out[c["case_id"]] = c["result"]["differential"]["outcome"]
            except Exception:
                out[c.get("case_id", "?")] = "invalid"
        return out
    g, w = outcomes(got), outcomes(want)
    bad = [f"{k}: bundle says {v}, replay says {g.get(k, 'missing')}" for k, v in sorted(w.items()) if g.get(k) != v]
    # A case that appears only in replay was never recorded in the
    # bundle: an unrecorded failure even when every recorded case matches.
    for k in sorted(set(g) - set(w)):
        bad.append(f"{k}: replay produced a case not in the bundle (unrecorded case)")
    if got.get("normalisers_sha256") != want.get("normalisers_sha256"):
        bad.append("normalisers differ from the bundled run")
    for line in bad:
        print("MISMATCH diff", line)
    if bad:
        print(f"replay: {len(bad)} differential mismatch(es) (bundle {len(w)} cases, replay {len(g)} cases)")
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

    /// Write bundle scripts + a minimal bundle, run `sh replay.sh` with a
    /// fake open-pdd (gate status as given) and the given MCP binary.
    fn run_replay_script(
        gate_status: &str,
        mcp_bin: &str,
        bundle_outcome: &str,
    ) -> (i32, String, String) {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path();
        std::fs::write(
            p.join("receipt.json"),
            r#"{"run":{"gates":[{"gate":"verify","status":"pass"}],"verus_version":"1.0"}}"#,
        )
        .unwrap();
        std::fs::create_dir_all(p.join("diff")).unwrap();
        let record = format!(
            r#"{{"normalisers_sha256":"n1","cases":[{{"case_id":"A","result":{{"differential":{{"outcome":"{bundle_outcome}"}}}}}}]}}"#
        );
        std::fs::write(p.join("diff/diff-run.json"), record).unwrap();
        let pdd = p.join("fake-pdd");
        std::fs::write(
            &pdd,
            format!(
                "#!/bin/sh\necho '{{\"gates\":[{{\"gate\":\"verify\",\"status\":\"{gate_status}\",\"data\":{{\"verus_version\":\"1.0\"}}}}]}}'\n"
            ),
        )
        .unwrap();
        write_replay_scripts(p).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&pdd, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let out = Command::new("sh")
            .arg("replay.sh")
            .current_dir(p)
            .env("OPEN_PDD_BIN", &pdd)
            .env("FVA_MCP_BIN", mcp_bin)
            .output()
            .unwrap();
        (
            out.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    }

    fn fake_mcp(dir: &tempfile::TempDir, body: &str) -> PathBuf {
        let mcp = dir.path().join("fake-mcp");
        std::fs::write(&mcp, body).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&mcp, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        mcp
    }

    #[test]
    fn replay_runs_diff_check_even_when_the_gate_verdict_differs() {
        // Gate says fail, bundle receipt says pass (mismatch -> the gate
        // comparison fails), but the differential check must still run
        // and its reproduced line must appear; overall exit nonzero.
        let dir = tempfile::tempdir().unwrap();
        let mcp = fake_mcp(
            &dir,
            "#!/bin/sh\necho '{\"normalisers_sha256\":\"n1\",\"cases\":[{\"case_id\":\"A\",\"result\":{\"differential\":{\"outcome\":\"equal\"}}}]}'\n",
        );
        let (code, out, err) = run_replay_script("fail", mcp.to_str().unwrap(), "equal");
        assert!(
            out.contains("all 1 differential cases reproduced"),
            "diff check must run despite gate mismatch: {out} {err}"
        );
        assert_ne!(code, 0, "{out} {err}");
    }

    #[test]
    fn replay_reports_missing_differential_runner_without_a_traceback() {
        let (code, out, err) = run_replay_script("pass", "/nonexistent/fva-mcp", "equal");
        let both = format!("{out}{err}");
        assert!(both.contains("differential replay could not run"), "{both}");
        assert!(!both.contains("Traceback"), "{both}");
        assert_ne!(code, 0, "{both}");
    }

    #[test]
    fn replay_rejects_cases_that_appear_only_in_replay() {
        let dir = tempfile::tempdir().unwrap();
        let mcp = fake_mcp(
            &dir,
            "#!/bin/sh\necho '{\"normalisers_sha256\":\"n1\",\"cases\":[{\"case_id\":\"A\",\"result\":{\"differential\":{\"outcome\":\"equal\"}}},{\"case_id\":\"B\",\"result\":{\"differential\":{\"outcome\":\"equal\"}}}]}'\n",
        );
        let (code, out, err) = run_replay_script("pass", mcp.to_str().unwrap(), "equal");
        assert_ne!(code, 0, "{out} {err}");
        assert!(out.contains("B"), "{out} {err}");
    }

    #[test]
    fn replay_compares_a_valid_record_from_a_status_1_diff_exit() {
        // fva-mcp diff exits 1 when cases diverge; a valid record for a
        // reproduced divergence still compares equal to the bundle.
        let dir = tempfile::tempdir().unwrap();
        let mcp = fake_mcp(
            &dir,
            "#!/bin/sh\necho '{\"normalisers_sha256\":\"n1\",\"cases\":[{\"case_id\":\"A\",\"result\":{\"differential\":{\"outcome\":\"diverged\"}}}]}'\nexit 1\n",
        );
        let (code, out, err) = run_replay_script("pass", mcp.to_str().unwrap(), "diverged");
        assert_eq!(code, 0, "{out} {err}");
        assert!(out.contains("all 1 differential cases reproduced"), "{out}");
    }

    #[test]
    fn bound_token_round_trips_and_commits_to_its_digest() {
        let dir = tempfile::tempdir().unwrap();
        let core = core_with_secret(dir.path());
        let token = core
            .issue_token_bound("lock-normalisers", "diff", "abc123")
            .unwrap();
        core.require_approval_bound(&token, "lock-normalisers", "diff", "abc123")
            .unwrap();
        // Same token, different presented digest: refused.
        let err = core
            .require_approval_bound(&token, "lock-normalisers", "diff", "different")
            .unwrap_err();
        assert!(err.contains("digest"), "{err}");
        // A bound token is not a legacy token, and vice versa.
        assert!(core
            .require_approval(&token, "lock-normalisers", "diff")
            .is_err());
        let legacy = core.issue_token("lock-normalisers", "diff").unwrap();
        assert!(core
            .require_approval_bound(&legacy, "lock-normalisers", "diff", "abc123")
            .is_err());
        // Legacy tokens still work for the legacy actions.
        core.require_approval(&legacy, "lock-normalisers", "diff")
            .unwrap();
    }

    fn minimal_project_with_diff() -> tempfile::TempDir {
        let d = tempfile::tempdir().unwrap();
        let diff = d.path().join("diff");
        std::fs::create_dir_all(diff.join("corpus")).unwrap();
        std::fs::create_dir_all(diff.join("results")).unwrap();
        std::fs::write(diff.join("corpus/c1.json"), r#"{"id":"C1"}"#).unwrap();
        std::fs::write(
            diff.join("diff.json"),
            r#"{"oracle":{"name":"legacy","command":["true"]},"candidate":{"name":"port","command":["true"]}}"#,
        )
        .unwrap();
        std::fs::write(diff.join("normalisers.json"), "{}").unwrap();
        d
    }

    fn record_for_current_snapshot(config_dir: &Path) -> Value {
        let setup = crate::diff::DiffSetup::load(&config_dir.join("diff")).unwrap();
        serde_json::json!({
            "normalisers_sha256": setup.normalisers_sha256,
            "config_sha256": setup.config_sha256(),
            "corpus_sha256": setup.corpus_sha256(),
            "case_ids": ["C1"],
            "cases": [{"case_id": "C1", "case_sha256": crate::diff::DiffSetup::case_sha256(&setup.cases[0])}]
        })
    }

    #[test]
    fn sync_diff_run_copies_a_same_snapshot_record_and_removes_stale_ones() {
        let config = minimal_project_with_diff();
        let out = tempfile::tempdir().unwrap();
        // No record in the source, stale record in the destination:
        // removed before sealing (item 1), not copied.
        std::fs::create_dir_all(out.path().join("diff")).unwrap();
        std::fs::write(out.path().join("diff/diff-run.json"), "{}").unwrap();
        assert!(!sync_diff_run(config.path(), out.path()).unwrap());
        assert!(!out.path().join("diff/diff-run.json").exists());
        // Same-snapshot record: verified and copied.
        let record = record_for_current_snapshot(config.path());
        std::fs::write(
            config.path().join("diff/results/diff-run.json"),
            serde_json::to_string(&record).unwrap(),
        )
        .unwrap();
        assert!(sync_diff_run(config.path(), out.path()).unwrap());
        assert!(out.path().join("diff/diff-run.json").is_file());
        // Normalisers edited after the run (the V1-run/V2-lock case):
        // refused with a rerun instruction, nothing silently sealed.
        std::fs::write(
            config.path().join("diff/normalisers.json"),
            r#"{"stdout":[]}"#,
        )
        .unwrap();
        let err = sync_diff_run(config.path(), out.path()).unwrap_err();
        assert!(err.contains("rerun"), "{err}");
        assert!(
            err.contains("does not describe the current diff snapshot"),
            "{err}"
        );
    }

    #[test]
    fn remove_tree_strict_tolerates_missing_and_removes_files_and_dirs() {
        let d = tempfile::tempdir().unwrap();
        remove_tree_strict(&d.path().join("nope")).unwrap();
        std::fs::write(d.path().join("f.txt"), "x").unwrap();
        remove_tree_strict(&d.path().join("f.txt")).unwrap();
        std::fs::create_dir_all(d.path().join("tree/sub")).unwrap();
        remove_tree_strict(&d.path().join("tree")).unwrap();
        assert!(!d.path().join("tree").exists());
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
