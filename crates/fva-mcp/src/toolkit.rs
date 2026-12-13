//! safety-analysis-toolkit behind fva-mcp (issue #3, ADR-0007).
//!
//! Until the toolkit is usable as a library (safety-analysis-toolkit#11),
//! fva-mcp runs its `safety` CLI as a separate process and maps the run
//! record it prints:
//!
//! - proof properties become results in FVA's schema, one per property,
//!   with the prover named by the toolkit version and the SHA-256 of the
//!   engine executable the toolkit recorded (never a guessed version);
//! - findings (MISRA, Clang, trace gaps) pass through in the toolkit's
//!   own findings schema, summarised by rule;
//! - every run carries a citation, `safety-run:<id> sha256:<hash of the
//!   run record>`, for receipts to cite.
//!
//! Outcome mapping (conservative, as in Core::prove):
//! PROVEN -> proved (bounded when completeness is not established),
//! VIOLATED -> failed with the property as counterexample input,
//! UNKNOWN / NOT_CHECKED / FAILED -> unknown.

use crate::core::sha256_hex;
use fva_schema::{Counterexample, Coverage, FvaProverResult, Prover, Verdict};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::Command;

/// Operations exposed through fva-mcp, with the toolkit flags each takes.
pub const OPERATIONS: &[&str] = &[
    "scan",
    "trace",
    "doctor",
    "prove",
    "coverage",
    "rust-import",
];

#[derive(Debug, Clone)]
pub struct Toolkit {
    pub bin: PathBuf,
}

impl Toolkit {
    pub fn discover() -> Self {
        Self {
            bin: std::env::var_os("FVA_TOOLKIT_BIN")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("safety")),
        }
    }

    /// argv for one operation. `args` are passed through after the
    /// operation's fixed part; the project directory is always explicit.
    pub fn argv(op: &str, project: &Path, args: &[String]) -> Result<Vec<String>, String> {
        let p = project.display().to_string();
        let mut v: Vec<String> = match op {
            "scan" | "trace" | "doctor" => {
                vec![op.into(), p.clone(), "--format".into(), "json".into()]
            }
            "prove" => vec!["prove".into()],
            "coverage" => vec![
                "coverage".into(),
                "import".into(),
                "--path".into(),
                p.clone(),
            ],
            // `safety rust import <bundle> --path <dir>`: the bundle comes from args.
            "rust-import" => vec!["rust".into(), "import".into()],
            other => {
                return Err(format!(
                    "unknown toolkit operation {other} (one of: {})",
                    OPERATIONS.join(", ")
                ))
            }
        };
        // The adapter owns --format (appended exactly once below per
        // operation): strip any caller-supplied `--format <v>` /
        // `--format=<v>` so the toolkit's scalar clap option never sees
        // a duplicate.
        let clean = Self::strip_format_args(args);
        v.extend(clean.iter().cloned());
        if op == "prove" || op == "rust-import" {
            if !args
                .iter()
                .any(|a| a == "--path" || a.starts_with("--path="))
            {
                v.push("--path".into());
                v.push(p);
            }
            v.push("--format".into());
            v.push("json".into());
        }
        if op == "coverage" {
            v.push("--format".into());
            v.push("json".into());
        }
        Ok(v)
    }

    /// Remove caller-supplied `--format` arguments (both forms).
    /// A trailing bare `--format` loses only the flag itself.
    fn strip_format_args(args: &[String]) -> Vec<String> {
        let mut out = Vec::new();
        let mut i = 0;
        while i < args.len() {
            let a = &args[i];
            if a == "--format" {
                i += 2;
            } else if a.starts_with("--format=") {
                i += 1;
            } else {
                out.push(a.clone());
                i += 1;
            }
        }
        out
    }

    /// Run one operation and return the toolkit's run record. Exit codes:
    /// 0 passed, 1 findings, 3 incomplete all print a record; 2 is a
    /// usage, configuration or evidence-integrity error.
    pub fn run(&self, op: &str, project: &Path, args: &[String]) -> Result<Value, String> {
        let argv = Self::argv(op, project, args)?;
        let out = Command::new(&self.bin).args(&argv).output().map_err(|e| {
            format!(
                "could not run the toolkit at {} ({e}); set FVA_TOOLKIT_BIN",
                self.bin.display()
            )
        })?;
        let code = out.status.code();
        if code == Some(2) || code.is_none() {
            // The toolkit prints an error record on stdout for exit 2.
            return Err(format!(
                "toolkit {op} failed (exit {code:?}): {} {}",
                String::from_utf8_lossy(&out.stdout).trim(),
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        serde_json::from_slice(&out.stdout).map_err(|e| {
            format!(
                "toolkit {op} printed no JSON run record ({e}); stderr: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            )
        })
    }
}

/// The citation a receipt uses for a toolkit run.
pub fn citation(run: &Value) -> String {
    let body = serde_json::to_vec(run).unwrap_or_default();
    format!(
        "safety-run:{} sha256:{}",
        run["id"].as_str().unwrap_or("?"),
        sha256_hex(&body)
    )
}

/// Map a toolkit proof run's properties to FVA results.
pub fn map_properties(run: &Value) -> Vec<FvaProverResult> {
    let toolkit_version = run["toolkit"]["version"].as_str().unwrap_or("unrecorded");
    // Engine identity comes from the toolkit's own metadata when the
    // record carries it. Never from `inputs`: that map holds input-file
    // SHA-256 digests, so `inputs["engine"]` is a digest, not a name.
    let engine = run["engine"]
        .as_str()
        .filter(|s| !s.is_empty())
        .map(String::from)
        .or_else(|| {
            run["toolkit"]["engine"]
                .as_str()
                .filter(|s| !s.is_empty())
                .map(String::from)
        })
        .or_else(|| {
            run["executions"][0]["engine"]
                .as_str()
                .filter(|s| !s.is_empty())
                .map(String::from)
        })
        .or_else(|| {
            run["executions"][0]["executable"]
                .as_str()
                .and_then(|e| Path::new(e).file_name())
                .map(|n| n.to_string_lossy().into_owned())
        })
        .unwrap_or_else(|| "engine".into());
    let engine_sha = run["executions"][0]["executable_sha256"]
        .as_str()
        .map(|h| h.chars().take(12).collect::<String>())
        .unwrap_or_else(|| "unrecorded".into());
    let run_id = run["id"].as_str().unwrap_or("?");
    let incomplete = run["complete"].as_bool() == Some(false);
    let limitations: Vec<String> = run["limitations"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|l| l.as_str().map(|s| format!("toolkit limitation: {s}")))
                .collect()
        })
        .unwrap_or_default();
    run["properties"]
        .as_array()
        .map(|props| {
            props
                .iter()
                .map(|p| {
                    let outcome = p["outcome"].as_str().unwrap_or("UNKNOWN");
                    let desc = p["description"].as_str().unwrap_or("");
                    let mut assumptions: Vec<String> = p["assumptions"]
                        .as_array()
                        .map(|a| {
                            a.iter()
                                .filter_map(|x| x.as_str().map(String::from))
                                .collect()
                        })
                        .unwrap_or_default();
                    assumptions.extend(limitations.iter().cloned());
                    if incomplete {
                        assumptions.push("toolkit run incomplete".into());
                    }
                    let bounded = match (
                        p["completeness_established"].as_bool(),
                        p["unwind_bound"].as_u64(),
                    ) {
                        (Some(true), _) => "completeness established".to_string(),
                        (_, Some(n)) => {
                            format!("bounded to unwind {n}; completeness not established")
                        }
                        _ => "completeness not established".to_string(),
                    };
                    let verdict = match outcome {
                        "PROVEN" => Verdict::Proved,
                        "VIOLATED" => Verdict::Failed,
                        _ => Verdict::Unknown,
                    };
                    FvaProverResult {
                        verdict,
                        prover: Prover {
                            name: format!("safety-analysis-toolkit/{engine}"),
                            version: format!(
                                "toolkit {toolkit_version}, {engine} sha256 {engine_sha}"
                            ),
                        },
                        assumptions,
                        coverage: Coverage {
                            summary: format!(
                                "{} {}: {} ({}; scope: {})",
                                p["id"].as_str().unwrap_or("?"),
                                outcome,
                                desc,
                                bounded,
                                p["scope"].as_str().unwrap_or("unstated")
                            ),
                        },
                        log_path: format!("toolkit run {run_id}"),
                        counterexample: (outcome == "VIOLATED").then(|| Counterexample {
                            input: desc.to_string(),
                            trace: p["native_references"].as_array().map(|r| {
                                r.iter()
                                    .filter_map(|x| x.as_str())
                                    .collect::<Vec<_>>()
                                    .join("\n")
                            }),
                            replayable_test: None,
                        }),
                        gates: vec![],
                        differential: None,
                    }
                })
                .collect()
        })
        .unwrap_or_default()
}

/// The summary fva-mcp returns for any operation: status, completeness,
/// findings counted by rule (the toolkit's own records stay authoritative),
/// mapped proof results and the citation.
pub fn summarise(op: &str, run: &Value, max_findings: usize) -> Value {
    let findings = run["findings"].as_array().cloned().unwrap_or_default();
    let mut by_rule: std::collections::BTreeMap<String, usize> = Default::default();
    for f in &findings {
        *by_rule
            .entry(f["rule_id"].as_str().unwrap_or("?").to_string())
            .or_default() += 1;
    }
    let mut counts: Vec<(String, usize)> = by_rule.into_iter().collect();
    counts.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    let results: Vec<Value> = map_properties(run)
        .iter()
        .map(|r| serde_json::to_value(r).unwrap_or_default())
        .collect();
    json!({
        "operation": op,
        "run_id": run["id"],
        "status": run["status"],
        "complete": run["complete"],
        "toolkit_version": run["toolkit"]["version"],
        "citation": citation(run),
        "finding_counts": counts.iter().map(|(r, n)| json!({"rule_id": r, "count": n})).collect::<Vec<_>>(),
        "findings": findings.iter().take(max_findings).cloned().collect::<Vec<_>>(),
        "findings_total": findings.len(),
        "results": results,
        "limitations": run["limitations"],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn proof_run() -> Value {
        json!({
            "schema_version": 1,
            "id": "run-123",
            "operation": "prove",
            "status": "FINDINGS",
            "complete": true,
            "toolkit": {"version": "0.4.0", "executable_sha256": "aa"},
            // `inputs` maps filenames to SHA-256 digests in the real
            // toolkit record: a file literally named `engine` must never
            // be read as the engine name.
            "inputs": {"engine": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"},
            "executions": [{"executable": "/opt/esbmc/bin/esbmc", "executable_sha256": "0123456789abcdef"}],
            "findings": [],
            "properties": [
                {"id": "P1", "description": "assertion x < 10", "outcome": "PROVEN", "scope": "harness main", "assumptions": ["input bounded"], "unwind_bound": 8, "completeness_established": false, "native_references": []},
                {"id": "P2", "description": "array bounds in f", "outcome": "VIOLATED", "scope": "f", "assumptions": [], "unwind_bound": 8, "completeness_established": false, "native_references": ["trace step 3"]},
                {"id": "P3", "description": "overflow", "outcome": "NOT_CHECKED", "scope": "g", "assumptions": [], "unwind_bound": null, "completeness_established": false, "native_references": []}
            ],
            "limitations": ["Automated evidence for human review"]
        })
    }

    #[test]
    fn properties_map_to_schema_valid_results() {
        let rs = map_properties(&proof_run());
        assert_eq!(rs.len(), 3);
        assert!(matches!(rs[0].verdict, Verdict::Proved));
        assert!(rs[0].coverage.summary.contains("bounded to unwind 8"));
        assert_eq!(rs[0].prover.name, "safety-analysis-toolkit/esbmc");
        assert!(rs[0].prover.version.contains("0123456789ab"));
        assert!(rs[0].assumptions.iter().any(|a| a == "input bounded"));
        assert!(matches!(rs[1].verdict, Verdict::Failed));
        assert_eq!(
            rs[1].counterexample.as_ref().unwrap().input,
            "array bounds in f"
        );
        assert!(matches!(rs[2].verdict, Verdict::Unknown));
        for r in rs {
            fva_schema::validate(&serde_json::to_value(&r).unwrap()).unwrap();
        }
    }

    #[test]
    fn engine_metadata_wins_over_the_executable_fallback() {
        let mut run = proof_run();
        run["toolkit"]["engine"] = json!("frama-c");
        let rs = map_properties(&run);
        assert_eq!(rs[0].prover.name, "safety-analysis-toolkit/frama-c");
    }

    #[test]
    fn caller_format_is_normalized_to_one_adapter_owned_json() {
        let p = Path::new("/w");
        // `--format <v>` and `--format=<v>` from the caller are stripped;
        // exactly one adapter-owned `--format json` remains, for all ops.
        for (op, extra) in [
            ("prove", vec!["--format".into(), "yaml".into()]),
            ("rust-import", vec!["--format=text".into()]),
            ("scan", vec!["--format".into(), "yaml".into()]),
            ("coverage", vec!["--format=json".into()]),
        ] {
            let argv = Toolkit::argv(op, p, &extra).unwrap();
            let formats: Vec<usize> = argv
                .iter()
                .enumerate()
                .filter(|(_, a)| a.starts_with("--format"))
                .map(|(i, _)| i)
                .collect();
            assert_eq!(formats.len(), 1, "{op}: {argv:?}");
            let i = formats[0];
            assert_eq!(argv[i], "--format", "{op}: {argv:?}");
            assert_eq!(argv[i + 1], "json", "{op}: {argv:?}");
            assert!(
                !argv
                    .iter()
                    .any(|a| a == "yaml" || a == "text" || a == "--format=text"),
                "{op}: {argv:?}"
            );
        }
    }

    #[test]
    fn path_equals_form_suppresses_the_default() {
        let p = Path::new("/w");
        let prove = Toolkit::argv("prove", p, &["--path=/other".into()]).unwrap();
        assert_eq!(prove, ["prove", "--path=/other", "--format", "json"]);
        let ri = Toolkit::argv(
            "rust-import",
            p,
            &["bundle.json".into(), "--path=/other".into()],
        )
        .unwrap();
        assert_eq!(
            ri,
            [
                "rust",
                "import",
                "bundle.json",
                "--path=/other",
                "--format",
                "json"
            ]
        );
    }

    #[test]
    fn an_incomplete_run_says_so_on_every_result() {
        let mut run = proof_run();
        run["complete"] = json!(false);
        assert!(map_properties(&run)
            .iter()
            .all(|r| r.assumptions.iter().any(|a| a == "toolkit run incomplete")));
    }

    #[test]
    fn findings_are_counted_by_rule_and_cited() {
        let mut run = proof_run();
        run["findings"] = json!([
            {"rule_id": "misra-c2012-10.4", "message": "a"},
            {"rule_id": "misra-c2012-10.4", "message": "b"},
            {"rule_id": "clang-analyzer-core.NullDereference", "message": "c"}
        ]);
        let s = summarise("scan", &run, 1);
        assert_eq!(
            s["finding_counts"][0],
            json!({"rule_id": "misra-c2012-10.4", "count": 2})
        );
        assert_eq!(s["findings"].as_array().unwrap().len(), 1);
        assert_eq!(s["findings_total"], 3);
        assert!(s["citation"]
            .as_str()
            .unwrap()
            .starts_with("safety-run:run-123 sha256:"));
    }

    #[test]
    fn argv_is_explicit_about_the_project_and_format() {
        let p = Path::new("/w");
        assert_eq!(
            Toolkit::argv("scan", p, &[]).unwrap(),
            ["scan", "/w", "--format", "json"]
        );
        let prove = Toolkit::argv(
            "prove",
            p,
            &["src/a.cpp".into(), "--engine".into(), "esbmc".into()],
        )
        .unwrap();
        assert_eq!(
            prove,
            [
                "prove",
                "src/a.cpp",
                "--engine",
                "esbmc",
                "--path",
                "/w",
                "--format",
                "json"
            ]
        );
        let ri = Toolkit::argv("rust-import", p, &["bundle.json".into()]).unwrap();
        assert_eq!(
            ri,
            [
                "rust",
                "import",
                "bundle.json",
                "--path",
                "/w",
                "--format",
                "json"
            ]
        );
        assert!(Toolkit::argv("rm", p, &[]).is_err());
    }
}
