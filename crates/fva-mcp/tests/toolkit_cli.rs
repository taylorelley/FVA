//! `fva-mcp toolkit` against a stand-in `safety` CLI (issue #3). The real
//! toolkit is not a build dependency; this checks the process boundary:
//! argv, exit-code handling and the mapping into FVA's result schema.

use std::path::PathBuf;
use std::process::Command;

const BIN: &str = env!("CARGO_BIN_EXE_fva-mcp");

fn fake() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/fake-safety.sh")
}

fn run(args: &[&str], argv_log: &std::path::Path) -> (i32, String, String) {
    let out = Command::new(BIN)
        .args(args)
        .env("FVA_TOOLKIT_BIN", fake())
        .env("FAKE_SAFETY_ARGV", argv_log)
        .output()
        .unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn scan_reports_findings_and_incompleteness() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("argv");
    let (code, out, err) = run(
        &[
            "toolkit",
            "scan",
            "--config",
            dir.path().to_str().unwrap(),
            "--json",
        ],
        &log,
    );
    assert_eq!(code, 0, "{err}");
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["complete"], false);
    assert_eq!(v["findings_total"], 2);
    assert_eq!(v["finding_counts"][0]["count"], 2);
    assert!(v["citation"]
        .as_str()
        .unwrap()
        .starts_with("safety-run:run-fake-scan sha256:"));
    let argv = std::fs::read_to_string(&log).unwrap();
    assert_eq!(
        argv.lines().collect::<Vec<_>>(),
        ["scan", dir.path().to_str().unwrap(), "--format", "json"]
    );
}

#[test]
fn prove_maps_properties_to_schema_results() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("argv");
    let (code, out, err) = run(
        &[
            "toolkit",
            "prove",
            "--config",
            dir.path().to_str().unwrap(),
            "--json",
            "--",
            "src/a.c",
            "--engine",
            "esbmc",
            "--unwind",
            "4",
        ],
        &log,
    );
    assert_eq!(code, 0, "{err}");
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    let rs = v["results"].as_array().unwrap();
    assert_eq!(rs[0]["verdict"], "proved");
    assert_eq!(rs[1]["verdict"], "failed");
    for r in rs {
        fva_schema::validate(r).unwrap();
    }
    let argv = std::fs::read_to_string(&log).unwrap();
    assert!(argv.starts_with("prove\nsrc/a.c\n--engine\nesbmc\n--unwind\n4\n--path\n"));
}

#[test]
fn caller_supplied_format_is_deduplicated_through_the_cli() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("argv");
    // Caller passes `--format yaml`; adapter must emit exactly one
    // `--format json` (the pinned toolkit rejects duplicate scalars).
    let (code, _out, err) = run(
        &[
            "toolkit",
            "prove",
            "--config",
            dir.path().to_str().unwrap(),
            "--json",
            "--",
            "src/a.c",
            "--format",
            "yaml",
        ],
        &log,
    );
    assert_eq!(code, 0, "{err}");
    let argv = std::fs::read_to_string(&log).unwrap();
    let lines: Vec<&str> = argv.lines().collect();
    assert_eq!(
        lines.iter().filter(|l| **l == "--format").count(),
        1,
        "{argv}"
    );
    assert!(!lines.contains(&"yaml"), "{argv}");
    // And the `--format=<v>` form on another operation.
    let (code, _out, err) = run(
        &[
            "toolkit",
            "scan",
            "--config",
            dir.path().to_str().unwrap(),
            "--json",
            "--",
            "--format=text",
        ],
        &log,
    );
    assert_eq!(code, 0, "{err}");
    let argv = std::fs::read_to_string(&log).unwrap();
    let lines: Vec<&str> = argv.lines().collect();
    assert_eq!(
        lines.iter().filter(|l| **l == "--format").count(),
        1,
        "{argv}"
    );
    assert!(!lines.iter().any(|l| l.starts_with("--format=")), "{argv}");
}

#[test]
fn unknown_operations_and_usage_errors_fail_loudly() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("argv");
    let (code, _, err) = run(
        &["toolkit", "rm", "--config", dir.path().to_str().unwrap()],
        &log,
    );
    assert_ne!(code, 0);
    assert!(err.contains("unknown toolkit operation"), "{err}");
}
