//! Issue #2 end to end: examples/diff-port (a small C program as the
//! legacy oracle, a Rust port with one planted divergence). Needs a C
//! compiler, rustc and make, which every FVA CI runner has; a missing
//! tool fails the test with a clear message rather than skipping it.

use std::path::{Path, PathBuf};
use std::process::Command;

const BIN: &str = env!("CARGO_BIN_EXE_fva-mcp");

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        let name = e.file_name();
        if name == "build" || name == "results" || name == "normalisers.lock" || name == "target" {
            continue;
        }
        let dest = to.join(&name);
        if e.file_type().unwrap().is_dir() {
            copy_dir(&e.path(), &dest);
        } else {
            std::fs::copy(e.path(), dest).unwrap();
        }
    }
}

fn example() -> (tempfile::TempDir, PathBuf) {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/diff-port");
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("diff-port");
    copy_dir(&src, &dir);
    let st = Command::new("make")
        .arg("-s")
        .current_dir(&dir)
        .status()
        .expect("make, cc and rustc are required for the fva diff e2e test");
    assert!(st.success(), "building the diff-port example failed");
    (tmp, dir)
}

fn mcp(dir: &Path, args: &[&str]) -> std::process::Output {
    Command::new(BIN)
        .args(args)
        .current_dir(dir)
        .env("FVA_APPROVAL_SECRET", "e2e-secret")
        .output()
        .unwrap()
}

fn lock(dir: &Path) {
    let tok = mcp(
        dir,
        &[
            "issue-token",
            "--action",
            "lock-normalisers",
            "--target",
            "diff",
        ],
    );
    let tok = String::from_utf8(tok.stdout).unwrap();
    let out = mcp(
        dir,
        &["diff-lock", "--config", "diff", "--token", tok.trim()],
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn planted_divergence_is_caught_and_results_are_schema_valid() {
    let (_tmp, dir) = example();

    // Unlocked normalisers: refused, nothing compared.
    let out = mcp(&dir, &["diff", "--config", "diff", "--json"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("not locked"));

    lock(&dir);
    let out = mcp(&dir, &["diff", "--config", "diff", "--json"]);
    assert_eq!(out.status.code(), Some(1), "a divergence must fail the run");
    let run: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(run["summary"]["equal"], 5);
    assert_eq!(run["summary"]["diverged"], 1);
    assert_eq!(run["summary"]["oracle_failed"], 0);
    assert!(run["citation"]
        .as_str()
        .unwrap()
        .starts_with("fva-diff:DIFF-"));
    for c in run["cases"].as_array().unwrap() {
        fva_schema::validate(&c["result"]).unwrap();
        let outcome = c["result"]["differential"]["outcome"].as_str().unwrap();
        let expect = if c["case_id"] == "tabs" {
            "diverged"
        } else {
            "equal"
        };
        assert_eq!(outcome, expect, "case {}", c["case_id"]);
        // Each declared normaliser is recorded as an assumption.
        assert_eq!(c["result"]["assumptions"].as_array().unwrap().len(), 2);
    }
    let tabs = run["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["case_id"] == "tabs")
        .unwrap();
    let cx = &tabs["result"]["counterexample"];
    assert!(cx["trace"].as_str().unwrap().contains("words"));
    assert!(cx["replayable_test"]
        .as_str()
        .unwrap()
        .contains("--case tabs"));
    let written = std::fs::read_to_string(dir.join("diff/results/diff-run.json")).unwrap();

    // The replay command reproduces the one case and leaves the run
    // record alone.
    let out = mcp(
        &dir,
        &["diff", "--config", "diff", "--case", "tabs", "--json"],
    );
    let one: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        one["cases"][0]["result"]["differential"]["outcome"],
        "diverged"
    );
    assert_eq!(
        std::fs::read_to_string(dir.join("diff/results/diff-run.json")).unwrap(),
        written
    );

    // Changing a normaliser after approval is refused until re-approved.
    let norm = dir.join("diff/normalisers.json");
    let changed = std::fs::read_to_string(&norm)
        .unwrap()
        .replace("\"digits\": 4", "\"digits\": 1");
    std::fs::write(&norm, changed).unwrap();
    let out = mcp(&dir, &["diff", "--config", "diff"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("fresh approval"));
}

#[test]
fn a_missing_oracle_is_oracle_failed_never_equal() {
    let (_tmp, dir) = example();
    std::fs::remove_file(dir.join("build/legacy-wordstat")).unwrap();
    lock(&dir);
    let out = mcp(&dir, &["diff", "--config", "diff", "--json"]);
    assert_eq!(out.status.code(), Some(1));
    let run: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(run["summary"]["oracle_failed"], 6);
    assert_eq!(run["summary"]["equal"], 0);
}

/// Issue #7 acceptance: with one module swapped to Rust behind its
/// original header, fva diff (C build as oracle, Rust build as
/// candidate) stays green. No normalisers: the outputs must be identical.
#[test]
fn strangler_example_is_equal_in_both_configurations() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/strangler-c");
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("strangler-c");
    copy_dir(&src, &dir);
    let _ = std::fs::remove_dir_all(dir.join("tokenizer-shim/target"));
    for imp in ["c", "rust"] {
        let st = Command::new("make")
            .args(["-s", "all", &format!("IMPL_TOKENIZER={imp}")])
            .current_dir(&dir)
            .status()
            .expect("make, cc and cargo are required for the strangler e2e test");
        assert!(
            st.success(),
            "building strangler-c with IMPL_TOKENIZER={imp} failed"
        );
    }
    lock(&dir);
    let out = mcp(&dir, &["diff", "--config", "diff", "--json"]);
    let run: serde_json::Value = serde_json::from_slice(&out.stdout)
        .unwrap_or_else(|_| panic!("{}", String::from_utf8_lossy(&out.stderr)));
    assert_eq!(run["summary"]["equal"], 1, "{run}");
    assert_eq!(out.status.code(), Some(0));
}
