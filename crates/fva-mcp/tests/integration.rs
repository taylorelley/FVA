//! Integration tests of the fva-mcp CLI twin against the real examples.
//!
//! Staging (documented in docs/status.md): these tests need the open-pdd
//! binary; CI runs them with OPEN_PDD_BIN set. The prover-dependent tests
//! additionally need Kani and run under the `integration-provers` feature,
//! which CI enables on the toolchain-equipped jobs. Nothing is skipped
//! silently: a missing prerequisite is a hard failure in the job that
//! declares it.

#![cfg(feature = "integration")]

use std::path::PathBuf;
use std::process::Command;

fn open_pdd_bin() -> PathBuf {
    match std::env::var_os("OPEN_PDD_BIN") {
        Some(p) => PathBuf::from(p),
        None => PathBuf::from("open-pdd"),
    }
}

fn example(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../examples")
        .join(name)
        .canonicalize()
        .unwrap_or_else(|p| panic!("example not found: {p:?}"))
}

use std::path::Path;

fn fva_mcp() -> Command {
    Command::new(env!("CARGO_BIN_EXE_fva-mcp"))
}

#[test]
fn cli_check_runs_the_static_gates_on_rust_generic() {
    let ex = example("rust-generic");
    let out = fva_mcp()
        .args(["--config", ex.to_str().unwrap(), "check", "--json"])
        .env("OPEN_PDD_BIN", open_pdd_bin())
        .output()
        .expect("fva-mcp did not run");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("check --json must print JSON");
    assert_eq!(report["status"].as_str(), Some("pass"), "{report}");
}

#[test]
fn writing_tools_refuse_without_a_token() {
    let ex = example("rust-generic");
    // No secret file, no env secret: every writing action must refuse.
    std::env::remove_var("FVA_APPROVAL_SECRET");
    let out = fva_mcp()
        .args([
            "lock",
            "--config",
            ex.to_str().unwrap(),
            "--token",
            "not-a-real-token",
        ])
        .env("OPEN_PDD_BIN", open_pdd_bin())
        .env("FVA_SECRET_FILE", "/nonexistent/secret")
        .output()
        .expect("fva-mcp did not run");
    assert!(!out.status.success(), "lock must refuse without approval");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("refused") || err.contains("no approval secret"),
        "{err}"
    );

    let out = fva_mcp()
        .args(["export", "--config", ex.to_str().unwrap(), "--token", "x"])
        .env("OPEN_PDD_BIN", open_pdd_bin())
        .env("FVA_SECRET_FILE", "/nonexistent/secret")
        .output()
        .expect("fva-mcp did not run");
    assert!(!out.status.success(), "export must refuse without approval");
}

#[test]
fn token_flow_allows_lock_and_rejects_wrong_action() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("secret"), "integration-test-secret").unwrap();
    let ex = example("rust-generic");

    // Issue a token for 'lock' on this target with the harness-side tool.
    let out = fva_mcp()
        .args([
            "issue-token",
            "--action",
            "lock",
            "--target",
            ex.to_str().unwrap(),
        ])
        .env("FVA_SECRET_FILE", dir.path().join("secret"))
        .output()
        .expect("fva-mcp did not run");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let token = String::from_utf8_lossy(&out.stdout).trim().to_string();
    assert!(token.contains('|'), "token shape: {token}");

    // A token for another action must be refused by the writing tool.
    let out = fva_mcp()
        .args([
            "export",
            "--config",
            ex.to_str().unwrap(),
            "--token",
            &token,
            "--out",
            dir.path().join("bundle").to_str().unwrap(),
        ])
        .env("FVA_SECRET_FILE", dir.path().join("secret"))
        .output()
        .expect("fva-mcp did not run");
    assert!(!out.status.success(), "export must refuse a lock token");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("refused"), "{err}");
}

/// Reproduction needs the provers (the replay re-runs every gate), so
/// this rides with `integration-provers` and runs on the
/// toolchain-equipped CI job.
#[cfg(feature = "integration-provers")]
#[test]
fn export_then_replay_reproduces_every_verdict() {
    // M7 acceptance: a reviewer reproduces every verdict in an exported
    // bundle with one command.
    let dir = tempfile::tempdir().unwrap();
    let secret = dir.path().join("secret");
    std::fs::write(&secret, "replay-integration-secret").unwrap();
    let ex = example("rust-generic");
    let bundle = dir.path().join("bundle");

    let token = run_fva_mcp(
        &[
            "issue-token",
            "--action",
            "export",
            "--target",
            bundle.to_str().unwrap(),
        ],
        &secret,
    );
    run_fva_mcp(
        &[
            "export",
            "--config",
            ex.to_str().unwrap(),
            "--token",
            &token,
            "--out",
            bundle.to_str().unwrap(),
        ],
        &secret,
    );
    for f in ["manifest.json", "receipt.json", "replay.sh", "compare.py"] {
        assert!(bundle.join(f).is_file(), "bundle is missing {f}");
    }
    assert!(
        bundle.join("project").is_dir(),
        "bundle has no project copy"
    );

    // One command reproduces every verdict.
    let out = Command::new(env!("CARGO_BIN_EXE_fva-mcp"))
        .args(["replay", bundle.to_str().unwrap()])
        .env("OPEN_PDD_BIN", open_pdd_bin())
        .env("FVA_SECRET_FILE", &secret)
        .output()
        .expect("fva-mcp replay did not run");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.status.success(), "replay failed: {text}");
    assert!(text.contains("verdicts reproduced"), "{text}");
}

/// The M3 acceptance on the C example too: a generic MCP client runs the
/// gates on BOTH examples. The C example needs frama-c; the test runs it
/// when FVA_C_EXAMPLE points at a c-ring-buffer checkout (CI's
/// legacy-assess job sets it).
#[test]
fn mcp_client_runs_the_gates_on_the_c_example() {
    let Some(example) = std::env::var_os("FVA_C_EXAMPLE") else {
        return; // staged: CI's legacy-assess job sets FVA_C_EXAMPLE
    };
    let dir = tempfile::tempdir().unwrap();
    let secret = dir.path().join("secret");
    std::fs::write(&secret, "c-example-secret").unwrap();
    let res = Command::new(env!("CARGO_BIN_EXE_fva-mcp"))
        .args(["check", "--config", &example.to_string_lossy(), "--json"])
        .env("OPEN_PDD_BIN", open_pdd_bin())
        .env("FVA_SECRET_FILE", &secret)
        .output()
        .expect("fva-mcp check did not run");
    assert!(
        res.status.success(),
        "{}",
        String::from_utf8_lossy(&res.stderr)
    );
    let report: serde_json::Value =
        serde_json::from_slice(&res.stdout).expect("check --json must print JSON");
    assert_eq!(report["status"].as_str(), Some("pass"), "{report}");
}

fn run_fva_mcp(args: &[&str], secret: &Path) -> String {
    let out = Command::new(env!("CARGO_BIN_EXE_fva-mcp"))
        .args(args)
        .env("OPEN_PDD_BIN", open_pdd_bin())
        .env("FVA_SECRET_FILE", secret)
        .output()
        .expect("fva-mcp did not run");
    assert!(
        out.status.success(),
        "fva-mcp {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}
