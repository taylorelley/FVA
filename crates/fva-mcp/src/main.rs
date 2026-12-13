//! `fva-mcp` — the FVA tool layer: one MCP server with a CLI twin.
//!
//! `fva-mcp serve` runs the MCP server on stdio. Every other command is
//! the CLI twin of one server tool, with the same policies (read-only by
//! default; writing actions need an approval token from the harness).
//! Human-readable output by default, `--json` everywhere.

mod core;
mod diff;
mod evidence;
mod server;
mod toolkit;

use core::Core;
use std::path::PathBuf;
use std::process::ExitCode;

const USAGE: &str = "\
fva-mcp: the FVA tool layer (MCP server + CLI twin)

Usage:
  fva-mcp serve
  fva-mcp check [--config <dir>] [--gate <name>]... [--all] [--json]
  fva-mcp prove [--config <dir>] [--json]
  fva-mcp lock --config <dir> --token <approval-token>
  fva-mcp repair --config <dir> --token <approval-token> --diff <path>
  fva-mcp export --config <dir> --token <approval-token> --out <dir>
  fva-mcp replay <bundle-dir-or-tar.gz>
  fva-mcp diff --config <diff-dir> [--case <id>] [--json]
  fva-mcp diff-lock --config <diff-dir> --token <approval-token>
  fva-mcp toolkit <scan|trace|doctor|prove|coverage|rust-import> --config <project>
                  [-- <toolkit args>...] [--json]
  fva-mcp issue-token --action <name> --target <target> [--digest <sha256> | --digest-of <file>]
  fva-mcp --version | --help

Writing actions (lock, repair, export, diff-lock) refuse without a valid approval
token issued by the harness (HMAC, per action+target, 10-minute lifetime).
diff-lock tokens must additionally be minted bound to the reviewed
normalisers digest (--digest, or --digest-of the normalisers file).
safety-analysis-toolkit's `safety` CLI via FVA_TOOLKIT_BIN or PATH.
open-pdd is found via OPEN_PDD_BIN or PATH; the approval secret via
FVA_SECRET_FILE or .fva/secret (FVA_APPROVAL_SECRET overrides).";

struct Args {
    command: String,
    positional: Option<String>,
    config: PathBuf,
    gates: Vec<String>,
    all: bool,
    json: bool,
    token: Option<String>,
    action: Option<String>,
    target: Option<String>,
    diff: Option<PathBuf>,
    out: Option<PathBuf>,
    case: Option<String>,
    digest: Option<String>,
    passthrough: Vec<String>,
}

fn parse() -> Result<Args, String> {
    let mut it = std::env::args().skip(1);
    let mut a = Args {
        command: String::new(),
        positional: None,
        config: PathBuf::from("."),
        gates: Vec::new(),
        all: false,
        json: false,
        token: None,
        action: None,
        target: None,
        diff: None,
        out: None,
        case: None,
        digest: None,
        passthrough: Vec::new(),
    };
    let value = |it: &mut dyn Iterator<Item = String>, flag: &str| {
        it.next().ok_or_else(|| format!("{flag} needs a value"))
    };
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                println!("{USAGE}");
                return Err(String::new());
            }
            "-V" | "--version" => {
                println!(
                    "fva-mcp {} (toolchain {})",
                    env!("CARGO_PKG_VERSION"),
                    core::toolchain_revision()
                );
                return Err(String::new());
            }
            "--config" | "-c" => a.config = PathBuf::from(value(&mut it, "--config")?),
            "--gate" => a.gates.push(value(&mut it, "--gate")?),
            "--all" => a.all = true,
            "--json" => a.json = true,
            "--token" => a.token = Some(value(&mut it, "--token")?),
            "--action" => a.action = Some(value(&mut it, "--action")?),
            "--target" => a.target = Some(value(&mut it, "--target")?),
            "--diff" => a.diff = Some(PathBuf::from(value(&mut it, "--diff")?)),
            "--out" => a.out = Some(PathBuf::from(value(&mut it, "--out")?)),
            "--case" => a.case = Some(value(&mut it, "--case")?),
            "--digest" => a.digest = Some(value(&mut it, "--digest")?),
            "--digest-of" => {
                let path = value(&mut it, "--digest-of")?;
                let bytes = std::fs::read(&path)
                    .map_err(|e| format!("cannot read {path} for --digest-of: {e}"))?;
                a.digest = Some(core::sha256_hex(&bytes));
            }
            // Everything after `--` goes to the toolkit unchanged.
            "--" if a.command == "toolkit" => {
                a.passthrough.extend(it.by_ref());
            }
            s if s.starts_with('-') => return Err(format!("unknown option {s}")),
            s if a.command.is_empty() => a.command = s.to_string(),
            s if a.positional.is_none() && (a.command == "replay" || a.command == "toolkit") => {
                a.positional = Some(s.to_string())
            }
            s => return Err(format!("unexpected argument {s}")),
        }
    }
    if a.command.is_empty() {
        return Err("no command given".into());
    }
    Ok(a)
}

fn main() -> ExitCode {
    let args = match parse() {
        Ok(a) => a,
        Err(e) => {
            if !e.is_empty() {
                eprintln!("fva-mcp: {e}\n\n{USAGE}");
            }
            return ExitCode::from(2);
        }
    };
    let core = match Core::discover(None) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("fva-mcp: {e}");
            return ExitCode::from(2);
        }
    };
    match run(&core, &args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("fva-mcp: {e}");
            ExitCode::from(1)
        }
    }
}

fn run(core: &Core, a: &Args) -> Result<(), String> {
    match a.command.as_str() {
        "serve" => {
            let rt = tokio::runtime::Runtime::new().map_err(|e| format!("runtime: {e}"))?;
            rt.block_on(serve(core))?;
            Ok(())
        }
        "check" => {
            let report = core.check(&a.config, &a.gates, a.all)?;
            if a.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).unwrap_or_default()
                );
            } else {
                print_text_check(&report);
            }
            Ok(())
        }
        "prove" => {
            let result = core.prove(&a.config)?;
            if a.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&result).unwrap_or_default()
                );
            } else {
                println!(
                    "{} — {} {} ({}), log: {}",
                    verdict_word(&result),
                    result.prover.name,
                    result.prover.version,
                    result.coverage.summary,
                    result.log_path
                );
                if let Some(cx) = &result.counterexample {
                    println!("counterexample: {}", cx.input);
                }
            }
            Ok(())
        }
        "lock" => {
            let token = a
                .token
                .as_deref()
                .ok_or("lock needs --token (approval from the harness)")?;
            let msg = core.lock(&a.config, token)?;
            println!("{msg}");
            Ok(())
        }
        "repair" => {
            let token = a
                .token
                .as_deref()
                .ok_or("repair needs --token (approval from the harness)")?;
            let diff_path = a
                .diff
                .as_ref()
                .ok_or("repair needs --diff <path to a unified diff>")?;
            let diff = std::fs::read_to_string(diff_path)
                .map_err(|e| format!("cannot read {diff_path:?}: {e}"))?;
            let msg = core.apply_repair(&a.config, token, &diff)?;
            println!("{msg}");
            Ok(())
        }
        "export" => {
            let token = a
                .token
                .as_deref()
                .ok_or("export needs --token (assurance-lead approval)")?;
            let out = a.out.as_ref().ok_or("export needs --out <directory>")?;
            let msg = core.export_evidence(&a.config, token, out)?;
            println!("{msg}");
            Ok(())
        }
        "replay" => {
            let bundle = a
                .positional
                .clone()
                .ok_or("replay needs the bundle path: fva-mcp replay <bundle>")?;
            let code = core.replay_bundle(std::path::Path::new(&bundle))?;
            std::process::exit(code);
        }
        "diff" => {
            let record = diff::run(&a.config, a.case.as_deref())?;
            if a.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&record).unwrap_or_default()
                );
            } else {
                print_text_diff(&record);
            }
            let s = &record["summary"];
            if s["diverged"].as_u64() == Some(0) && s["oracle_failed"].as_u64() == Some(0) {
                Ok(())
            } else {
                std::process::exit(1);
            }
        }
        "diff-lock" => {
            let token = a
                .token
                .as_deref()
                .ok_or("diff-lock needs --token (approval of the normalisers)")?;
            println!("{}", diff::lock(core, &a.config, token)?);
            Ok(())
        }
        "toolkit" => {
            let op = a.positional.as_deref().ok_or(
                "toolkit needs an operation: scan, trace, doctor, prove, coverage, rust-import",
            )?;
            let run = toolkit::Toolkit::discover().run(op, &a.config, &a.passthrough)?;
            let s = toolkit::summarise(op, &run, if a.json { 200 } else { 0 });
            if a.json {
                println!("{}", serde_json::to_string_pretty(&s).unwrap_or_default());
            } else {
                println!(
                    "toolkit {op}: {} (complete: {}), {} finding(s); cite as {}",
                    s["status"].as_str().unwrap_or("?"),
                    s["complete"],
                    s["findings_total"],
                    s["citation"].as_str().unwrap_or("?")
                );
                for c in s["finding_counts"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .take(10)
                {
                    println!(
                        "  {:>5}  {}",
                        c["count"],
                        c["rule_id"].as_str().unwrap_or("?")
                    );
                }
                for r in s["results"].as_array().into_iter().flatten() {
                    println!(
                        "  {}: {}",
                        r["verdict"].as_str().unwrap_or("?"),
                        r["coverage"]["summary"].as_str().unwrap_or("")
                    );
                }
            }
            Ok(())
        }
        "issue-token" => {
            let action = a.action.as_deref().ok_or("issue-token needs --action")?;
            let target = a.target.as_deref().ok_or("issue-token needs --target")?;
            match &a.digest {
                Some(digest) => println!("{}", core.issue_token_bound(action, target, digest)?),
                None => println!("{}", core.issue_token(action, target)?),
            }
            Ok(())
        }
        c => Err(format!("unknown command {c}")),
    }
}

async fn serve(core: &Core) -> Result<(), String> {
    use rmcp::ServiceExt;
    let server = server::FvaMcpServer::new(core.clone());
    let service = server
        .serve(rmcp::transport::stdio())
        .await
        .map_err(|e| format!("MCP serve failed: {e}"))?;
    service
        .waiting()
        .await
        .map_err(|e| format!("MCP server error: {e}"))?;
    Ok(())
}

fn verdict_word(r: &fva_schema::FvaProverResult) -> &'static str {
    match r.verdict {
        fva_schema::Verdict::Proved => "proved",
        fva_schema::Verdict::Failed => "failed",
        fva_schema::Verdict::Unknown => "unknown",
        fva_schema::Verdict::Timeout => "timeout",
    }
}

fn print_text_diff(record: &serde_json::Value) {
    print!("{}", render_text_diff(record));
}

fn render_text_diff(record: &serde_json::Value) -> String {
    let s = &record["summary"];
    let mut out = format!(
        "fva diff {}: {} equal, {} diverged, {} oracle-failed (evidence label: tested)\n",
        record["run_id"].as_str().unwrap_or("(single case)"),
        s["equal"],
        s["diverged"],
        s["oracle_failed"]
    );
    for c in record["cases"].as_array().into_iter().flatten() {
        let d = &c["result"]["differential"];
        let outcome = d["outcome"].as_str().unwrap_or("?");
        out += &format!(
            "  {:<14} {:<10} {}\n",
            outcome,
            c["case_id"].as_str().unwrap_or("?"),
            c["requirement"].as_str().unwrap_or("")
        );
        // The oracle-failure reason from coverage.summary, independent of
        // whether a counterexample trace exists.
        if outcome == "oracle-failed" {
            if let Some(summary) = c["result"]["coverage"]["summary"].as_str() {
                if !summary.is_empty() {
                    out += &format!("      {summary}\n");
                }
            }
        }
        if let Some(trace) = c["result"]["counterexample"]["trace"].as_str() {
            for l in trace.lines() {
                out += &format!("      {l}\n");
            }
        }
        // The replay command for every non-equal outcome, trace or not.
        if outcome != "equal" {
            if let Some(replay) = d["replay"].as_str() {
                if !replay.is_empty() {
                    out += &format!("      replay: {replay}\n");
                }
            }
        }
    }
    if let Some(cite) = record["citation"].as_str() {
        out += &format!("cite as: {cite}\n");
    }
    out
}

fn print_text_check(report: &serde_json::Value) {
    let status = report["status"].as_str().unwrap_or("?");
    println!("open-pdd check: {}", status);
    if let Some(gates) = report["gates"].as_array() {
        for g in gates {
            println!(
                "  {:<6} {:<14} {}",
                g["gate"].as_str().unwrap_or("?"),
                g["status"].as_str().unwrap_or("?"),
                g["summary"].as_str().unwrap_or("")
            );
            if let Some(findings) = g["findings"].as_array() {
                for f in findings {
                    println!(
                        "    {} [{}] {}",
                        f["severity"].as_str().unwrap_or("?"),
                        f["location"].as_str().unwrap_or(""),
                        f["message"].as_str().unwrap_or("")
                    );
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn case(outcome: &str, summary: &str, trace: Option<&str>) -> serde_json::Value {
        let mut result = serde_json::json!({
            "coverage": {"summary": summary},
            "differential": {
                "outcome": outcome,
                "replay": format!("fva-mcp diff --config diff --case {outcome}-case")
            }
        });
        if let Some(t) = trace {
            result["counterexample"] = serde_json::json!({"input": "x", "trace": t});
        }
        serde_json::json!({"case_id": format!("{outcome}-case"), "result": result})
    }

    #[test]
    fn text_mode_shows_oracle_reason_and_replay_without_a_trace() {
        let record = serde_json::json!({
            "run_id": "DIFF-1",
            "summary": {"equal": 1, "diverged": 1, "oracle_failed": 1},
            "cases": [
                case("oracle-failed", "oracle produced no reference for case X: legacy did not start: no such file", None),
                case("diverged", "diverged: case Y", None),
                case("equal", "equal: case Z", None),
            ]
        });
        let text = render_text_diff(&record);
        // Oracle-failed: the reason from coverage.summary is shown.
        assert!(
            text.contains("legacy did not start: no such file"),
            "{text}"
        );
        // Replay command for every non-equal outcome, trace or not.
        assert!(
            text.contains("replay: fva-mcp diff --config diff --case oracle-failed-case"),
            "{text}"
        );
        assert!(
            text.contains("replay: fva-mcp diff --config diff --case diverged-case"),
            "{text}"
        );
        // Equal cases carry no replay line.
        assert!(!text.contains("--case equal-case"), "{text}");
    }
}
