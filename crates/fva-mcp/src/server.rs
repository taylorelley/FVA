//! The MCP server: one tool per policy-relevant action.
//!
//! Read-only tools: fva_check, fva_prove, fva_diff. Writing tools (fva_lock,
//! fva_apply_repair, fva_export_evidence, fva_diff_lock) require an approval token issued
//! by the harness; without a valid token they refuse (BUILD_BRIEF.md §3.7).

use crate::core::Core;
// The schemars crate rmcp itself uses, so the derive macros and rmcp agree
// on versions.
use rmcp::handler::server::wrapper::Parameters;
use rmcp::schemars;
use rmcp::{tool, tool_router, ErrorData, Json};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Clone)]
pub struct FvaMcpServer {
    core: Core,
}

impl FvaMcpServer {
    pub fn new(core: Core) -> Self {
        Self { core }
    }
}

#[derive(Deserialize, schemars::JsonSchema)]
pub struct CheckInput {
    /// Directory containing open-pdd.toml (or the crate root).
    pub config_dir: String,
    /// Gate names to run (empty = the static set).
    #[serde(default)]
    pub gates: Vec<String>,
    /// Run every gate (verify, test, mutate included).
    #[serde(default)]
    pub all: bool,
}

#[derive(Deserialize, schemars::JsonSchema)]
pub struct ProveInput {
    /// Directory containing open-pdd.toml (or the crate root).
    pub config_dir: String,
}

#[derive(Deserialize, schemars::JsonSchema)]
pub struct WriteInput {
    /// Directory containing open-pdd.toml (or the crate root).
    pub config_dir: String,
    /// Approval token issued by the harness (see Core::require_approval).
    pub approval_token: String,
}

#[derive(Deserialize, schemars::JsonSchema)]
pub struct RepairInput {
    /// Directory containing open-pdd.toml (or the crate root).
    pub config_dir: String,
    /// Approval token issued by the harness.
    pub approval_token: String,
    /// The unified diff to apply (proposal from the agent, never auto-applied).
    pub diff: String,
}

#[derive(Deserialize, schemars::JsonSchema)]
pub struct ExportInput {
    /// Directory containing open-pdd.toml (or the crate root).
    pub config_dir: String,
    /// Approval token issued by the harness.
    pub approval_token: String,
    /// Where to write the evidence bundle.
    pub out_dir: String,
}

#[derive(Deserialize, schemars::JsonSchema)]
pub struct DiffInput {
    /// Directory holding diff.json, the corpus and the locked normalisers.
    pub diff_dir: String,
    /// Run only this case (a replay); the run record is not rewritten.
    #[serde(default)]
    pub case: Option<String>,
}

#[derive(Deserialize, schemars::JsonSchema)]
pub struct DiffLockInput {
    /// Directory holding diff.json and the normalisers file.
    pub diff_dir: String,
    /// Approval token for action `lock-normalisers` on diff_dir.
    pub approval_token: String,
}

#[derive(Serialize, schemars::JsonSchema)]
pub struct DiffOutput {
    /// The diff run record: one schema result per case, the summary, the
    /// run id and (for full runs) the citation an open-pdd receipt uses.
    pub run: serde_json::Value,
}

#[derive(Deserialize, schemars::JsonSchema)]
pub struct ToolkitInput {
    /// The C/C++ project directory the toolkit analyses (its workspace).
    pub project_dir: String,
    /// Extra toolkit arguments: for prove, the source file then e.g.
    /// --engine esbmc --entry main --unwind 8; for coverage,
    /// --profile/--binary; for rust_import, the bundle path.
    #[serde(default)]
    pub args: Vec<String>,
}

#[derive(Serialize, schemars::JsonSchema)]
pub struct ToolkitOutput {
    /// Status, completeness, findings counted by rule (first 200 in the
    /// toolkit's findings schema), proof properties mapped to FVA results,
    /// and the citation for receipts.
    pub summary: serde_json::Value,
}

#[derive(Serialize, schemars::JsonSchema)]
pub struct CheckOutput {
    pub report: serde_json::Value,
}

#[derive(Serialize, schemars::JsonSchema)]
pub struct ProveOutput {
    /// The unified result as JSON (the generated type does not carry a
    /// schemars impl; the schema-golden tests validate this shape).
    pub result: serde_json::Value,
}

#[derive(Serialize, schemars::JsonSchema)]
pub struct MessageOutput {
    pub message: String,
}

#[tool_router(server_handler)]
impl FvaMcpServer {
    #[tool(
        name = "fva_check",
        description = "Run open-pdd gates on a crate and return the JSON report. Read-only."
    )]
    fn check(
        &self,
        Parameters(CheckInput {
            config_dir,
            gates,
            all,
        }): Parameters<CheckInput>,
    ) -> Result<Json<CheckOutput>, ErrorData> {
        let report = self
            .core
            .check(&PathBuf::from(config_dir), &gates, all)
            .map_err(|e| ErrorData::invalid_params(e, None))?;
        Ok(Json(CheckOutput { report }))
    }

    #[tool(
        name = "fva_prove",
        description = "Run the verify gate and return the unified prover result (verdict, prover identity, assumptions, coverage, log path). Read-only."
    )]
    fn prove(
        &self,
        Parameters(ProveInput { config_dir }): Parameters<ProveInput>,
    ) -> Result<Json<ProveOutput>, ErrorData> {
        let result = self
            .core
            .prove(&PathBuf::from(config_dir))
            .map_err(|e| ErrorData::invalid_params(e, None))?;
        let value = serde_json::to_value(&result)
            .map_err(|e| ErrorData::internal_error(e.to_string(), None))?;
        Ok(Json(ProveOutput { result: value }))
    }

    #[tool(
        name = "fva_diff",
        description = "Differential run: every corpus case against the legacy oracle and the candidate, compared after the locked normalisers. Returns one schema result per case (equal / diverged with minimal diff and replay command / oracle-failed). Evidence label: tested. Refuses when the normalisers changed since approval."
    )]
    fn diff(
        &self,
        Parameters(DiffInput { diff_dir, case }): Parameters<DiffInput>,
    ) -> Result<Json<DiffOutput>, ErrorData> {
        let run = crate::diff::run(&PathBuf::from(diff_dir), case.as_deref())
            .map_err(|e| ErrorData::invalid_params(e, None))?;
        Ok(Json(DiffOutput { run }))
    }

    #[tool(
        name = "fva_diff_lock",
        description = "Approve and lock the diff normalisers (each one is an assumption). Requires an approval token."
    )]
    fn diff_lock(
        &self,
        Parameters(DiffLockInput {
            diff_dir,
            approval_token,
        }): Parameters<DiffLockInput>,
    ) -> Result<Json<MessageOutput>, ErrorData> {
        let message = crate::diff::lock(&self.core, &PathBuf::from(diff_dir), &approval_token)
            .map_err(|e| ErrorData::invalid_params(e, None))?;
        Ok(Json(MessageOutput { message }))
    }

    #[tool(
        name = "fva_toolkit_scan",
        description = "safety-analysis-toolkit scan: Clang analysis and MISRA checks (partial mappings, reported as incomplete). Findings in the toolkit's schema. Read-only."
    )]
    fn toolkit_scan(
        &self,
        Parameters(ToolkitInput { project_dir, args }): Parameters<ToolkitInput>,
    ) -> Result<Json<ToolkitOutput>, ErrorData> {
        toolkit_call("scan", &project_dir, &args)
    }

    #[tool(
        name = "fva_toolkit_trace",
        description = "safety-analysis-toolkit trace: AST call graph and trace gaps (indirect calls, unresolved edges). Read-only."
    )]
    fn toolkit_trace(
        &self,
        Parameters(ToolkitInput { project_dir, args }): Parameters<ToolkitInput>,
    ) -> Result<Json<ToolkitOutput>, ErrorData> {
        toolkit_call("trace", &project_dir, &args)
    }

    #[tool(
        name = "fva_toolkit_prove",
        description = "safety-analysis-toolkit prove (ESBMC for C and C++, or Frama-C): each property mapped to an FVA result with the engine named by its recorded SHA-256. Read-only."
    )]
    fn toolkit_prove(
        &self,
        Parameters(ToolkitInput { project_dir, args }): Parameters<ToolkitInput>,
    ) -> Result<Json<ToolkitOutput>, ErrorData> {
        toolkit_call("prove", &project_dir, &args)
    }

    #[tool(
        name = "fva_toolkit_coverage",
        description = "safety-analysis-toolkit coverage import: existing LLVM coverage (MC/DC gaps as findings). Read-only."
    )]
    fn toolkit_coverage(
        &self,
        Parameters(ToolkitInput { project_dir, args }): Parameters<ToolkitInput>,
    ) -> Result<Json<ToolkitOutput>, ErrorData> {
        toolkit_call("coverage", &project_dir, &args)
    }

    #[tool(
        name = "fva_toolkit_rust_import",
        description = "safety-analysis-toolkit rust import: record a Rust evidence bundle as a toolkit run. Read-only."
    )]
    fn toolkit_rust_import(
        &self,
        Parameters(ToolkitInput { project_dir, args }): Parameters<ToolkitInput>,
    ) -> Result<Json<ToolkitOutput>, ErrorData> {
        toolkit_call("rust-import", &project_dir, &args)
    }

    #[tool(
        name = "fva_lock",
        description = "Write the open-pdd lock file (the approver's action after spec review). Requires an approval token."
    )]
    fn lock(
        &self,
        Parameters(WriteInput {
            config_dir,
            approval_token,
        }): Parameters<WriteInput>,
    ) -> Result<Json<MessageOutput>, ErrorData> {
        let message = self
            .core
            .lock(&PathBuf::from(config_dir), &approval_token)
            .map_err(|e| ErrorData::invalid_params(e, None))?;
        Ok(Json(MessageOutput { message }))
    }

    #[tool(
        name = "fva_apply_repair",
        description = "Apply an agent-proposed repair diff to the working tree (never committed, never auto-merged). Requires an approval token."
    )]
    fn apply_repair(
        &self,
        Parameters(RepairInput {
            config_dir,
            approval_token,
            diff,
        }): Parameters<RepairInput>,
    ) -> Result<Json<MessageOutput>, ErrorData> {
        let message = self
            .core
            .apply_repair(&PathBuf::from(config_dir), &approval_token, &diff)
            .map_err(|e| ErrorData::invalid_params(e, None))?;
        Ok(Json(MessageOutput { message }))
    }

    #[tool(
        name = "fva_export_evidence",
        description = "Write an evidence bundle (receipt with results, gate results, manifest). Requires an approval token (assurance-lead role)."
    )]
    fn export_evidence(
        &self,
        Parameters(ExportInput {
            config_dir,
            approval_token,
            out_dir,
        }): Parameters<ExportInput>,
    ) -> Result<Json<MessageOutput>, ErrorData> {
        let message = self
            .core
            .export_evidence(
                &PathBuf::from(config_dir),
                &approval_token,
                &PathBuf::from(out_dir),
            )
            .map_err(|e| ErrorData::invalid_params(e, None))?;
        Ok(Json(MessageOutput { message }))
    }
}

fn toolkit_call(
    op: &str,
    project_dir: &str,
    args: &[String],
) -> Result<Json<ToolkitOutput>, ErrorData> {
    let run = crate::toolkit::Toolkit::discover()
        .run(op, &PathBuf::from(project_dir), args)
        .map_err(|e| ErrorData::invalid_params(e, None))?;
    Ok(Json(ToolkitOutput {
        summary: crate::toolkit::summarise(op, &run, 200),
    }))
}
