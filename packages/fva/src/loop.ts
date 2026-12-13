/**
 * The prove loop: an explicit state machine whose state lives in the
 * ledger (BUILD_BRIEF.md section 4). specify → prove → triage → repair,
 * with human gates, budgets and change requests. The loop never commits:
 * repairs land in the working tree only after an explicit approval, and a
 * proof that cannot close raises a change request instead of weakening
 * anything (non-negotiable 2).
 */
import { execFileSync } from "node:child_process";
import { existsSync, readFileSync, writeFileSync, mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Budget, BudgetExceeded } from "./budget.js";
import { raiseChangeRequest } from "./changeRequests.js";
import { HarnessConfig } from "./config.js";
import { HumanGate } from "./gates.js";
import { Ledger, Obligation, RepairProposal } from "./ledger.js";
import { HarnessModel } from "./model.js";
import { proposeRepair } from "./repair.js";
import { triage } from "./triage.js";

/** A HarnessModel may carry the identity of whoever produced its output
 *  (setupModel: the configured endpoint; the faux stub: flagged via
 *  `faux`). The repair audit trail must name the producing instance. */
export interface IdentifiedModel {
  identity?: { model: string; endpoint: string };
}

/** Identity to record for a repair proposal: the producing model's own
 *  identity when it carries one, an explicit stub identity for scripted
 *  (faux) responses, otherwise the configured model/endpoint. */
export function repairIdentity(
  model: HarnessModel & IdentifiedModel,
  configured: { model: string; endpoint: string },
): { model: string; endpoint: string } {
  if (model.identity) return model.identity;
  if (model.faux) return { model: "faux-stub", endpoint: "recorded stub (no endpoint)" };
  return configured;
}

/** Marker persisted on a pending repair while its patch is being applied
 *  (written before the patch lands, cleared once the applied-change
 *  record is durable). Its presence after a crash means the application
 *  outcome is unknown until reconciled. */
export interface ApplyingMarker {
  approval: string;
  startedAt: string;
}

type RepairWithApplying = RepairProposal & { applying?: ApplyingMarker };

/** Reconcile repairs whose application was interrupted (crash between
 *  applying the patch and persisting the applied-change record). For
 *  each in-progress marker: when the linked approval was granted AND
 *  `isApplied` confirms the patch landed (gate/check state), reconstruct
 *  the approval-linked completion record; otherwise discard the marker
 *  without a completed record (refused/failed applications never create
 *  one). Returns the repair ids confirmed applied. Runs before any
 *  obligation is marked proved in proveProject. */
export function reconcileInterruptedRepairs(ledger: Ledger, isApplied: (ob: Obligation) => boolean): string[] {
  const done: string[] = [];
  for (const ob of Object.values(ledger.obligations)) {
    const pending = ob.pendingRepair as RepairWithApplying | undefined;
    if (!pending?.applying) continue;
    const approval = ledger.approvals.find((a) => a.id === pending.applying!.approval);
    const applied = approval?.decision === "yes" && approval.decidedAt !== undefined && isApplied(ob);
    if (applied) {
      if (!ledger.changes.some((c) => c.repair === pending.id)) {
        ledger.recordChange({
          repair: pending.id,
          obligation: ob.id,
          approval: pending.applying.approval,
          proposedBy: pending.proposedBy,
          appliedAt: new Date().toISOString(),
        });
      }
      done.push(pending.id);
      ob.pendingRepair = undefined;
    } else {
      delete pending.applying;
    }
    ledger.save(`reconcile interrupted application ${pending.id}: ${applied ? "applied" : "not applied"}`);
  }
  return done;
}

export interface ProveOptions {
  /** Project root: holds .fva/ (ledger, secret) and docs/change-requests. */
  root: string;
  /** Directory with open-pdd.toml (the crate being verified). */
  configDir: string;
  config: HarnessConfig;
  model: HarnessModel;
  gate: HumanGate;
  /** Repair→reprove rounds per obligation (budget also caps it). */
  maxRepairRounds?: number;
}

export interface ProveResult {
  phase: string;
  obligations: Record<string, Obligation>;
  budgets: ReturnType<Budget["summary"]>;
  appliedRepairs: string[];
  changeRequests: string[];
  stopped?: string;
}

interface CheckReport {
  status: string;
  gates: Array<{
    gate: string;
    status: string;
    summary?: string;
    findings?: Array<{ severity?: string; location?: string; message?: string }>;
  }>;
}

export async function proveProject(opts: ProveOptions): Promise<ProveResult> {
  const ledger = new Ledger(opts.root, opts.configDir);
  const budget = new Budget(ledger, opts.config.budget);
  const appliedRepairs: string[] = [];
  const changeRequests: string[] = [];
  // The model is wrapped so every call is budget-checked and recorded.
  const model: HarnessModel & IdentifiedModel = {
    async ask(system, user) {
      budget.check();
      budget.recordModelCall();
      return opts.model.ask(system, user);
    },
    faux: opts.model.faux,
    identity: (opts.model as HarnessModel & IdentifiedModel).identity,
  };
  const maxRounds = opts.maxRepairRounds ?? 3;

  // Reconcile any interrupted application BEFORE the first check can mark
  // an obligation proved: an applied-but-unrecorded repair gets its
  // approval-linked audit record reconstructed here.
  let checkReport: CheckReport | undefined;
  const reconciled = reconcileInterruptedRepairs(ledger, (ob) => {
    checkReport ??= runCheck(opts);
    const gate = ob.id.startsWith("gate:") ? ob.id.slice("gate:".length) : ob.id;
    return checkReport.gates.some((g) => g.gate === gate && g.status === "pass");
  });
  appliedRepairs.push(...reconciled);

  let report = checkReport ?? runCheck(opts);
  syncObligations(ledger, report);

  for (const ob of Object.values(ledger.obligations)) {
    if (ob.status !== "failed") continue;
    let rounds = 0;
    while (ob.status === "failed" && rounds < maxRounds) {
      budget.check();
      // --- triage ---
      ledger.phase = "triage";
      const t = await triage(model, {
        obligation: ob.id,
        findings: findingsOf(report, ob.id),
        counterexample: ob.counterexample,
      });
      ob.triage = t.label;
      ob.lastVerdict = "failed";
      ledger.save(`triage ${ob.id}: ${t.label}`);

      // --- a spec change is never the answer ---
      if (t.label === "spec_too_strong") {
        raiseForChangeRequest(opts, ledger, ob, t.reasoning,
          "The triage classified the failure as a spec that cannot be satisfied. Locked specs are never weakened to get a pass.");
        changeRequests.push(ob.changeRequest!);
        continue;
      }
      if (t.label === "prover_limit") {
        ob.status = "unknown";
        ledger.save(`obligation ${ob.id}: prover limit, marked unknown`);
        continue;
      }

      // --- repair (code_defect or missing_assumption) ---
      rounds += 1;
      ledger.phase = "repair";
      const source = sourceContext(opts.configDir);
      const draft = await proposeRepair(model, {
        obligation: ob.id,
        classification: t.label,
        counterexample: ob.counterexample,
        source,
      });
      if (draft === "change_request_required") {
        raiseForChangeRequest(opts, ledger, ob, t.reasoning,
          "The repair step could not produce a usable implementation diff (or asked for a spec change).");
        changeRequests.push(ob.changeRequest!);
        continue;
      }
      ob.pendingRepair = {
        id: `REP-${ob.id}-${rounds}`,
        obligation: ob.id,
        diff: draft.diff,
        rationale: draft.rationale,
        proposedAt: new Date().toISOString(),
        proposedBy: repairIdentity(opts.model, { model: opts.config.model.model, endpoint: opts.config.model.baseUrl }),
      };
      ledger.save(`repair proposed for ${ob.id}`);

      // --- human gate: approval defaults to No ---
      const approval = ledger.requestApproval(
        "apply_repair",
        `Apply repair ${ob.pendingRepair.id} to ${ob.id}: ${draft.rationale.slice(0, 400)}`,
      );
      const decision = await opts.gate.decide(approval);
      // The harness owns the audit trail: record the gate's decision in
      // the ledger whatever the decision source was (a gate that already
      // recorded it is fine — deciding twice is an error we ignore).
      try {
        if (!approval.decidedAt) ledger.decideApproval(approval.id, decision);
      } catch {
        /* already decided */
      }
      if (decision !== "yes") {
        ledger.save(`repair for ${ob.id} refused (approval defaults to no)`);
        ob.status = "failed"; // stays failed; nothing was applied
        break;
      }

      // --- apply through the tool layer, with an issued approval token ---
      // Persist the in-progress marker BEFORE the patch lands, so a crash
      // between applying and recording is reconciled on restart instead
      // of losing the audit record.
      ob.pendingRepair = {
        ...ob.pendingRepair,
        applying: { approval: approval.id, startedAt: new Date().toISOString() },
      } as RepairWithApplying;
      ledger.save(`applying repair ${ob.pendingRepair.id} (in progress)`);
      applyRepairWithToken(opts, ledger, ob.pendingRepair);
      ledger.recordChange({
        repair: ob.pendingRepair.id,
        obligation: ob.id,
        approval: approval.id,
        proposedBy: ob.pendingRepair.proposedBy,
        appliedAt: new Date().toISOString(),
      });
      appliedRepairs.push(ob.pendingRepair.id);
      ob.pendingRepair = undefined;
      ledger.save(`repair ${appliedRepairs[appliedRepairs.length - 1]} applied and recorded`);

      // --- reprove ---
      report = runCheck(opts);
      syncObligations(ledger, report);
      const again = ledger.obligations[ob.id];
      if (again && again.status === "proved") {
        ledger.phase = "prove";
        ledger.save(`obligation ${ob.id} proved after repair`);
      }
      // If still failed, the while loop continues (budget caps rounds).
    }
  }

  // --- final phase ---
  const statuses = Object.values(ledger.obligations).map((o) => o.status);
  ledger.phase = statuses.some((s) => s === "blocked-change-request" || s === "unknown")
    ? "blocked"
    : statuses.every((s) => s === "proved" || s === "pending")
      ? "done"
      : "prove";
  ledger.save(`run finished in phase ${ledger.phase}`);

  return {
    phase: ledger.phase,
    obligations: ledger.obligations,
    budgets: budget.summary(),
    appliedRepairs,
    changeRequests,
  };
}

function raiseForChangeRequest(
  opts: ProveOptions,
  ledger: Ledger,
  ob: Obligation,
  tried: string,
  what: string,
): void {
  const cr = raiseChangeRequest(opts.root, {
    obligation: ob.id,
    what,
    why: `Proof of ${ob.id} cannot close without changing a locked artefact. Counterexample/findings: ${(ob.counterexample ?? findingsSummary(ledger, ob.id)).slice(0, 800)}`,
    tried,
    suggestion: "Review the requirement and the locked spec; the obligation stays unknown until then.",
  });
  ob.status = "blocked-change-request";
  ob.changeRequest = cr.id;
  ledger.save(`change request ${cr.id} for ${ob.id}`);
}

function findingsSummary(ledger: Ledger, id: string): string {
  return ledger.obligations[id]?.counterexample ?? "";
}

/** Run the gates through the fva-mcp CLI twin (read-only). */
function runCheck(opts: ProveOptions): CheckReport {
  const out = execFileSync(
    opts.config.fvaMcp,
    ["check", "--config", opts.configDir, "--all", "--json"],
    { encoding: "utf-8", env: fvaEnv(opts) },
  );
  return JSON.parse(out) as CheckReport;
}

function fvaEnv(opts: ProveOptions): NodeJS.ProcessEnv {
  const env = { ...process.env };
  // The harness issues approval tokens with the project secret; fva-mcp
  // verifies them. The secret is created by `fva init`.
  const secret = join(opts.root, ".fva", "secret");
  if (existsSync(secret)) env.FVA_SECRET_FILE = secret;
  return env;
}

function applyRepairWithToken(opts: ProveOptions, ledger: Ledger, repair: NonNullable<Obligation["pendingRepair"]>): void {
  const token = execFileSync(
    opts.config.fvaMcp,
    ["issue-token", "--action", "repair", "--target", opts.configDir],
    { encoding: "utf-8", env: fvaEnv(opts) },
  ).trim();
  const dir = mkdtempSync(join(tmpdir(), "fva-repair-"));
  const diffPath = join(dir, "repair.diff");
  writeFileSync(diffPath, repair.diff);
  execFileSync(
    opts.config.fvaMcp,
    ["repair", "--config", opts.configDir, "--token", token, "--diff", diffPath],
    { encoding: "utf-8", env: fvaEnv(opts) },
  );
}

/** Map gate results to obligations (keyed by gate; findings carry detail). */
function syncObligations(ledger: Ledger, report: CheckReport): void {
  for (const g of report.gates) {
    if (g.status === "pass") {
      const ob = ledger.obligation(`gate:${g.gate}`);
      if (ob.status === "failed" || ob.status === "pending") ob.status = "proved";
      ob.lastVerdict = "proved";
      ob.counterexample = undefined;
      continue;
    }
    const ob = ledger.obligation(`gate:${g.gate}`);
    ob.status = "failed";
    ob.lastVerdict = "failed";
    ob.counterexample = (g.findings ?? [])
      .map((f) => `${f.location ?? ""} ${f.message ?? ""}`.trim())
      .filter(Boolean)
      .join("\n");
  }
}

function findingsOf(report: CheckReport, obligation: string): string {
  const g = report.gates.find((x) => `gate:${x.gate}` === obligation);
  return (g?.findings ?? []).map((f) => f.message ?? "").join("; ") || g?.summary || "";
}

/** Source context for the repair step: the crate's core files. */
function sourceContext(configDir: string): string {
  // Read open-pdd.toml's [sources] core list; fall back to src files.
  const tomlPath = join(configDir, "open-pdd.toml");
  let coreFiles: string[] = [];
  if (existsSync(tomlPath)) {
    const toml = readFileSync(tomlPath, "utf-8");
    const m = toml.match(/core\s*=\s*\[([^\]]*)\]/);
    if (m) {
      coreFiles = m[1]
        .split(",")
        .map((s) => s.trim().replace(/^"|"$/g, ""))
        .filter(Boolean);
    }
  }
  if (coreFiles.length === 0) return "(core files not listed in open-pdd.toml)";
  return coreFiles
    .map((f) => {
      const p = join(configDir, f);
      return existsSync(p) ? `--- ${f} ---\n${readFileSync(p, "utf-8")}` : `--- ${f} --- (missing)`;
    })
    .join("\n");
}

export { BudgetExceeded };
