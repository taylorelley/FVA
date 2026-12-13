/**
 * The ledger: the harness state machine's state lives here, never only in
 * memory (BUILD_BRIEF.md section 4: "state lives in open-pdd's files plus
 * an FVA ledger in git"). Killing the run and restarting resumes from it.
 *
 * Layout under <root>/.fva/ledger/:
 *   state.json   — the current state (phase, obligations, approvals, spend)
 *   history/     — one JSON snapshot per transition, committed to git
 *
 * Every transition is written atomically and committed with `git commit`
 * when the root is a git repo; without git the snapshots still persist
 * (history is best-effort, state.json is authoritative).
 */
import { execFileSync } from "node:child_process";
import {
  existsSync,
  mkdirSync,
  readFileSync,
  renameSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";

export type Phase = "specify" | "prove" | "triage" | "repair" | "done" | "blocked";

export type ObligationStatus =
  | "pending"
  | "proved"
  | "failed"
  | "unknown"
  | "blocked-change-request";

export interface Obligation {
  id: string;
  status: ObligationStatus;
  /** Verdict of the last prove run, when there was one. */
  lastVerdict?: string;
  /** Triage classification of the last failure. */
  triage?: string;
  /** Counterexample text from the last failure. */
  counterexample?: string;
  changeRequest?: string;
  /** Repair proposals awaiting a human decision. */
  pendingRepair?: RepairProposal;
}

export interface RepairProposal {
  id: string;
  obligation: string;
  /** Unified diff, applied only with human approval. */
  diff: string;
  rationale: string;
  proposedAt: string;
  /** Which model and endpoint proposed it (issue #9: assessors ask
   *  which model wrote each change). */
  proposedBy?: { model: string; endpoint: string };
}

/** One applied change: the audit record that outlives the proposal. */
export interface AppliedChange {
  repair: string;
  obligation: string;
  approval: string;
  proposedBy?: { model: string; endpoint: string };
  appliedAt: string;
}

export interface ApprovalRequest {
  id: string;
  action: string;
  detail: string;
  requestedAt: string;
  decidedAt?: string;
  decision?: "yes" | "no";
}

export interface LedgerState {
  version: 1;
  phase: Phase;
  configDir: string;
  obligations: Record<string, Obligation>;
  approvals: ApprovalRequest[];
  spend: { modelCalls: number; elapsedSecs: number };
  /** Applied changes, in order (optional: older ledgers lack it). */
  changes?: AppliedChange[];
  updatedAt: string;
}

export class Ledger {
  readonly dir: string;
  private state: LedgerState;

  constructor(root: string, configDir: string) {
    this.dir = join(root, ".fva", "ledger");
    const statePath = join(this.dir, "state.json");
    if (existsSync(statePath)) {
      this.state = JSON.parse(readFileSync(statePath, "utf-8"));
      if (this.state.version !== 1) {
        throw new Error(`unsupported ledger version: ${this.state.version}`);
      }
    } else {
      this.state = {
        version: 1,
        phase: "prove",
        configDir,
        obligations: {},
        approvals: [],
        spend: { modelCalls: 0, elapsedSecs: 0 },
        updatedAt: new Date().toISOString(),
      };
      mkdirSync(this.dir, { recursive: true });
    }
  }

  get phase(): Phase {
    return this.state.phase;
  }
  set phase(p: Phase) {
    this.state.phase = p;
  }
  get obligations(): Record<string, Obligation> {
    return this.state.obligations;
  }
  get approvals(): ApprovalRequest[] {
    return this.state.approvals;
  }
  get spend(): { modelCalls: number; elapsedSecs: number } {
    return this.state.spend;
  }
  get configDir(): string {
    return this.state.configDir;
  }

  obligation(id: string): Obligation {
    if (!this.state.obligations[id]) {
      this.state.obligations[id] = { id, status: "pending" };
    }
    return this.state.obligations[id];
  }

  requestApproval(action: string, detail: string): ApprovalRequest {
    const req: ApprovalRequest = {
      id: `APR-${String(this.state.approvals.length + 1).padStart(3, "0")}`,
      action,
      detail,
      requestedAt: new Date().toISOString(),
    };
    this.state.approvals.push(req);
    this.save("request approval " + req.id);
    return req;
  }

  decideApproval(id: string, decision: "yes" | "no"): ApprovalRequest {
    const req = this.state.approvals.find((a) => a.id === id);
    if (!req) throw new Error(`no such approval request: ${id}`);
    if (req.decidedAt) throw new Error(`approval ${id} was already decided`);
    req.decision = decision;
    req.decidedAt = new Date().toISOString();
    this.save(`decide ${id}: ${decision}`);
    return req;
  }

  /** The decision for an approval, defaulting to NO (non-negotiable 7). */
  approvalDecision(id: string): "yes" | "no" {
    const req = this.state.approvals.find((a) => a.id === id);
    return req?.decision ?? "no";
  }

  get changes(): AppliedChange[] {
    return this.state.changes ?? [];
  }

  recordChange(c: AppliedChange): void {
    this.state.changes = [...(this.state.changes ?? []), c];
    this.save(`change ${c.repair} applied (approval ${c.approval})`);
  }

  recordSpend(modelCalls: number, elapsedSecs: number): void {
    this.state.spend.modelCalls += modelCalls;
    this.state.spend.elapsedSecs += elapsedSecs;
    this.save(`record spend (+${modelCalls} calls, +${elapsedSecs}s)`);
  }

  save(message: string): void {
    this.state.updatedAt = new Date().toISOString();
    const statePath = join(this.dir, "state.json");
    const tmp = statePath + ".tmp";
    writeFileSync(tmp, JSON.stringify(this.state, null, 2) + "\n");
    renameSync(tmp, statePath); // atomic
    const histDir = join(this.dir, "history");
    mkdirSync(histDir, { recursive: true });
    writeFileSync(
      join(histDir, `${Date.now()}-${message.replace(/[^a-z0-9]+/gi, "-")}.json`),
      JSON.stringify(this.state, null, 2) + "\n",
    );
    this.gitCommit(message);
  }

  private gitCommit(message: string): void {
    try {
      // The ledger commits itself; the commit message names the transition.
      execFileSync("git", ["add", "-f", this.dir], { stdio: "ignore" });
      execFileSync("git", ["commit", "-m", `fva ledger: ${message}`], {
        stdio: "ignore",
      });
    } catch {
      // Not a git repo (or nothing staged): history files still exist.
    }
  }
}
