/**
 * Human-in-the-loop gates (design-spec.md section 6). Approval defaults to
 * NO: a gate with no recorded decision refuses. Three decision sources:
 *
 * - CliGate: prompt on the terminal (interactive runs).
 * - FileGate: write the request, stop; a later `fva approve` decides it
 *   (detached and resumed runs).
 * - ScriptedGate: tests decide programmatically (recorded decisions).
 *
 * Whatever the source, the decision is recorded in the ledger, so the
 * audit trail survives restarts.
 */
import { createInterface } from "node:readline/promises";
import { stdout } from "node:process";
import { Ledger } from "./ledger.js";

export type GateDecision = "yes" | "no";

export interface HumanGate {
  /** Returns the recorded decision; default NO. */
  decide(req: { id: string; action: string; detail: string }): Promise<GateDecision>;
}

export class LedgerGate implements HumanGate {
  constructor(private ledger: Ledger) {}
  async decide(req: { id: string; action: string; detail: string }): Promise<GateDecision> {
    // Re-read the ledger: a concurrent `fva approve` may have decided it.
    const existing = this.ledger.approvals.find((a) => a.id === req.id);
    if (existing?.decision) return existing.decision;
    return "no"; // default NO
  }
}

export class CliGate implements HumanGate {
  constructor(private ledger: Ledger) {}
  async decide(req: { id: string; action: string; detail: string }): Promise<GateDecision> {
    const rl = createInterface({ input: process.stdin, output: stdout });
    try {
      const answer = await rl.question(
        `Approval ${req.id} [${req.action}]: ${req.detail}\n Approve? (yes/no, default no): `,
      );
      const decision: GateDecision = answer.trim().toLowerCase() === "yes" ? "yes" : "no";
      this.ledger.decideApproval(req.id, decision);
      return decision;
    } finally {
      rl.close();
    }
  }
}

export class ScriptedGate implements HumanGate {
  constructor(private decisions: Record<string, GateDecision>) {}
  async decide(req: { id: string; action: string; detail: string }): Promise<GateDecision> {
    return this.decisions[req.id] ?? "no";
  }
}
