import { describe, it, expect, beforeEach } from "vitest";
import { mkdtempSync, writeFileSync, readFileSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Ledger } from "../src/ledger.js";
import { Budget, BudgetExceeded } from "../src/budget.js";
import { ScriptedGate, LedgerGate } from "../src/gates.js";
import { DEFAULT_CONFIG } from "../src/config.js";

let root: string;
beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), "fva-test-"));
});

describe("ledger", () => {
  it("persists state and resumes from it", () => {
    const l1 = new Ledger(root, "examples/x");
    l1.phase = "triage";
    const ob = l1.obligation("gate:verify");
    ob.status = "failed";
    ob.counterexample = "count = 5 after write";
    l1.save("test transition");

    // A fresh process (new object) sees the same state.
    const l2 = new Ledger(root, "examples/x");
    expect(l2.phase).toBe("triage");
    expect(l2.obligations["gate:verify"].status).toBe("failed");
    expect(l2.obligations["gate:verify"].counterexample).toBe("count = 5 after write");
    expect(existsSync(join(root, ".fva", "ledger", "state.json"))).toBe(true);
  });

  it("records approvals and defaults to no", () => {
    const l = new Ledger(root, ".");
    const req = l.requestApproval("apply_repair", "fix the off-by-one");
    expect(l.approvalDecision(req.id)).toBe("no"); // default NO
    l.decideApproval(req.id, "yes");
    expect(l.approvalDecision(req.id)).toBe("yes");
    // Decided twice is an error, not a silent overwrite.
    expect(() => l.decideApproval(req.id, "no")).toThrow(/already decided/);
  });
});

describe("budget", () => {
  it("stops when model calls are exhausted", () => {
    const l = new Ledger(root, ".");
    const budget = new Budget(l, { maxTimeSecs: 3600, maxModelCalls: 2 });
    budget.check();
    budget.recordModelCall();
    budget.check();
    budget.recordModelCall();
    expect(() => budget.check()).toThrow(BudgetExceeded);
    expect(l.spend.modelCalls).toBe(2);
  });

  it("reports spend for the status view", () => {
    const l = new Ledger(root, ".");
    const budget = new Budget(l, DEFAULT_CONFIG.budget);
    budget.recordModelCall();
    const s = budget.summary();
    expect(s.calls).toBe(1);
    expect(s.maxCalls).toBe(DEFAULT_CONFIG.budget.maxModelCalls);
  });
});

describe("gates", () => {
  it("a scripted gate decides as scripted; anything else defaults to no", async () => {
    const l = new Ledger(root, ".");
    const req = l.requestApproval("apply_repair", "x");
    const yes = new ScriptedGate({ [req.id]: "yes" });
    expect(await yes.decide(req)).toBe("yes");
    const no = new ScriptedGate({});
    expect(await no.decide(req)).toBe("no");
  });

  it("the ledger gate refuses an undecided approval", async () => {
    const l = new Ledger(root, ".");
    const req = l.requestApproval("apply_repair", "x");
    const gate = new LedgerGate(l);
    expect(await gate.decide(req)).toBe("no");
  });
});
