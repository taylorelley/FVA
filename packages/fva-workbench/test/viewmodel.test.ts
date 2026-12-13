import { describe, it, expect } from "vitest";
import {
  STATUS_META,
  rowStatus,
  boardColumns,
  reviewQueue,
  assumptionRegister,
  treemapLayout,
  type TrustMapRow,
  type Obligation,
  type Candidate,
  assuranceClaims,
  supplyChainRows,
} from "../src/viewmodel.js";

describe("verdict vocabulary", () => {
  it("every status has an icon AND a text label (never colour alone)", () => {
    for (const [status, meta] of Object.entries(STATUS_META)) {
      expect(meta.icon).toBeTruthy();
      expect(meta.label).toBeTruthy();
      expect(status).toBeTruthy();
    }
  });

  it("maps trust-map rows onto the vocabulary honestly", () => {
    const row = (status: string, level = "absence-of-runtime-errors"): TrustMapRow => ({
      module: "m", entryPoint: "e", level, status, coverage: "0%", assumptions: [], evidence: "",
    });
    expect(rowStatus(row("runtime-error-candidate"))).toBe("failed");
    expect(rowStatus(row("eva-timeout"))).toBe("unknown");
    expect(rowStatus(row("no-alarms"))).toBe("assumed");
    expect(rowStatus(row("x", "unverified"))).toBe("not-attempted");
  });
});

describe("obligation board", () => {
  it("sorts obligations into the design-spec columns", () => {
    const obligations: Record<string, Obligation> = {
      "gate:verify": { id: "gate:verify", status: "proved" },
      "gate:contract": { id: "gate:contract", status: "failed", triage: "code_defect" },
      "req:RB-002": { id: "req:RB-002", status: "unknown" },
      "req:RB-003": { id: "req:RB-003", status: "blocked-change-request", changeRequest: "CR-001-x" },
      "req:RB-004": { id: "req:RB-004", status: "pending" },
    };
    const cols = boardColumns(obligations);
    const byName = Object.fromEntries(cols.map((c) => [c.column, c.items.map((i) => i.id)]));
    expect(byName["proved"]).toContain("gate:verify");
    expect(byName["failed"]).toContain("gate:contract");
    expect(byName["unknown"]).toContain("req:RB-002");
    expect(byName["waiting for human"]).toContain("req:RB-003");
    expect(byName["in flight"]).toContain("req:RB-004");
  });
});

describe("review queue", () => {
  it("puts falsified and suspicious candidates first (impact order)", () => {
    const candidates: Candidate[] = [
      { id: "CAND-001", origin: "eva", statement: "a", evidence: "e", falsified: false },
      { id: "CAND-002", origin: "eva", statement: "b", evidence: "e", falsified: true },
      { id: "CAND-003", origin: "eva", statement: "c", evidence: "e", falsified: false, decision: "suspicious" },
    ];
    const q = reviewQueue(candidates);
    expect(q[0].id).toBe("CAND-003"); // suspicious: potential defect
    expect(q[1].id).toBe("CAND-002"); // falsified
    expect(q[2].id).toBe("CAND-001");
    expect(q[0].state).toBe("suspicious");
    expect(q[1].state).toBe("falsified");
  });
});

describe("assumption register", () => {
  it("pending is the honest default; accepted needs an approval", () => {
    const assumptions = [{ text: "TCB-01: input bounded", source: "trusted.md" }];
    const rows = assumptionRegister(assumptions, []);
    expect(rows[0].state).toBe("pending");
    const accepted = assumptionRegister(assumptions, [
      { id: "APR-001", action: "accept_assumption", detail: "TCB-01: input bounded", decision: "yes", decidedAt: "2026-12-10" },
    ]);
    expect(accepted[0].state).toBe("accepted");
    expect(accepted[0].acceptedAt).toBe("2026-12-10");
  });
});

describe("treemap layout", () => {
  it("produces labelled tiles within bounds", () => {
    const rows = [
      { row: { module: "a", entryPoint: "fa", level: "absence-of-runtime-errors", status: "no-alarms", coverage: "50%", assumptions: [], evidence: "" }, weight: 3 },
      { row: { module: "b", entryPoint: "fb", level: "unverified", status: "eva-failed", coverage: "0%", assumptions: [], evidence: "" }, weight: 1 },
    ];
    const tiles = treemapLayout(rows, 800, 400);
    expect(tiles).toHaveLength(2);
    for (const t of tiles) {
      expect(t.x).toBeGreaterThanOrEqual(0);
      expect(t.y).toBeGreaterThanOrEqual(0);
      expect(t.w).toBeGreaterThan(0);
      expect(t.h).toBeGreaterThan(0);
      // The label always carries the status in text.
      expect(t.label).toMatch(/Proved|Failed|Unknown|Timed out|Not attempted|Assumed/);
    }
  });
});

describe("divergences in the review queue (issue #2)", () => {
  it("untriaged divergences rank with falsified candidates and keep their replay command", () => {
    const q = reviewQueue([
      { id: "CAND-001", origin: "eva", statement: "x >= 0", evidence: "eva", falsified: false },
      { id: "DIV-002", origin: "diff", statement: "case tabs diverges", evidence: "@3", falsified: false, replay: "fva-mcp diff --config d --case tabs" },
    ]);
    expect(q[0].id).toBe("DIV-002");
    expect(q[0].state).toBe("divergence");
    expect(q[0].replay).toContain("--case tabs");
  });
});

describe("assurance and supply-chain views (issues #8, #9)", () => {
  it("claims default to undeveloped and stale ones come first", () => {
    const rows = assuranceClaims({
      nodes: [
        { id: "G0", type: "goal", text: "top" },
        { id: "G-A", type: "goal", text: "a", status: "developed", approvedBy: "R" },
        { id: "G-B", type: "goal", text: "b", status: "stale" },
        { id: "S-x", type: "strategy", text: "s" },
      ],
    });
    expect(rows.map((r) => r.id)).toEqual(["G-B", "G-A", "G0"]);
    expect(rows.find((r) => r.id === "G0")!.label).toBe("draft: not approved");
    expect(rows.find((r) => r.id === "G-A")!.label).toBe("approved by R");
  });

  it("supply-chain rows: blocking first, unreviewed exceptions never accepted, tools not run are visible", () => {
    const v = supplyChainRows({
      tools: [{ tool: "cargo-vet", ran: false, detail: "not installed" }],
      findings: [
        { tool: "cargo-deny", id: "duplicate:x", severity: "warning", message: "dup" },
        { tool: "cargo-deny", id: "rejected:y", severity: "error", message: "lic", exception: { reason: "r", reviewed_by: null } },
        { tool: "cargo-audit", id: "RUSTSEC-1", severity: "unmaintained", message: "m" },
      ],
    });
    expect(v.rows.map((r) => r.state)).toEqual(["blocking", "awaiting review", "warning"]);
    expect(v.tools[0].state).toBe("NOT RUN: not installed");
  });
});
