import { describe, it, expect } from "vitest";
import { gutterFor, hoverFor, triageEntries, type LedgerObligation } from "../src/viewmodel.js";

describe("gutter vocabulary", () => {
  it("every status has an icon AND a text label (§8: never colour alone)", () => {
    for (const s of ["proved", "failed", "unknown", "blocked-change-request", "pending"]) {
      const g = gutterFor(s);
      expect(g.icon).toBeTruthy();
      expect(g.label).toBeTruthy();
    }
    // Unknown statuses degrade to "Not attempted", never to a verdict.
    expect(gutterFor("something-else").label).toBe("Not attempted");
  });
});

describe("hover", () => {
  it("shows the ledger's status, never more", () => {
    const obligations: Record<string, LedgerObligation> = {
      "req:RB-001": { id: "req:RB-001", status: "proved" },
      "req:RB-002": { id: "req:RB-002", status: "failed", triage: "code_defect", counterexample: "count = 5" },
    };
    const proved = hoverFor("RB-001", obligations, { prover: "kani 0.68.0" });
    expect(proved.status).toBe("proved");
    expect(proved.prover).toBe("kani 0.68.0");
    const failed = hoverFor("RB-002", obligations);
    expect(failed.status).toBe("failed");
    expect(failed.detail).toContain("count = 5");
    // A requirement the ledger doesn't know is "Not attempted", never proved.
    const unknown = hoverFor("RB-999", obligations);
    expect(unknown.status).toBe("pending");
  });
});

describe("triage entries", () => {
  it("lists failed and blocked obligations, failed first", () => {
    const obligations: Record<string, LedgerObligation> = {
      a: { id: "a", status: "proved" },
      b: { id: "b", status: "failed", counterexample: "cx" },
      c: { id: "c", status: "blocked-change-request", changeRequest: "CR-001" },
    };
    const entries = triageEntries(obligations);
    expect(entries).toHaveLength(2);
    expect(entries[0].id).toBe("b");
    expect(entries[0].detail).toBe("cx");
    expect(entries[1].id).toBe("c");
  });
});
