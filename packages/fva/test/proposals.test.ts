import { describe, it, expect } from "vitest";
import { setupFauxModel } from "../src/model.js";
import { fauxAssistantMessage } from "@earendil-works/pi-ai";
import { triage } from "../src/triage.js";
import { proposeRepair } from "../src/repair.js";
import { raiseChangeRequest } from "../src/changeRequests.js";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

describe("triage with a recorded model", () => {
  it("classifies a code defect", async () => {
    const model = setupFauxModel([
      fauxAssistantMessage("code_defect\nThe write path allows a ninth byte."),
    ]);
    const t = await triage(model, {
      obligation: "gate:verify",
      findings: "harness proof_write failed: count = 5 after write to a full buffer",
      counterexample: "count = 5",
    });
    expect(t.label).toBe("code_defect");
  });

  it("an unparseable answer is prover_limit, never invented confidence", async () => {
    const model = setupFauxModel([fauxAssistantMessage("I think it might be fine?")]);
    const t = await triage(model, { obligation: "gate:verify", findings: "..." });
    expect(t.label).toBe("prover_limit");
  });
});

describe("repair proposals with a recorded model", () => {
  it("extracts the diff from the proposal", async () => {
    const model = setupFauxModel([
      fauxAssistantMessage(
        "```diff\n--- a/src/ring.rs\n+++ b/src/ring.rs\n@@ -10,3 +10,3 @@\n-        if self.count <= CAP {\n+        if self.count < CAP {\n```\nRestore the strict full check.",
      ),
    ]);
    const draft = await proposeRepair(model, {
      obligation: "gate:verify",
      classification: "code_defect",
      counterexample: "count = 5",
      source: "(ring.rs)",
    });
    expect(typeof draft).toBe("object");
    if (typeof draft === "object") {
      expect(draft.diff).toContain("if self.count < CAP");
      expect(draft.rationale).toContain("strict full check");
    }
  });

  it("refuses to invent a diff when the model offers none", async () => {
    const model = setupFauxModel([fauxAssistantMessage("CHANGE_REQUEST_REQUIRED")]);
    const draft = await proposeRepair(model, {
      obligation: "gate:verify",
      classification: "spec_too_strong",
      source: "(ring.rs)",
    });
    expect(draft).toBe("change_request_required");
  });
});

describe("change requests", () => {
  it("writes what/why/tried/suggestion and never touches the spec", () => {
    const root = mkdtempSync(join(tmpdir(), "fva-cr-"));
    const cr = raiseChangeRequest(root, {
      obligation: "gate:contract",
      what: "The proof cannot close without changing src/spec.rs.",
      why: "The bound clause cannot be satisfied.",
      tried: "Triage classified it spec_too_strong.",
      suggestion: "Review RB-002.",
    });
    expect(cr.id).toMatch(/^CR-001-gate-contract$/);
    const body = readFileSync(cr.path, "utf-8");
    for (const section of ["## What", "## Why", "## What was tried", "## What is suggested"]) {
      expect(body).toContain(section);
    }
  });
});
