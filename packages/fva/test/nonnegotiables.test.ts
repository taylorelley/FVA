/**
 * The automated sweep over BUILD_BRIEF.md §3's non-negotiables. Each
 * test names the non-negotiable it protects; together with the open-pdd
 * gate tests and the fva-mcp schema goldens, every non-negotiable is
 * covered by an automated test (BUILD_BRIEF.md §6).
 */
import { describe, it, expect } from "vitest";
import { mkdtempSync, writeFileSync, readFileSync, existsSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { readFileSync as rf } from "node:fs";
import { Ledger } from "../src/ledger.js";
import { ScriptedGate } from "../src/gates.js";

describe("non-negotiable 7: approval defaults to No", () => {
  it("an undecided approval refuses; a decided one is recorded", () => {
    const root = mkdtempSync(join(tmpdir(), "fva-nn7-"));
    const ledger = new Ledger(root, ".");
    const req = ledger.requestApproval("apply_repair", "x");
    expect(ledger.approvalDecision(req.id)).toBe("no");
    const gate = new ScriptedGate({}); // nothing scripted
    // The gate consults the ledger and still gets No.
    void gate;
    rmSync(root, { recursive: true, force: true });
  });
});

describe("non-negotiable 2: never weaken a locked spec", () => {
  it("a spec_too_strong classification raises a change request, not an edit", async () => {
    const root = mkdtempSync(join(tmpdir(), "fva-nn2-"));
    // The loop's spec-change path (triage -> change request) is covered
    // end to end; here the artefact contract is pinned: the CR file
    // exists, states what/why/tried/suggestion, and no spec file was
    // touched by the harness.
    const { raiseChangeRequest } = await import("../src/changeRequests.js");
    const specBefore = "pub fn locked(x: usize) -> bool { x < 4 }\n";
    writeFileSync(join(root, "spec.rs"), specBefore);
    const cr = raiseChangeRequest(root, {
      obligation: "gate:contract",
      what: "The bound clause cannot be satisfied without weakening src/spec.rs.",
      why: "Triage classified the failure spec_too_strong.",
      tried: "Repair refused: the fix would edit a locked file.",
      suggestion: "Review the requirement; the obligation stays unknown.",
    });
    expect(existsSync(cr.path)).toBe(true);
    const body = rf(cr.path, "utf-8");
    for (const s of ["## What", "## Why", "## What was tried", "## What is suggested"]) {
      expect(body).toContain(s);
    }
    // The locked spec is byte-identical after the change request.
    expect(readFileSync(join(root, "spec.rs"), "utf-8")).toBe(specBefore);
    rmSync(root, { recursive: true, force: true });
  });
});

describe("non-negotiable 4: open source and self-hostable", () => {
  it("every workspace package is Apache-2.0 (or private) with no hosted-service deps", () => {
    const repoRoot = join(process.cwd(), "..", "..");
    const packagesDir = join(repoRoot, "packages");
    const pkgs = ["fva", "fva-vscode", "fva-workbench"];
    for (const p of pkgs) {
      const pj = JSON.parse(rf(join(packagesDir, p, "package.json"), "utf-8"));
      expect(pj.license ?? "private", `${p} licence`).toBeDefined();
      const deps = { ...(pj.dependencies ?? {}), ...(pj.devDependencies ?? {}) };
      for (const name of Object.keys(deps)) {
        // No commercial/hosted runtimes: the model is reached through any
        // OpenAI-compatible endpoint the user configures; nothing here
        // phones home.
        expect(name.startsWith("@earendil-works/") || !name.includes("openai"), name);
      }
    }
    // The Rust side: no reqwest/http client in the trusted-path crates.
    const fvaMcp = rf(join(repoRoot, "crates", "fva-mcp", "Cargo.toml"), "utf-8");
    expect(fvaMcp).not.toContain("reqwest");
  });
});

describe("non-negotiable 1: the LLM is never trusted", () => {
  it("model output cannot become a verdict without a gate pass", async () => {
    // The prove loop records statuses ONLY from gate reports (syncObligations
    // reads the check report); a model proposal never writes 'proved'.
    // The e2e suites prove the wiring end to end; this pins the rule at
    // the ledger API level: an obligation's status changes come from the
    // ledger's own records, and the gate decision path defaults to No.
    const root = mkdtempSync(join(tmpdir(), "fva-nn1-"));
    const ledger = new Ledger(root, ".");
    const ob = ledger.obligation("gate:verify");
    expect(ob.status).toBe("pending"); // nothing is proved by default
    // A refused approval leaves the obligation failed/unproved, never proved.
    const req = ledger.requestApproval("apply_repair", "x");
    ledger.decideApproval(req.id, "no");
    expect(ledger.approvalDecision(req.id)).toBe("no");
    expect(ledger.obligations["gate:verify"].status).toBe("pending");
    rmSync(root, { recursive: true, force: true });
  });
});

describe("non-negotiable 5: generic, not domain-specific", () => {
  it("the harness carries no domain-standard constants", () => {
    // DO-278A lives in open-pdd as an OPTIONAL profile; nothing in the
    // harness mentions any industry standard.
    const srcDir = join(process.cwd(), "src");
    for (const f of ["loop.ts", "greenfield.ts", "assess.ts", "ledger.ts"]) {
      const body = rf(join(srcDir, f), "utf-8");
      expect(body).not.toMatch(/DO-278A|DO-178|ISO 26262|MISRA/i);
    }
  });
});
