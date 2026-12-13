import { mkdtempSync, mkdirSync, readFileSync, writeFileSync, existsSync } from "node:fs";
import { createHash } from "node:crypto";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { DiffRun, normaliserLockProblems, queueDivergences, triageDivergence } from "../src/diff.js";
import { readCandidates } from "../src/review.js";

function run(): DiffRun {
  const mk = (id: string, outcome: "equal" | "diverged" | "oracle-failed") => ({
    case_id: id,
    requirement: "REQ-1",
    result: {
      verdict: outcome === "equal" ? "proved" : outcome === "diverged" ? "failed" : "unknown",
      coverage: { summary: `${outcome}: case ${id}` },
      differential: { outcome, replay: `fva-mcp diff --config d --case ${id}` },
      counterexample: outcome === "diverged" ? { input: id, trace: "@3 + words 2\n@3 - words 3" } : undefined,
    },
  });
  return {
    run_id: "DIFF-abc",
    normalisers_sha256: "n1",
    summary: { equal: 1, diverged: 1, oracle_failed: 1 },
    cases: [mk("a", "equal"), mk("tabs", "diverged"), mk("gone", "oracle-failed")],
  };
}

describe("fva diff harness (issue #2)", () => {
  it("queues divergences and oracle failures, never equal cases, once each", () => {
    const root = mkdtempSync(join(tmpdir(), "fva-diff-"));
    const q = queueDivergences(root, run());
    expect(q.map((c) => c.caseId)).toEqual(["tabs", "gone"]);
    expect(q[0].replay).toContain("--case tabs");
    expect(q[0].evidence).toContain("words");
    expect(queueDivergences(root, run())).toEqual([]);
    expect(readCandidates(root)).toHaveLength(2);
  });

  it("fix-legacy raises a change request; port-bug does not", () => {
    const root = mkdtempSync(join(tmpdir(), "fva-diff-"));
    const [div] = queueDivergences(root, run());
    const fixed = triageDivergence(root, div.id, "fix-legacy", "legacy miscounts tabs");
    expect(fixed.changeRequest).toMatch(/^CR-001-/);
    const cr = readFileSync(join(root, "docs", "change-requests", `${fixed.changeRequest}.md`), "utf-8");
    expect(cr).toContain("tabs");
    expect(cr).toContain("Replay: fva-mcp diff");
    const other = triageDivergence(root, "DIV-002", "port-bug");
    expect(other.changeRequest).toBeUndefined();
  });

  it("refuses to triage a non-divergence", () => {
    const root = mkdtempSync(join(tmpdir(), "fva-diff-"));
    mkdirSync(join(root, ".fva", "assess"), { recursive: true });
    writeFileSync(
      join(root, ".fva", "assess", "candidates.json"),
      JSON.stringify([{ id: "CAND-001", origin: "eva", statement: "x", evidence: "e", falsified: false }]),
    );
    expect(() => triageDivergence(root, "CAND-001", "port-bug")).toThrow(/not a divergence/);
  });

  it("PR rule: unlocked or changed normalisers fail until re-approved", () => {
    const proj = mkdtempSync(join(tmpdir(), "fva-diff-"));
    expect(normaliserLockProblems(proj)).toEqual([]); // no diff config: nothing to check
    const dir = join(proj, "diff");
    mkdirSync(dir);
    writeFileSync(join(dir, "diff.json"), JSON.stringify({ normalisers: "normalisers.json" }));
    const norm = JSON.stringify({ stdout: [{ kind: "sort-lines", reason: "unordered" }] });
    writeFileSync(join(dir, "normalisers.json"), norm);
    expect(normaliserLockProblems(proj)[0]).toMatch(/not locked/);
    const sha = createHash("sha256").update(norm).digest("hex");
    writeFileSync(join(dir, "normalisers.lock"), JSON.stringify({ sha256: sha }));
    expect(normaliserLockProblems(proj)).toEqual([]);
    writeFileSync(join(dir, "normalisers.json"), norm.replace("unordered", "changed"));
    expect(normaliserLockProblems(proj)[0]).toMatch(/changed since approval/);
    expect(existsSync(join(dir, "normalisers.lock"))).toBe(true);
  });
});
