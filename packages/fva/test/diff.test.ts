import { mkdtempSync, mkdirSync, readFileSync, writeFileSync, existsSync, chmodSync } from "node:fs";
import { createHash } from "node:crypto";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { DiffRun, normaliserLockProblems, queueDivergences, runDiff, triageDivergence } from "../src/diff.js";
import { readCandidates } from "../src/review.js";
import { parseEvaSummary, writeAssessArtifacts } from "../src/assess.js";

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

  it("runDiff parses a record larger than the default subprocess buffer, exit 1", () => {
    const dir = mkdtempSync(join(tmpdir(), "fva-diff-big-"));
    const big = "x".repeat(1_200_000);
    const script = join(dir, "fake-mcp");
    writeFileSync(
      script,
      `#!/usr/bin/env node\nconst run={run_id:"BIG",normalisers_sha256:"h",summary:{equal:0,diverged:1,oracle_failed:0},cases:[{case_id:"big",result:{verdict:"failed",counterexample:{input:${JSON.stringify(big)},trace:"t"},differential:{outcome:"diverged",replay:"r"},coverage:{summary:"s"}}}]}\nprocess.stdout.write(JSON.stringify(run),()=>process.exit(1));\n`,
    );
    chmodSync(script, 0o755);
    const got = runDiff(script, dir);
    expect(got.cases[0].result.counterexample?.input).toHaveLength(1_200_000);
  });

  it("case bs is not dropped just because tabs@h is queued (exact identity dedup)", () => {
    const root = mkdtempSync(join(tmpdir(), "fva-diff-"));
    const r1 = run();
    r1.normalisers_sha256 = "h";
    queueDivergences(root, r1); // queues tabs@h and gone@h
    const mk = (id: string) => ({
      case_id: id,
      requirement: "REQ-1",
      result: {
        verdict: "failed",
        coverage: { summary: "diverged" },
        differential: { outcome: "diverged" as const, replay: `fva-mcp diff --config d --case ${id}` },
        counterexample: { input: id, trace: "trace" },
      },
    });
    const r2: DiffRun = { ...run(), normalisers_sha256: "h", cases: [mk("bs")] };
    expect(queueDivergences(root, r2).map((c) => c.caseId)).toEqual(["bs"]);
    // An exact repeat (same case, same normalisers) is still suppressed.
    expect(queueDivergences(root, r2)).toEqual([]);
    expect(queueDivergences(root, { ...run(), normalisers_sha256: "h", cases: [mk("tabs")] })).toEqual([]);
  });

  it("changing a fix-legacy decision clears the change-request link but keeps the file", () => {
    const root = mkdtempSync(join(tmpdir(), "fva-diff-"));
    const [div] = queueDivergences(root, run());
    const fixed = triageDivergence(root, div.id, "fix-legacy", "legacy bug");
    const crPath = join(root, "docs", "change-requests", `${fixed.changeRequest}.md`);
    expect(existsSync(crPath)).toBe(true);
    const changed = triageDivergence(root, div.id, "port-bug");
    expect(changed.decision).toBe("port-bug");
    expect(changed.changeRequest).toBeUndefined();
    expect(existsSync(crPath)).toBe(true);
  });

  it("writing assessment results preserves differential candidates, decisions and CR links", () => {
    const root = mkdtempSync(join(tmpdir(), "fva-diff-"));
    const [div] = queueDivergences(root, run());
    const fixed = triageDivergence(root, div.id, "fix-legacy", "legacy miscounts");
    const summary = parseEvaSummary("[eva:summary]\n  len ∈ {{ NULL ; [0..255] }}\n", "foo", "src");
    writeAssessArtifacts(root, [summary], { generatedAt: new Date().toISOString(), depth: "quick", target: "t", rows: [], notes: [] });
    const all = readCandidates(root);
    const kept = all.find((c) => c.id === div.id);
    expect(kept?.origin).toBe("diff");
    expect(kept?.decision).toBe("fix-legacy");
    expect(kept?.changeRequest).toBe(fixed.changeRequest);
    expect(all.some((c) => c.origin === "eva")).toBe(true);
  });

  it("corrupt queue (BOM ok, garbage/null entry throws) is left intact by assess refresh", () => {
    const root = mkdtempSync(join(tmpdir(), "fva-diff-"));
    queueDivergences(root, run());
    const p = join(root, ".fva", "assess", "candidates.json");
    const good = readFileSync(p, "utf-8");
    // BOM-prefixed valid JSON is recovered, not treated as corrupt.
    writeFileSync(p, "\uFEFF" + good);
    expect(readCandidates(root)).toHaveLength(2);
    const summary = parseEvaSummary("[eva:summary]\n  len ∈ {{ NULL ; [0..255] }}\n", "foo", "src");
    writeAssessArtifacts(root, [summary], { generatedAt: new Date().toISOString(), depth: "quick", target: "t", rows: [], notes: [] });
    expect(readCandidates(root).filter((c) => c.origin === "diff")).toHaveLength(2);
    // Garbage: refresh must throw and leave the file byte-identical.
    writeFileSync(p, "{not json");
    expect(() => writeAssessArtifacts(root, [summary], { generatedAt: new Date().toISOString(), depth: "quick", target: "t", rows: [], notes: [] })).toThrow(/corrupt|invalid/);
    expect(readFileSync(p, "utf-8")).toBe("{not json");
    // Null entry: validation error, file intact.
    const withNull = JSON.stringify([null, { id: "DIV-001", origin: "diff", statement: "s", evidence: "e", falsified: false }]);
    writeFileSync(p, withNull);
    expect(() => readCandidates(root)).toThrow(/corrupt|invalid/);
    expect(readFileSync(p, "utf-8")).toBe(withNull);
    // Non-array JSON likewise.
    writeFileSync(p, JSON.stringify({ nope: true }));
    expect(() => readCandidates(root)).toThrow(/corrupt|invalid/);
  });

  it("DIV ids allocate from max suffix, not queue length (no reuse after assess shrinks queue)", () => {
    const root = mkdtempSync(join(tmpdir(), "fva-diff-"));
    const r = run();
    queueDivergences(root, r); // DIV-001 tabs, DIV-002 gone
    // Simulate an assessment replacing three EVA candidates with one,
    // keeping both DIV entries (queue length shrinks by 2).
    const summary = parseEvaSummary("[eva:summary]\n  len ∈ {{ NULL ; [0..255] }}\n", "foo", "src");
    writeAssessArtifacts(root, [summary], { generatedAt: new Date().toISOString(), depth: "quick", target: "t", rows: [], notes: [] });
    const r2: DiffRun = {
      ...run(),
      run_id: "DIFF-2",
      cases: [{ case_id: "newcase", result: { verdict: "failed", coverage: { summary: "diverged" }, differential: { outcome: "diverged", replay: "r" }, counterexample: { input: "i", trace: "t" } } }],
    };
    const q2 = queueDivergences(root, r2);
    const ids = readCandidates(root).map((c) => c.id);
    expect(new Set(ids).size).toBe(ids.length);
    expect(q2[0].id).not.toBe("DIV-001");
    expect(q2[0].id).toBe("DIV-003");
  });

  it("identity includes diff project and case_sha256; exact repeat still suppressed", () => {
    const root = mkdtempSync(join(tmpdir(), "fva-diff-"));
    const mkRun = (project: string, caseSha: string): DiffRun => ({
      run_id: "R1",
      normalisers_sha256: "nh",
      config_sha256: project,
      summary: { equal: 0, diverged: 1, oracle_failed: 0 },
      cases: [{ case_id: "smoke", case_sha256: caseSha, result: { verdict: "failed", coverage: { summary: "diverged" }, differential: { outcome: "diverged", replay: `replay-${project}` }, counterexample: { input: "i", trace: "t" } } } as never],
    });
    expect(queueDivergences(root, mkRun("projA", "sha1"))).toHaveLength(1);
    // Same case name + normalisers, different project: queued separately.
    expect(queueDivergences(root, mkRun("projB", "sha1"))).toHaveLength(1);
    // Same project, different case input digest: queued separately.
    expect(queueDivergences(root, mkRun("projA", "sha2"))).toHaveLength(1);
    // Exact repeat (same project+case+hash+outcome+input): suppressed.
    expect(queueDivergences(root, mkRun("projA", "sha1"))).toEqual([]);
    expect(readCandidates(root)).toHaveLength(3);
  });

  it("case ids containing spaces dedup exactly on repeat", () => {
    const root = mkdtempSync(join(tmpdir(), "fva-diff-"));
    const mkRun = (): DiffRun => ({
      run_id: "R1",
      normalisers_sha256: "nh",
      summary: { equal: 0, diverged: 1, oracle_failed: 0 },
      cases: [{ case_id: "a b", result: { verdict: "failed", coverage: { summary: "diverged" }, differential: { outcome: "diverged", replay: "r" }, counterexample: { input: "i", trace: "t" } } }],
    });
    expect(queueDivergences(root, mkRun())).toHaveLength(1);
    expect(queueDivergences(root, mkRun())).toEqual([]);
    expect(readCandidates(root)).toHaveLength(1);
  });

  it("oracle-failed then diverged for same case queues the divergence", () => {
    const root = mkdtempSync(join(tmpdir(), "fva-diff-"));
    const mkRun = (outcome: "oracle-failed" | "diverged"): DiffRun => ({
      run_id: "R1",
      normalisers_sha256: "nh",
      summary: { equal: 0, diverged: outcome === "diverged" ? 1 : 0, oracle_failed: outcome === "oracle-failed" ? 1 : 0 },
      cases: [{ case_id: "flaky", result: { verdict: "failed", coverage: { summary: outcome }, differential: { outcome, replay: "r" }, counterexample: outcome === "diverged" ? { input: "i", trace: "new trace" } : undefined } }],
    });
    expect(queueDivergences(root, mkRun("oracle-failed"))).toHaveLength(1);
    const q2 = queueDivergences(root, mkRun("diverged"));
    expect(q2).toHaveLength(1);
    expect(q2[0].evidence).toContain("new trace");
    // Exact repeats of each outcome still suppressed.
    expect(queueDivergences(root, mkRun("diverged"))).toEqual([]);
    expect(queueDivergences(root, mkRun("oracle-failed"))).toEqual([]);
  });

  it("concurrent writers serialize: triage decision survives a later assess refresh", () => {
    const root = mkdtempSync(join(tmpdir(), "fva-diff-"));
    const [div] = queueDivergences(root, run());
    triageDivergence(root, div.id, "keep-legacy", "decided while assess runs");
    const summary = parseEvaSummary("[eva:summary]\n  len ∈ {{ NULL ; [0..255] }}\n", "foo", "src");
    writeAssessArtifacts(root, [summary], { generatedAt: new Date().toISOString(), depth: "quick", target: "t", rows: [], notes: [] });
    const kept = readCandidates(root).find((c) => c.id === div.id);
    expect(kept?.decision).toBe("keep-legacy");
    expect(kept?.reason).toBe("decided while assess runs");
    // Lock file is released after each writer.
    expect(existsSync(join(root, ".fva", "assess", "candidates.json.lock"))).toBe(false);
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
