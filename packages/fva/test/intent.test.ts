import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { Candidate, daikonCandidates } from "../src/assess.js";
import { checkIntentFormat, emitIntentDrafts, entryOf, idPrefix } from "../src/intent.js";
import { decideCandidate, markFalsified, writeCandidates } from "../src/review.js";

function fixture(): string {
  const root = mkdtempSync(join(tmpdir(), "fva-intent-"));
  const eva: Candidate[] = [
    { id: "CAND-001", origin: "eva", statement: "uri->scheme ∈ {{ NULL ; &buf[0..16] }}", evidence: ".fva/assess/eva-uriParseSingleUriA.txt", falsified: false, entryPoint: "uriParseSingleUriA" },
    // An older record without entryPoint: recovered from the evidence path.
    { id: "CAND-002", origin: "eva", statement: "len ∈ {{ NULL ; [0..255] }}", evidence: ".fva/assess/eva-uriEscapeA.txt", falsified: false },
  ];
  const dk = daikonCandidates(
    [
      { procedure: "..uriEscapeA(char const *, char *)", kind: "ENTER", statement: "in != null" },
      { procedure: "..uriEscapeA(char const *, char *)", kind: "EXIT", statement: "return >= 0" },
      { procedure: "..uriEscapeA(char const *, char *)", kind: "EXIT", statement: "return == 0" },
    ],
    "daikon over driver.c (12 samples)",
  );
  writeCandidates(root, [...eva, ...dk]);
  return root;
}

const RUN = {
  run_id: "DIFF-abc",
  cases: [
    { case_id: "escape-space", requirement: "REQ-7", exercises: ["uriEscapeA"], result: { differential: { outcome: "equal" } } },
    { case_id: "parse-ipv6", exercises: ["uriParseSingleUriA"], result: { differential: { outcome: "diverged" } } },
  ],
};

describe("draft intent files from legacy candidates (issue #5)", () => {
  it("writes one draft per entry point that passes open-pdd's format checks", () => {
    const root = fixture();
    const out = join(root, "intent");
    const written = emitIntentDrafts(root, out, { diffRuns: [RUN] });
    expect(written.map((p) => p.slice(out.length + 1)).sort()).toEqual([
      "uriEscapeA/intent.md",
      "uriParseSingleUriA/intent.md",
    ]);
    for (const p of written) expect(checkIntentFormat(readFileSync(p, "utf-8"))).toEqual([]);
  });

  it("carries provenance, confidence and diff-case links for every item", () => {
    const root = fixture();
    const out = join(root, "intent");
    emitIntentDrafts(root, out, { diffRuns: [RUN] });
    const esc = readFileSync(join(out, "uriEscapeA", "intent.md"), "utf-8");
    const items = esc.split(/^### /m).slice(1);
    expect(items).toHaveLength(4);
    for (const item of items) {
      expect(item).toMatch(/- Candidate: CAND-/);
      expect(item).toMatch(/- Source: /);
      expect(item).toMatch(/- Confidence: (low|medium)/);
      expect(item).toContain("escape-space (equal, REQ-7, run DIFF-abc)");
      expect(item).toContain("Evidence: assumed");
    }
    expect(esc).toContain("Candidate precondition");
    expect(esc).toContain("Candidate postcondition");
    expect(esc).toMatch(/DRAFT/);
    const parse = readFileSync(join(out, "uriParseSingleUriA", "intent.md"), "utf-8");
    expect(parse).toContain("parse-ipv6 (diverged, run DIFF-abc)");
  });

  it("rejected candidates leave the requirements and keep their reason; IDs stay stable", () => {
    const root = fixture();
    const out = join(root, "intent");
    emitIntentDrafts(root, out);
    const before = readFileSync(join(out, "uriEscapeA", "intent.md"), "utf-8");
    const idOf = (text: string, cand: string) =>
      text.split(/^### /m).find((s) => s.includes(`Candidate: ${cand} `))?.split("\n")[0];
    const keptId = idOf(before, "CAND-D002");
    decideCandidate(root, "CAND-D003", "rejected", "only holds for the driver's inputs");
    decideCandidate(root, "CAND-D001", "promoted");
    emitIntentDrafts(root, out);
    const after = readFileSync(join(out, "uriEscapeA", "intent.md"), "utf-8");
    expect(after).not.toMatch(/^### .*\n.*\n\n- Candidate: CAND-D003 /m);
    expect(after).toContain("CAND-D003 `..uriEscapeA(char const *, char *):::EXIT return == 0`: rejected. Reason: only holds for the driver's inputs");
    expect(after).toContain("promoted by review");
    expect(idOf(after, "CAND-D002")).toBe(keptId);
    expect(checkIntentFormat(after)).toEqual([]);
  });

  it("falsification takes precedence over promotion in the review text", () => {
    const root = mkdtempSync(join(tmpdir(), "fva-intent-"));
    writeCandidates(root, [
      { id: "CAND-900", origin: "eva", statement: "n ∈ {{ 0 }}", evidence: ".fva/assess/eva-fooFn.txt", falsified: false, entryPoint: "fooFn", decision: "promoted" },
    ]);
    markFalsified(root, ["CAND-900"], "fuzz run 1");
    const out = join(root, "intent");
    emitIntentDrafts(root, out);
    const text = readFileSync(join(out, "fooFn", "intent.md"), "utf-8");
    expect(text).toContain("falsified by fuzzing");
    expect(text).not.toContain("ready to become a spec proposal");
  });

  it("requirement IDs survive renumbering when an earlier candidate disappears", () => {
    const root = mkdtempSync(join(tmpdir(), "fva-intent-"));
    const x: Candidate = { id: "CAND-001", origin: "eva", statement: "x ∈ {{ NULL }}", evidence: ".fva/assess/eva-fooFn.txt", falsified: false, entryPoint: "fooFn" };
    const y: Candidate = { id: "CAND-002", origin: "eva", statement: "y ∈ {{ NULL }}", evidence: ".fva/assess/eva-fooFn.txt", falsified: false, entryPoint: "fooFn" };
    writeCandidates(root, [x, y]);
    const out = join(root, "intent");
    emitIntentDrafts(root, out);
    const idOf = (text: string, cand: string) => text.split(/^### /m).find((s) => s.includes(`Candidate: ${cand} `))?.split("\n")[0];
    const before = readFileSync(join(out, "fooFn", "intent.md"), "utf-8");
    const yId = idOf(before, "CAND-002");
    const xId = idOf(before, "CAND-001");
    expect(yId).toBeTruthy();
    expect(xId).toBeTruthy();
    expect(yId).not.toBe(xId);
    // Next assessment: x is gone, y is renumbered CAND-001 by the queue.
    writeCandidates(root, [{ ...y, id: "CAND-001" }]);
    emitIntentDrafts(root, out);
    const after = readFileSync(join(out, "fooFn", "intent.md"), "utf-8");
    expect(idOf(after, "CAND-001")).toBe(yId);
    expect(idOf(after, "CAND-001")).not.toBe(xId);
  });

  it("identical statements from distinct candidates still get distinct requirement IDs", () => {
    const root = mkdtempSync(join(tmpdir(), "fva-intent-"));
    const mk = (id: string): Candidate => ({ id, origin: "eva", statement: "n ∈ {{ 0 }}", evidence: ".fva/assess/eva-fooFn.txt", falsified: false, entryPoint: "fooFn" });
    writeCandidates(root, [mk("CAND-001"), mk("CAND-002")]);
    const out = join(root, "intent");
    emitIntentDrafts(root, out);
    const text = readFileSync(join(out, "fooFn", "intent.md"), "utf-8");
    expect(checkIntentFormat(text)).toEqual([]);
    emitIntentDrafts(root, out);
    expect(readFileSync(join(out, "fooFn", "intent.md"), "utf-8")).toBe(text);
  });

  it("legacy IDs are reserved, never migrated blindly: renumber-before-migration does not inherit", () => {
    const root = mkdtempSync(join(tmpdir(), "fva-intent-"));
    const y: Candidate = { id: "CAND-001", origin: "eva", statement: "y ∈ {{ NULL }}", evidence: ".fva/assess/eva-fooFn.txt", falsified: false, entryPoint: "fooFn" };
    writeCandidates(root, [y]);
    // Seed a legacy (pre-stable-key) map: CAND-001 -> FOOFN-01 for statement x.
    // Reassessment renumbered candidates before any migration could confirm
    // identity, so y (now CAND-001) must NOT inherit x's FOOFN-01.
    const mapDir = join(root, ".fva", "assess");
    mkdirSync(mapDir, { recursive: true });
    writeFileSync(join(mapDir, "intent-ids.json"), JSON.stringify({ "CAND-001": "FOOFN-01" }));
    const out = join(root, "intent");
    const idOf = (text: string, cand: string) => text.split(/^### /m).find((s) => s.includes(`Candidate: ${cand} `))?.split("\n")[0];
    emitIntentDrafts(root, out);
    const first = readFileSync(join(out, "fooFn", "intent.md"), "utf-8");
    const yId = idOf(first, "CAND-001");
    expect(yId).toBeTruthy();
    expect(yId).not.toBe("FOOFN-01");
    const persisted = JSON.parse(readFileSync(join(mapDir, "intent-ids.json"), "utf-8")) as Record<string, string>;
    // Legacy ID stays reserved (never allocated to another statement).
    expect(persisted["CAND-001"]).toBe("FOOFN-01");
    expect(Object.values(persisted)).toContain(yId);
    // Later run: w is CAND-001, y renumbered CAND-002. y keeps its fresh
    // identity-keyed ID; w gets yet another; FOOFN-01 is still unused live.
    const w: Candidate = { ...y, id: "CAND-001", statement: "w ∈ {{ NULL }}" };
    writeCandidates(root, [w, { ...y, id: "CAND-002" }]);
    emitIntentDrafts(root, out);
    const second = readFileSync(join(out, "fooFn", "intent.md"), "utf-8");
    expect(idOf(second, "CAND-002")).toBe(yId);
    expect(idOf(second, "CAND-001")).not.toBe("FOOFN-01");
    expect(idOf(second, "CAND-001")).not.toBe(yId);
  });

  it("format check mirrors open-pdd: missing labels, bad labels, duplicates, no requirements", () => {
    expect(checkIntentFormat("# T\n## 2\n### AB-01\nx\n\nEvidence: proved\n")).toEqual([]);
    expect(checkIntentFormat("### AB-01\nx\n")[0]).toMatch(/no 'Evidence/);
    expect(checkIntentFormat("### AB-01\nEvidence: guessed\n")[0]).toMatch(/not 'guessed'/);
    expect(checkIntentFormat("### AB-01\nEvidence: tested\n### AB-01\nEvidence: tested\n")).toContain("AB-01 is defined more than once");
    expect(checkIntentFormat("# nothing\n```\n### AB-01\nEvidence: proved\n```\n")[0]).toMatch(/defines no requirements/);
  });

  it("entry and prefix helpers", () => {
    expect(idPrefix("uriParseSingleUriA")).toBe("URIPARSE");
    expect(idPrefix("f1")).toBe("LGF");
    expect(entryOf({ id: "x", origin: "daikon", statement: "..foo(int):::ENTER x > 0", evidence: "", falsified: false })).toBe("foo");
  });
});
