import { mkdtempSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { buildGsn, evaluate, gsnSvg, loadContext, loadProfile, matrix, matrixCsv, matrixMarkdown, recordClaimApproval } from "../src/assurance.js";
import { applyExceptions, exceptionAssumptions, parseCargoAudit, parseCargoDeny } from "../src/supplychain.js";

const FIX = join(__dirname, "fixtures");
const PROFILES = join(__dirname, "..", "..", "..", "profiles");

/** A bundle laid out as fva-mcp export writes it (format 3). */
function bundle(opts: { verifyPass?: boolean; diff?: { equal: number; diverged: number } } = {}) {
  const dir = mkdtempSync(join(tmpdir(), "fva-bundle-"));
  const receipt = JSON.parse(readFileSync(join(FIX, "assurance-receipt.json"), "utf-8"));
  if (opts.verifyPass) {
    // Synthetic: marks verify as passed so the approval paths can be tested.
    receipt.run.gates.find((g: { gate: string }) => g.gate === "verify").status = "pass";
    mkdirSync(join(dir, "results"));
    writeFileSync(join(dir, "results", "verify.json"), JSON.stringify({ gate: "verify", status: "pass" }));
  }
  writeFileSync(join(dir, "receipt.json"), JSON.stringify(receipt));
  writeFileSync(join(dir, "replay.sh"), "#!/bin/sh\n");
  writeFileSync(join(dir, "sbom.cdx.json"), JSON.stringify({ components: [{ name: "ring-buffer-kani" }], metadata: { properties: [] } }));
  writeFileSync(join(dir, "provenance.intoto.json"), JSON.stringify({ predicateType: "https://slsa.dev/provenance/v1" }));
  writeFileSync(join(dir, "manifest.json"), JSON.stringify({ format_version: 3, hashes: { "receipt.json": "x" }, toolchain_revision: "sha256:abc" }));
  if (opts.diff) {
    mkdirSync(join(dir, "diff"));
    writeFileSync(
      join(dir, "diff", "diff-run.json"),
      JSON.stringify({
        run_id: "DIFF-1",
        summary: { ...opts.diff, oracle_failed: 0 },
        cases: [{ case_id: "c1", requirement: "RB-001", result: { differential: { outcome: "equal" } } }],
      }),
    );
  }
  const root = mkdtempSync(join(tmpdir(), "fva-root-"));
  return { dir, root };
}

describe("compliance matrix from profiles (issue #8)", () => {
  it("renders the rust-generic receipt under two profiles with status and hashed links", () => {
    const { dir, root } = bundle();
    const ctx = loadContext(dir, root);
    for (const id of ["generic", "nist-ssdf"]) {
      const prof = loadProfile(PROFILES, id);
      const rows = matrix(ctx, prof);
      expect(rows).toHaveLength(prof.objectives.length);
      const md = matrixMarkdown(prof, rows);
      expect(md).toContain("not a compliance claim");
      expect(md).toMatch(/`receipt.json` \(sha256 [0-9a-f]{12}\)/);
      expect(matrixCsv(prof, rows).split("\n")[0]).toBe("profile,objective,title,status,reason,selectors,evidence");
    }
    const gen = matrix(ctx, loadProfile(PROFILES, "generic"));
    const st = (o: string) => gen.find((r) => r.objective === o)!.status;
    expect(st("GEN-1")).toBe("met"); // trace passed, all labelled
    expect(st("GEN-2")).toBe("met"); // spec-lock passed
    expect(st("GEN-5")).toBe("open"); // verify not run: never met
    expect(st("GEN-9")).toBe("open"); // no diff run
  });

  it("n/a needs a declared reason", () => {
    const { dir, root } = bundle();
    mkdirSync(join(root, "assurance"));
    writeFileSync(join(root, "assurance", "na.json"), JSON.stringify({ "generic:GEN-9": "greenfield: no legacy system" }));
    const rows = matrix(loadContext(dir, root), loadProfile(PROFILES, "generic"));
    const r = rows.find((x) => x.objective === "GEN-9")!;
    expect(r.status).toBe("n/a");
    expect(matrixMarkdown(loadProfile(PROFILES, "generic"), rows)).toContain("n/a: greenfield: no legacy system");
  });

  it("every profile objective is marked [verify] and uses known selectors", () => {
    const { dir, root } = bundle();
    const ctx = loadContext(dir, root);
    for (const id of ["generic", "ed-153", "nist-ssdf", "iec-62443-4-1"]) {
      const prof = loadProfile(PROFILES, id);
      for (const o of prof.objectives) {
        expect(o.summary).toContain("[verify]");
        for (const s of o.evidence) expect(evaluate(ctx, s).detail).not.toMatch(/unknown selector/);
      }
    }
  });

  it("unsigned provenance never meets a signing objective", () => {
    const { dir, root } = bundle();
    const r = evaluate(loadContext(dir, root), "provenance:signed");
    expect(r.ok).toBe(false);
    expect(r.detail).toContain("unsigned");
  });
});

describe("GSN assurance case (issue #8)", () => {
  it("claims are undeveloped until approved; approval develops; changed evidence goes stale", () => {
    const { dir, root } = bundle({ verifyPass: true });
    let gsn = buildGsn(loadContext(dir, root));
    const g = (id: string) => gsn.nodes.find((n) => n.id === id)!;
    expect(g("G-RB-001").status).toBe("undeveloped");
    expect(gsn.links).toContainEqual({ from: "S-proved", to: "G-RB-001", kind: "supportedBy" });
    expect(g("Sn-RB-001-verify").evidence?.path).toBe("results/verify.json");

    recordClaimApproval(root, loadContext(dir, root), "G-RB-001", "A. Reviewer");
    gsn = buildGsn(loadContext(dir, root));
    expect(g("G-RB-001").status).toBe("developed");
    expect(g("G-RB-001").approvedBy).toBe("A. Reviewer");

    writeFileSync(join(dir, "results", "verify.json"), JSON.stringify({ gate: "verify", status: "pass", rerun: true }));
    gsn = buildGsn(loadContext(dir, root));
    expect(g("G-RB-001").status).toBe("stale");
    expect(gsnSvg(gsn)).toContain("[STALE]");
  });

  it("a claim with no evidence cannot be approved", () => {
    const { dir, root } = bundle();
    expect(() => recordClaimApproval(root, loadContext(dir, root), "G-RB-001", "A. Reviewer")).toThrow(/no evidence/);
  });

  it("port pattern: equivalence decomposes into diff, hazard analysis and proofs", () => {
    const { dir, root } = bundle({ diff: { equal: 5, diverged: 1 } });
    const gsn = buildGsn(loadContext(dir, root));
    const ids = gsn.nodes.map((n) => n.id);
    expect(ids).toEqual(expect.arrayContaining(["G-EQ", "S-EQ", "A-EQ", "G-EQ-diff", "G-EQ-hazard", "G-EQ-proofs", "Sn-EQ-diff"]));
    expect(gsn.nodes.find((n) => n.id === "G-EQ-diff")!.text).toContain("1 diverged");
    expect(gsn.nodes.find((n) => n.id === "G-EQ-hazard")!.status).toBe("undeveloped");
    // A diverged run supports no requirement solution beyond its equal cases.
    expect(ids).toContain("Sn-RB-001-diff-c1");
  });
});

describe("dependency review findings (issue #9)", () => {
  const audit = readFileSync(join(FIX, "supply-chain", "cargo-audit.json"), "utf-8");
  const deny = readFileSync(join(FIX, "supply-chain", "cargo-deny.jsonl"), "utf-8");

  it("parses real cargo-audit and cargo-deny output", () => {
    const a = parseCargoAudit(audit);
    expect(a).toContainEqual(expect.objectContaining({ id: "RUSTSEC-2026-0543", package: "chrono@0.4.45", severity: "unmaintained" }));
    const d = parseCargoDeny(deny);
    expect(d).toContainEqual(expect.objectContaining({ id: "rejected:version-ranges", severity: "error" }));
    expect(d.some((f) => f.id.startsWith("duplicate:"))).toBe(true);
  });

  it("an exception clears a finding only once reviewed; reviewed ones join the assumption register", () => {
    const { dir, root } = bundle();
    const findings = parseCargoDeny(deny);
    const exc = { tool: "cargo-deny", id: "rejected:version-ranges", reason: "build-time only", reviewed_by: null as string | null };
    const tools = ["cargo-audit", "cargo-deny", "cargo-vet"].map((t) => ({ tool: t, ran: true, detail: "exit 0" }));
    const write = (r: unknown) => {
      mkdirSync(join(root, ".fva"), { recursive: true });
      writeFileSync(join(root, ".fva", "supply-chain.json"), JSON.stringify(r));
    };
    const onlyLicence = findings.filter((f) => f.id === "rejected:version-ranges");
    write({ tools, findings: applyExceptions(onlyLicence, [exc]) });
    expect(evaluate(loadContext(dir, root), "dependency-review").ok).toBe(false);
    const reviewed = { tools, findings: applyExceptions(onlyLicence, [{ ...exc, reviewed_by: "Licence owner" }]) };
    write(reviewed);
    expect(evaluate(loadContext(dir, root), "dependency-review").ok).toBe(true);
    expect(exceptionAssumptions(reviewed)[0]).toEqual(expect.objectContaining({ source: "reviewed by Licence owner" }));
  });

  it("a tool that did not run keeps dependency review open", () => {
    const { dir, root } = bundle();
    mkdirSync(join(root, ".fva"));
    writeFileSync(join(root, ".fva", "supply-chain.json"), JSON.stringify({ tools: [{ tool: "cargo-vet", ran: false, detail: "not installed" }], findings: [] }));
    const r = evaluate(loadContext(dir, root), "dependency-review");
    expect(r.ok).toBe(false);
    expect(r.detail).toContain("cargo-vet (not installed)");
  });
});

