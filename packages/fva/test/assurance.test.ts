import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { buildGsn, bundleIntegrityProblems, claimApprovalEvidence, evaluate, evidenceFingerprint, gsnSvg, loadContext, loadProfile, matrix, matrixCsv, matrixMarkdown, recordClaimApproval } from "../src/assurance.js";
import { applyExceptions, assertDependencyComponentsUnchanged, dependencyComponents, dependencyFingerprint, exceptionAssumptions, parseCargoAudit, parseCargoDeny } from "../src/supplychain.js";
import { reconcileInterruptedRepairs, repairIdentity } from "../src/loop.js";
import { Ledger } from "../src/ledger.js";
import { setupFauxModel } from "../src/model.js";
import { fauxAssistantMessage } from "@earendil-works/pi-ai";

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
  // Seal the bundle the way fva-mcp export does: real SHA-256 per file.
  const sealed = ["receipt.json", "replay.sh", "sbom.cdx.json", "provenance.intoto.json", ...(opts.verifyPass ? ["results/verify.json"] : []), ...(opts.diff ? ["diff/diff-run.json"] : [])];
  const hashes = Object.fromEntries(sealed.map((f) => [f, createHash("sha256").update(readFileSync(join(dir, f))).digest("hex")]));
  writeFileSync(join(dir, "manifest.json"), JSON.stringify({ format_version: 3, hashes, toolchain_revision: "sha256:abc" }));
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
    // RB-001 is labelled proved: an equal diff case must not support it.
    expect(ids).not.toContain("Sn-RB-001-diff-c1");
  });

  it("differential cases support only tested requirements, never proved ones", () => {
    const { dir, root } = bundle({ diff: { equal: 1, diverged: 0 } });
    const gsn = buildGsn(loadContext(dir, root));
    expect(gsn.nodes.some((n) => n.id === "Sn-RB-001-diff-c1")).toBe(false);
    // With no passing verify gate, the proved claim has no evidence at all.
    expect(() => recordClaimApproval(root, loadContext(dir, root), "G-RB-001", "A. Reviewer")).toThrow(/no evidence/);
  });

  it("an approved claim goes stale (not undeveloped) when its last support disappears", () => {
    const { dir, root } = bundle({ diff: { equal: 1, diverged: 0 } });
    const receipt = JSON.parse(readFileSync(join(dir, "receipt.json"), "utf-8"));
    receipt.requirements[0].evidence = "tested";
    writeFileSync(join(dir, "receipt.json"), JSON.stringify(receipt));
    recordClaimApproval(root, loadContext(dir, root), "G-RB-001", "A. Reviewer");
    expect(buildGsn(loadContext(dir, root)).nodes.find((n) => n.id === "G-RB-001")!.status).toBe("developed");
    const run = JSON.parse(readFileSync(join(dir, "diff", "diff-run.json"), "utf-8"));
    run.summary = { equal: 0, diverged: 1, oracle_failed: 0 };
    run.cases[0].result.differential.outcome = "diverged";
    writeFileSync(join(dir, "diff", "diff-run.json"), JSON.stringify(run));
    const gsn = buildGsn(loadContext(dir, root));
    expect(gsn.nodes.find((n) => n.id === "G-RB-001")!.status).toBe("stale");
    // Never-approved claims stay undeveloped.
    expect(gsn.nodes.find((n) => n.id === "G-RB-002")!.status).toBe("undeveloped");
  });

  it("changing a requirement summary invalidates its approval (definition fingerprint)", () => {
    const { dir, root } = bundle({ verifyPass: true });
    recordClaimApproval(root, loadContext(dir, root), "G-RB-001", "A. Reviewer");
    const receipt = JSON.parse(readFileSync(join(dir, "receipt.json"), "utf-8"));
    receipt.requirements[0].summary = "Capacity. Completely different claim text.";
    writeFileSync(join(dir, "receipt.json"), JSON.stringify(receipt));
    expect(buildGsn(loadContext(dir, root)).nodes.find((n) => n.id === "G-RB-001")!.status).toBe("stale");
    // And a fresh approval on the new definition matches again.
    recordClaimApproval(root, loadContext(dir, root), "G-RB-001", "B. Reviewer");
    expect(buildGsn(loadContext(dir, root)).nodes.find((n) => n.id === "G-RB-001")!.status).toBe("developed");
  });

  it("parent approvals (G0, G-EQ) go stale when descendant evidence changes", () => {
    const { dir, root } = bundle({ verifyPass: true, diff: { equal: 1, diverged: 0 } });
    recordClaimApproval(root, loadContext(dir, root), "G0", "A. Reviewer");
    recordClaimApproval(root, loadContext(dir, root), "G-EQ", "A. Reviewer");
    const status = (id: string) => buildGsn(loadContext(dir, root)).nodes.find((n) => n.id === id)!.status;
    expect(status("G0")).toBe("developed");
    expect(status("G-EQ")).toBe("developed");
    // Verification evidence changes, diff run untouched: G-EQ (and G0) stale.
    writeFileSync(join(dir, "results", "verify.json"), JSON.stringify({ gate: "verify", status: "pass", rerun: 2 }));
    expect(status("G-EQ")).toBe("stale");
    expect(status("G0")).toBe("stale");
    // Differential evidence changes, receipt untouched: G0 stale too.
    recordClaimApproval(root, loadContext(dir, root), "G0", "A. Reviewer");
    recordClaimApproval(root, loadContext(dir, root), "G-EQ", "A. Reviewer");
    const run = JSON.parse(readFileSync(join(dir, "diff", "diff-run.json"), "utf-8"));
    run.run_id = "DIFF-2";
    writeFileSync(join(dir, "diff", "diff-run.json"), JSON.stringify(run));
    expect(status("G0")).toBe("stale");
  });

  it("recordClaimApproval requires the evidence fingerprint the request was bound to", () => {
    const { dir, root } = bundle({ verifyPass: true });
    const ev = Object.fromEntries(claimApprovalEvidence(loadContext(dir, root), "G-RB-001").map((e) => [e.path, e.sha256]));
    const fp = evidenceFingerprint(ev);
    const a = recordClaimApproval(root, loadContext(dir, root), "G-RB-001", "A. Reviewer", { expectedEvidenceFingerprint: fp });
    expect(a.evidence).toEqual(ev);
    writeFileSync(join(dir, "results", "verify.json"), JSON.stringify({ gate: "verify", status: "pass", rerun: 9 }));
    expect(() => recordClaimApproval(root, loadContext(dir, root), "G-RB-001", "A. Reviewer", { expectedEvidenceFingerprint: fp })).toThrow(/evidence changed/);
  });

  it("sealed bundle hashes are verified before a gate selector can be met", () => {
    const { dir, root } = bundle({ verifyPass: true });
    expect(evaluate(loadContext(dir, root), "gate:verify").ok).toBe(true);
    const receipt = JSON.parse(readFileSync(join(dir, "receipt.json"), "utf-8"));
    receipt.run.gates.find((g: { gate: string }) => g.gate === "verify").summary = "tampered after export";
    writeFileSync(join(dir, "receipt.json"), JSON.stringify(receipt));
    const r = evaluate(loadContext(dir, root), "gate:verify");
    expect(r.ok).toBe(false);
    expect(r.detail).toMatch(/integrity/);
  });

  it("a sealed file deleted after export leaves the gate selector open, not met via receipt", () => {
    const { dir, root } = bundle({ verifyPass: true });
    expect(evaluate(loadContext(dir, root), "gate:verify").ok).toBe(true);
    rmSync(join(dir, "results", "verify.json"));
    const r = evaluate(loadContext(dir, root), "gate:verify");
    expect(r.ok).toBe(false);
    expect(r.detail).toMatch(/integrity/);
    expect(r.detail).toMatch(/results\/verify\.json/);
  });

  it("sealed project/** entries TS never loads do not affect selectors", () => {
    const { dir, root } = bundle({ verifyPass: true });
    const manifest = JSON.parse(readFileSync(join(dir, "manifest.json"), "utf-8"));
    manifest.hashes["project/Cargo.lock"] = "0".repeat(64);
    writeFileSync(join(dir, "manifest.json"), JSON.stringify(manifest));
    expect(evaluate(loadContext(dir, root), "gate:verify").ok).toBe(true);
  });

  it("a bundle without manifest hashes keeps the legacy selector behaviour", () => {
    const { dir, root } = bundle({ verifyPass: true });
    rmSync(join(dir, "manifest.json"));
    expect(evaluate(loadContext(dir, root), "gate:verify").ok).toBe(true);
  });

  it("format-3 manifest with missing/malformed hashes is an integrity problem, not legacy", () => {
    const { dir, root } = bundle({ verifyPass: true });
    const manifest = JSON.parse(readFileSync(join(dir, "manifest.json"), "utf-8"));
    delete manifest.hashes;
    writeFileSync(join(dir, "manifest.json"), JSON.stringify(manifest));
    let r = evaluate(loadContext(dir, root), "gate:verify");
    expect(r.ok).toBe(false);
    expect(r.detail).toMatch(/integrity/);
    manifest.hashes = "not-a-map";
    writeFileSync(join(dir, "manifest.json"), JSON.stringify(manifest));
    r = evaluate(loadContext(dir, root), "gate:verify");
    expect(r.ok).toBe(false);
    // Actual legacy: format_version 2 without hashes keeps legacy fallback.
    delete manifest.hashes;
    manifest.format_version = 2;
    writeFileSync(join(dir, "manifest.json"), JSON.stringify(manifest));
    expect(evaluate(loadContext(dir, root), "gate:verify").ok).toBe(true);
    expect(bundleIntegrityProblems(loadContext(dir, root))).toEqual([]);
  });

  it("non-string manifest digest (null) for a loaded file is an integrity problem", () => {
    const { dir, root } = bundle({ verifyPass: true });
    const manifest = JSON.parse(readFileSync(join(dir, "manifest.json"), "utf-8"));
    manifest.hashes["receipt.json"] = null;
    writeFileSync(join(dir, "manifest.json"), JSON.stringify(manifest));
    const r = evaluate(loadContext(dir, root), "gate:verify");
    expect(r.ok).toBe(false);
    expect(r.detail).toMatch(/integrity/);
  });

  it("loadContext snapshots each file once: later on-disk edits do not leak into the context", () => {
    const { dir, root } = bundle();
    const ctx = loadContext(dir, root);
    // Tamper after load: selector must still describe the snapshot bytes.
    writeFileSync(join(dir, "sbom.cdx.json"), JSON.stringify({ components: [{ name: "a" }, { name: "b" }, { name: "c" }], metadata: { properties: [] } }));
    const r = evaluate(ctx, "sbom");
    expect(r.detail).toContain("1 components");
  });

  it("nonclean diff run is visible but cannot support G-EQ-diff approval; clean run can", () => {
    const dirty = bundle({ diff: { equal: 1, diverged: 1 } });
    const gsn = buildGsn(loadContext(dirty.dir, dirty.root));
    expect(gsn.nodes.some((n) => n.id === "Sn-EQ-diff")).toBe(true); // visible for diagnosis
    expect(claimApprovalEvidence(loadContext(dirty.dir, dirty.root), "G-EQ-diff")).toEqual([]);
    expect(() => recordClaimApproval(dirty.root, loadContext(dirty.dir, dirty.root), "G-EQ-diff", "A. Reviewer")).toThrow(/no evidence/);
    // Summary claims clean but a case diverged: recomputed counts win.
    const lying = bundle({ diff: { equal: 1, diverged: 0 } });
    const run = JSON.parse(readFileSync(join(lying.dir, "diff", "diff-run.json"), "utf-8"));
    run.cases[0].result.differential.outcome = "diverged";
    writeFileSync(join(lying.dir, "diff", "diff-run.json"), JSON.stringify(run));
    expect(claimApprovalEvidence(loadContext(lying.dir, lying.root), "G-EQ-diff")).toEqual([]);
    // Clean run remains eligible.
    const clean = bundle({ diff: { equal: 2, diverged: 0 } });
    recordClaimApproval(clean.root, loadContext(clean.dir, clean.root), "G-EQ-diff", "A. Reviewer");
    expect(buildGsn(loadContext(clean.dir, clean.root)).nodes.find((n) => n.id === "G-EQ-diff")!.status).toBe("developed");
  });

  it("interrupted repair application reconciles on restart (applied / not applied / refused)", () => {
    const seed = (decision: "yes" | "no" | null) => {
      const root = mkdtempSync(join(tmpdir(), "fva-ledger-"));
      const ledger = new Ledger(root, root);
      const req = ledger.requestApproval("apply_repair", "Apply repair REP-gate:verify-1");
      if (decision) ledger.decideApproval(req.id, decision);
      const ob = ledger.obligation("gate:verify");
      ob.status = "failed";
      ob.pendingRepair = {
        id: "REP-gate:verify-1",
        obligation: "gate:verify",
        diff: "--- a\n+++ b\n",
        rationale: "fix",
        proposedAt: new Date().toISOString(),
        proposedBy: { model: "m1", endpoint: "e1" },
        applying: { approval: req.id, startedAt: new Date().toISOString() },
      } as never;
      ledger.save("seed applying repair");
      return { root, req };
    };
    // Applied: completion record reconstructed with approval link.
    {
      const { root, req } = seed("yes");
      const done = reconcileInterruptedRepairs(new Ledger(root, root), () => true);
      expect(done).toEqual(["REP-gate:verify-1"]);
      const reloaded = new Ledger(root, root);
      expect(reloaded.changes).toHaveLength(1);
      expect(reloaded.changes[0]).toMatchObject({ repair: "REP-gate:verify-1", approval: req.id, proposedBy: { model: "m1", endpoint: "e1" } });
      expect(reloaded.obligations["gate:verify"].pendingRepair).toBeUndefined();
    }
    // Not applied: no completed record, in-progress marker discarded.
    {
      const { root } = seed("yes");
      expect(reconcileInterruptedRepairs(new Ledger(root, root), () => false)).toEqual([]);
      const reloaded = new Ledger(root, root);
      expect(reloaded.changes).toEqual([]);
      expect((reloaded.obligations["gate:verify"].pendingRepair as never as { applying?: unknown } | undefined)?.applying).toBeUndefined();
    }
    // Refused: no completed record even if a check would pass.
    {
      const { root } = seed("no");
      expect(reconcileInterruptedRepairs(new Ledger(root, root), () => true)).toEqual([]);
      expect(new Ledger(root, root).changes).toEqual([]);
    }
  });

  it("agent:model-identity stays open while an application awaits reconciliation", () => {
    const { dir, root } = bundle();
    const ledger = new Ledger(root, root);
    const req = ledger.requestApproval("apply_repair", "Apply repair REP-x");
    ledger.decideApproval(req.id, "yes");
    const ob = ledger.obligation("gate:verify");
    ob.pendingRepair = { id: "REP-x", obligation: "gate:verify", diff: "d", rationale: "r", proposedAt: new Date().toISOString(), proposedBy: { model: "m", endpoint: "e" }, applying: { approval: req.id, startedAt: new Date().toISOString() } } as never;
    ledger.save("applying");
    let r = evaluate(loadContext(dir, root), "agent:model-identity");
    expect(r.ok).toBe(false);
    expect(r.detail).toMatch(/reconcil/);
    ledger.recordChange({ repair: "REP-x", obligation: "gate:verify", approval: req.id, proposedBy: { model: "m", endpoint: "e" }, appliedAt: new Date().toISOString() });
    r = evaluate(loadContext(dir, root), "agent:model-identity");
    expect(r.ok).toBe(true);
  });

  it("repair identity comes from the producing model instance, not the config", () => {
    const faux = setupFauxModel([fauxAssistantMessage("scripted")]);
    expect(repairIdentity(faux, { model: "cfg-model", endpoint: "http://cfg" })).toEqual({ model: "faux-stub", endpoint: "recorded stub (no endpoint)" });
    const identified = { identity: { model: "m1", endpoint: "e1" }, async ask() { return ""; } };
    expect(repairIdentity(identified as never, { model: "cfg-model", endpoint: "http://cfg" })).toEqual({ model: "m1", endpoint: "e1" });
    const plain = { async ask() { return ""; } };
    expect(repairIdentity(plain, { model: "cfg-model", endpoint: "http://cfg" })).toEqual({ model: "cfg-model", endpoint: "http://cfg" });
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

  it("dependency review is bound to the bundled project when bundle identity is available", () => {
    const { dir, root } = bundle();
    const proj = join(dir, "project");
    mkdirSync(proj);
    writeFileSync(join(proj, "Cargo.lock"), "name = \"demo\"\nversion = 1\n");
    writeFileSync(join(proj, "Cargo.toml"), "[package]\nname = \"demo\"\n");
    const other = mkdtempSync(join(tmpdir(), "fva-other-proj-"));
    writeFileSync(join(other, "Cargo.lock"), "name = \"other\"\n");
    writeFileSync(join(other, "Cargo.toml"), "[package]\nname = \"other\"\n");
    const tools = ["cargo-audit", "cargo-deny", "cargo-vet"].map((t) => ({ tool: t, ran: true, detail: "exit 0" }));
    const write = (r: unknown) => {
      mkdirSync(join(root, ".fva"), { recursive: true });
      writeFileSync(join(root, ".fva", "supply-chain.json"), JSON.stringify(r));
    };
    // A clean report produced for a different project must not meet GEN-10.
    write({ tools, findings: [], dependencyComponents: dependencyComponents(other) });
    let r = evaluate(loadContext(dir, root), "dependency-review");
    expect(r.ok).toBe(false);
    expect(r.detail).toMatch(/different|not bound/);
    // A legacy report with no fingerprint is untrusted when identity exists.
    write({ tools, findings: [] });
    r = evaluate(loadContext(dir, root), "dependency-review");
    expect(r.ok).toBe(false);
    expect(r.detail).toMatch(/not bound/);
    // A legacy string-fingerprint-only report is likewise not bound
    // (components cannot be verified from the combined string alone).
    write({ tools, findings: [], dependencyFingerprint: dependencyFingerprint(proj) });
    r = evaluate(loadContext(dir, root), "dependency-review");
    expect(r.ok).toBe(false);
    expect(r.detail).toMatch(/not bound/);
    // A report with components matching this bundled project meets it.
    write({ tools, findings: [], dependencyComponents: dependencyComponents(proj) });
    r = evaluate(loadContext(dir, root), "dependency-review");
    expect(r.ok).toBe(true);
  });

  it("governing ancestor Cargo.lock is fingerprinted for member projects", () => {
    const ws = mkdtempSync(join(tmpdir(), "fva-ws-"));
    writeFileSync(join(ws, "Cargo.lock"), "lock-v1\n");
    const member = join(ws, "crates", "demo");
    mkdirSync(member, { recursive: true });
    writeFileSync(join(member, "Cargo.toml"), "[package]\nname=\"demo\"\n");
    mkdirSync(join(ws, ".git"));
    const comps = dependencyComponents(member);
    expect(comps.lock).toBe(createHash("sha256").update("lock-v1\n").digest("hex"));
    expect(comps.lock).toBe(dependencyComponents(ws).lock);
    // Bundle side: export copies the governing lock to project/Cargo.lock,
    // so a member-project report now matches the bundled fingerprint.
    const { dir, root } = bundle();
    const proj = join(dir, "project");
    mkdirSync(proj);
    writeFileSync(join(proj, "Cargo.lock"), "lock-v1\n");
    writeFileSync(join(proj, "Cargo.toml"), "[package]\nname=\"demo\"\n");
    const tools = ["cargo-audit", "cargo-deny", "cargo-vet"].map((t) => ({ tool: t, ran: true, detail: "exit 0" }));
    mkdirSync(join(root, ".fva"), { recursive: true });
    writeFileSync(join(root, ".fva", "supply-chain.json"), JSON.stringify({ tools, findings: [], dependencyComponents: comps }));
    expect(evaluate(loadContext(dir, root), "dependency-review").ok).toBe(true);
  });

  it("cargo-vet config/audits are fingerprint components; changed inputs are rejected", () => {
    const proj = mkdtempSync(join(tmpdir(), "fva-vet-"));
    writeFileSync(join(proj, "Cargo.toml"), "[package]\nname=\"demo\"\n");
    const store = join(proj, "supply-chain");
    mkdirSync(store);
    writeFileSync(join(store, "config.toml"), "version = 1\n");
    writeFileSync(join(store, "audits.toml"), "audits = []\n");
    const before = dependencyComponents(proj);
    expect(before["vet-config"]).toBe(createHash("sha256").update("version = 1\n").digest("hex"));
    expect(before["vet-audits"]).toBe(createHash("sha256").update("audits = []\n").digest("hex"));
    expect(() => assertDependencyComponentsUnchanged(before, before)).not.toThrow();
    writeFileSync(join(store, "audits.toml"), "audits = ['x']\n");
    const after = dependencyComponents(proj);
    expect(after["vet-audits"]).not.toBe(before["vet-audits"]);
    expect(() => assertDependencyComponentsUnchanged(before, after)).toThrow(/changed/);
  });
});

