/**
 * Assurance views over an evidence bundle (issues #8 and #9).
 *
 * - Compliance matrix: a standard is described as data (profiles/*.json:
 *   objective identifiers, our own summaries, the evidence each needs).
 *   Each objective renders as met, open or n/a (with a declared reason),
 *   linked to the bundle files that meet it, by SHA-256. A view, never a
 *   compliance claim.
 * - Assurance case: the bundle as a GSN argument. Claims per requirement,
 *   a strategy per evidence label, solutions linked to evidence by hash.
 *   Claims built here are drafts: a claim is developed only once a named
 *   person approved it, and goes stale as soon as any evidence it was
 *   approved on changes.
 */
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { dependencyComponents } from "./supplychain.js";

// ---------- evidence context ----------

export interface EvidenceFile {
  path: string;
  sha256: string;
}

export interface EvidenceContext {
  bundleDir: string;
  /** Project root holding .fva/ (ledger, supply-chain) and assurance/. */
  root: string | null;
  receipt: Receipt | null;
  manifest: Record<string, unknown> | null;
  diffRun: { summary?: { equal: number; diverged: number; oracle_failed: number }; run_id?: string; cases?: Array<{ case_id: string; requirement?: string | null; result: { differential: { outcome: string } } }> } | null;
  supplyChain: SupplyChainReport | null;
  ledger: { approvals?: Array<{ id: string; action: string; decision?: string; decidedAt?: string }>; changes?: Array<{ repair: string; proposedBy?: unknown }>; obligations?: Record<string, { pendingRepair?: { id: string; applying?: unknown } }> } | null;
  files: Map<string, EvidenceFile>;
  na: Record<string, string>;
  /** SBOM parsed from the same snapshot bytes that were hashed at load. */
  sbom?: { components?: unknown[]; metadata?: { properties?: Array<{ value: string }> } } | null;
}

export interface Receipt {
  title?: string;
  requirements: Array<{ id: string; summary?: string; evidence?: string | null; where?: string[] }>;
  register: Array<Record<string, unknown>>;
  run?: { gates?: Array<{ gate: string; status: string; summary?: string }> };
}

export interface SupplyChainReport {
  tools: Array<{ tool: string; ran: boolean; detail: string }>;
  findings: Array<{ tool: string; id: string; package?: string; severity?: string; message: string; exception?: { reason: string; reviewed_by?: string | null } }>;
  /** Combined fingerprint of the dependency inputs (legacy string form). */
  dependencyFingerprint?: string;
  /** Per-component fingerprints (lock/manifest/deny/vet-*) the review ran
   *  against; the binding to a bundle is verified component-wise. */
  dependencyComponents?: Record<string, string>;
}

function readJson<T>(path: string): T | null {
  try {
    return existsSync(path) ? (JSON.parse(readFileSync(path, "utf-8").replace(/^\uFEFF/, "")) as T) : null;
  } catch {
    return null;
  }
}

function parseSnapshot<T>(text: string | undefined): T | null {
  if (text === undefined) return null;
  try {
    return JSON.parse(text.replace(/^\uFEFF/, "")) as T;
  } catch {
    return null;
  }
}

/** Load what the views read. Missing pieces stay missing: never invented.
 *  Every file is read exactly once: its bytes are hashed for the seal
 *  check AND parsed from that same snapshot, so one evaluation can never
 *  mix two versions of a file. */
export function loadContext(bundleDir: string, root: string | null = null): EvidenceContext {
  const files = new Map<string, EvidenceFile>();
  const texts = new Map<string, string>();
  const note = (rel: string, abs: string) => {
    if (!existsSync(abs)) return;
    const bytes = readFileSync(abs);
    files.set(rel, { path: rel, sha256: createHash("sha256").update(bytes).digest("hex") });
    texts.set(rel, bytes.toString("utf-8"));
  };
  for (const f of ["receipt.json", "manifest.json", "sbom.cdx.json", "provenance.intoto.json", "replay.sh", "diff/diff-run.json"]) {
    note(f, join(bundleDir, f));
  }
  const resultsDir = join(bundleDir, "results");
  if (existsSync(resultsDir)) {
    for (const f of readdirSync(resultsDir)) if (f.endsWith(".json")) note(`results/${f}`, join(resultsDir, f));
  }
  if (root) {
    note(".fva/supply-chain.json", join(root, ".fva", "supply-chain.json"));
    note(".fva/ledger/state.json", join(root, ".fva", "ledger", "state.json"));
    note(".fva/guard-log.jsonl", join(root, ".fva", "guard-log.jsonl"));
  }
  const naText = root && existsSync(join(root, "assurance", "na.json")) ? readFileSync(join(root, "assurance", "na.json"), "utf-8") : undefined;
  return {
    bundleDir,
    root,
    receipt: parseSnapshot<Receipt>(texts.get("receipt.json")),
    manifest: parseSnapshot<Record<string, unknown>>(texts.get("manifest.json")),
    diffRun: parseSnapshot(texts.get("diff/diff-run.json")),
    supplyChain: root ? parseSnapshot<SupplyChainReport>(texts.get(".fva/supply-chain.json")) : null,
    ledger: root ? parseSnapshot(texts.get(".fva/ledger/state.json")) : null,
    files,
    na: parseSnapshot<Record<string, string>>(naText) ?? {},
    sbom: parseSnapshot(texts.get("sbom.cdx.json")),
  };
}

// ---------- selectors ----------

export interface SelectorResult {
  selector: string;
  ok: boolean;
  detail: string;
  evidence: EvidenceFile[];
}

const ev = (ctx: EvidenceContext, ...paths: string[]) =>
  paths.map((p) => ctx.files.get(p)).filter((x): x is EvidenceFile => !!x);

/** Files loadContext can load from a bundle (plus results/*.json). Sealed
 *  entries outside this set (project/**, ...) are never loaded by the TS
 *  views, so their absence is not an integrity problem here. */
const LOADABLE_FILES = new Set(["receipt.json", "sbom.cdx.json", "provenance.intoto.json", "replay.sh", "diff/diff-run.json"]);
const loadable = (rel: string): boolean =>
  LOADABLE_FILES.has(rel) || (/^results\/[^/]+\.json$/.test(rel));

/** Problems found when checking the loaded bundle files against
 *  manifest.hashes. Empty when there is no hashes map (legacy bundles and
 *  synthetic in-memory contexts keep their previous behaviour) or when
 *  every loaded bundle file matches its sealed hash. A sealed loadable
 *  file that is missing from the bundle is a problem too (fva-mcp replay
 *  rejects it), as is a loaded file absent from the manifest. Files
 *  outside the bundle (.fva/...) and manifest.json itself (never hashed)
 *  are skipped. */
export function bundleIntegrityProblems(ctx: EvidenceContext): string[] {
  const hashes = ctx.manifest?.["hashes"];
  if (!hashes || typeof hashes !== "object" || Array.isArray(hashes)) {
    // A format-3 manifest without a usable hashes map is not legacy:
    // replay cannot verify it, so selectors must stay open. Actual
    // legacy bundles (format < 3, or no manifest at all — synthetic
    // contexts) keep the empty fallback.
    return ctx.manifest?.["format_version"] === 3 ? ["manifest declares format 3 but its hashes map is missing or malformed"] : [];
  }
  const sealed = hashes as Record<string, unknown>;
  const problems: string[] = [];
  for (const [rel, want] of Object.entries(sealed)) {
    const f = ctx.files.get(rel);
    if (f) {
      // Any digest that is not exactly the computed one (including
      // non-strings like null) fails: it cannot match by construction.
      if (want !== f.sha256) problems.push(`${rel} changed since export`);
    } else if (loadable(rel)) {
      problems.push(`${rel} listed in the manifest but missing`);
    }
  }
  for (const rel of ctx.files.keys()) {
    if (rel.startsWith(".fva/") || rel === "manifest.json") continue;
    if (!(rel in sealed)) problems.push(`${rel} is not in the manifest hashes`);
  }
  return problems;
}

/** Evaluate one evidence selector against the context. */
export function evaluate(ctx: EvidenceContext, selector: string): SelectorResult {
  const r = (ok: boolean, detail: string, evidence: EvidenceFile[] = []) => ({ selector, ok, detail, evidence });
  const [kind, arg] = selector.split(":", 2);
  // A bundle whose loaded files no longer match manifest.hashes cannot
  // mark anything met: fva-mcp replay would reject it as tampered.
  const integrity = bundleIntegrityProblems(ctx);
  const unsealed = () => (integrity.length ? `bundle integrity unverified (${integrity.join("; ")}); selector left open` : null);
  switch (kind) {
    case "gate": {
      const bad = unsealed();
      if (bad) return r(false, bad, ev(ctx, "receipt.json"));
      const g = ctx.receipt?.run?.gates?.find((x) => x.gate === arg);
      if (!g) return r(false, `no ${arg} gate result in the receipt (export with --with-results)`);
      const files = ev(ctx, "receipt.json", `results/${arg}.json`);
      return r(g.status === "pass", `${arg}: ${g.status}${g.summary ? ` (${g.summary})` : ""}`, files);
    }
    case "requirements": {
      const badReq = unsealed();
      if (badReq) return r(false, badReq, ev(ctx, "receipt.json"));
      const reqs = ctx.receipt?.requirements ?? [];
      if (!reqs.length) return r(false, "no requirements in the receipt");
      const unlabelled = reqs.filter((q) => !q.evidence);
      return r(!unlabelled.length, unlabelled.length ? `unlabelled: ${unlabelled.map((q) => q.id).join(", ")}` : `${reqs.length} requirements, each labelled`, ev(ctx, "receipt.json"));
    }
    case "register": {
      const badReg = unsealed();
      if (badReg) return r(false, badReg, ev(ctx, "receipt.json"));
      if (!ctx.receipt) return r(false, "no receipt");
      const pending = ctx.receipt.register.filter((e) => !String(e["signoff"] ?? e["sign_off"] ?? "").trim() || /pending/i.test(String(e["signoff"] ?? e["sign_off"])));
      return r(!pending.length, `${ctx.receipt.register.length} register entries, ${pending.length} not signed off`, ev(ctx, "receipt.json"));
    }
    case "replay": {
      const hashes = ctx.manifest?.["hashes"];
      const ok = !!ctx.files.get("replay.sh") && !!hashes;
      return r(ok, ok ? "replay.sh with sealed file hashes (fva-mcp replay checks them)" : "bundle lacks replay.sh or manifest hashes (format < 3)", ev(ctx, "replay.sh", "manifest.json"));
    }
    case "toolchain": {
      const rev = ctx.manifest?.["toolchain_revision"];
      return r(typeof rev === "string", typeof rev === "string" ? `toolchain ${rev}` : "no toolchain revision in the manifest", ev(ctx, "manifest.json"));
    }
    case "sbom": {
      const badSbom = unsealed();
      if (badSbom) return r(false, badSbom, ev(ctx, "sbom.cdx.json"));
      const f = ctx.files.get("sbom.cdx.json");
      if (!f) return r(false, "no SBOM in the bundle");
      const sbom = ctx.sbom ?? readJson<{ components?: unknown[]; metadata?: { properties?: Array<{ value: string }> } }>(join(ctx.bundleDir, "sbom.cdx.json"));
      const notes = (sbom?.metadata?.properties ?? []).map((p) => p.value);
      return r(true, `${sbom?.components?.length ?? 0} components${notes.length ? `; note: ${notes.join("; ")}` : ""}`, [f]);
    }
    case "provenance": {
      const badProv = unsealed();
      if (badProv) return r(false, badProv, ev(ctx, "provenance.intoto.json"));
      const f = ctx.files.get("provenance.intoto.json");
      if (!f) return r(false, "no provenance in the bundle");
      if (arg === "signed") return r(false, "provenance is unsigned (SLSA Build L1 at most); signing is not implemented", [f]);
      return r(true, "SLSA v1 provenance (unsigned)", [f]);
    }
    case "diff": {
      const badDiff = unsealed();
      if (badDiff) return r(false, badDiff, ev(ctx, "diff/diff-run.json"));
      const d = ctx.diffRun;
      if (!d?.summary) return r(false, "no differential run in the bundle (fva diff)");
      const s = d.summary;
      return r(s.diverged === 0 && s.oracle_failed === 0, `${d.run_id ?? "run"}: ${s.equal} equal, ${s.diverged} diverged, ${s.oracle_failed} oracle-failed`, ev(ctx, "diff/diff-run.json"));
    }
    case "dependency-review": {
      const sc = ctx.supplyChain;
      if (!sc) return r(false, "no dependency review (fva supply-chain)");
      // Bind the (live, root-level) report to this bundle: when the bundle
      // carries its project, the report's dependency fingerprint must
      // match the bundled dependency files. A clean report written for
      // another project — or a legacy report with no fingerprint — must
      // not mark this bundle's objective met. Bundles without a project
      // copy carry no identity to check against and keep legacy behaviour.
      const bundledProject = join(ctx.bundleDir, "project");
      if (existsSync(bundledProject)) {
        const files = ev(ctx, ".fva/supply-chain.json");
        const comps = sc.dependencyComponents;
        if (!comps) {
          return r(false, "dependency review is not bound to this bundle: the report has no dependency components (legacy report; re-run fva supply-chain)", files);
        }
        // Compare only components the bundle actually contains (the
        // governing lock is bundled at project/Cargo.lock; vet-store
        // files are compared when the bundle carries them).
        const bundled = dependencyComponents(bundledProject);
        for (const [name, want] of Object.entries(bundled)) {
          if (comps[name] !== want) {
            return r(false, `dependency review was produced for a different project/dependency set than this bundle (component "${name}" differs; not bound to the bundled project)`, files);
          }
        }
      }
      const missing = sc.tools.filter((t) => !t.ran).map((t) => `${t.tool} (${t.detail})`);
      // Warnings (cargo-deny duplicate versions) are listed, not blocking.
      const open = sc.findings.filter((f) => f.severity !== "warning" && !f.exception?.reviewed_by);
      const ok = !missing.length && !open.length;
      const parts = [`${sc.findings.length} finding(s), ${open.length} blocking without a reviewed exception`];
      if (missing.length) parts.push(`not run: ${missing.join(", ")}`);
      return r(ok, parts.join("; "), ev(ctx, ".fva/supply-chain.json"));
    }
    case "agent": {
      const L = ctx.ledger;
      if (!L) return r(false, "no ledger (.fva/ledger/state.json)");
      const files = ev(ctx, ".fva/ledger/state.json");
      if (arg === "approval-log") {
        const a = L.approvals ?? [];
        const undecided = a.filter((x) => !x.decidedAt);
        return r(!undecided.length, `${a.length} approval request(s), ${undecided.length} undecided (default no)`, files);
      }
      if (arg === "model-identity") {
        const c = L.changes ?? [];
        const anon = c.filter((x) => !x.proposedBy);
        // An application interrupted between patching and recording stays
        // open until the loop reconciles it: success must not be reported
        // while its audit record is missing.
        const completed = new Set(c.map((x) => x.repair));
        const unresolved = Object.values(L.obligations ?? {}).filter(
          (o) => o.pendingRepair?.applying !== undefined && !completed.has(o.pendingRepair.id),
        ).length;
        const ok = !anon.length && !unresolved;
        const detail = `${c.length} applied change(s), ${anon.length} without model/endpoint identity${unresolved ? `; ${unresolved} interrupted application(s) awaiting reconciliation` : ""}`;
        return r(ok, detail, files);
      }
      if (arg === "guard-log") {
        const g = ctx.files.get(".fva/guard-log.jsonl");
        return r(!!g, g ? "guard-hook refusal log present" : "no guard-hook log (.fva/guard-log.jsonl): FVA does not ship a guard hook yet", g ? [g] : []);
      }
      return r(false, `unknown agent selector ${arg}`);
    }
    default:
      return r(false, `unknown selector ${selector}`);
  }
}

// ---------- compliance matrix ----------

export interface Profile {
  id: string;
  title: string;
  standard: string;
  note: string;
  objectives: Array<{ id: string; title: string; summary: string; evidence: string[] }>;
}

export interface MatrixRow {
  objective: string;
  title: string;
  summary: string;
  status: "met" | "open" | "n/a";
  reason?: string;
  results: SelectorResult[];
}

export function loadProfile(profilesDir: string, id: string): Profile {
  const p = join(profilesDir, `${id}.json`);
  if (!existsSync(p)) throw new Error(`no profile ${id} in ${profilesDir}`);
  return JSON.parse(readFileSync(p, "utf-8")) as Profile;
}

export function matrix(ctx: EvidenceContext, profile: Profile): MatrixRow[] {
  return profile.objectives.map((o) => {
    const results = o.evidence.map((s) => evaluate(ctx, s));
    const na = ctx.na[`${profile.id}:${o.id}`];
    const status = na ? "n/a" : results.every((x) => x.ok) ? "met" : "open";
    return { objective: o.id, title: o.title, summary: o.summary, status, reason: na, results };
  });
}

const cell = (s: string) => s.replace(/\|/g, "\\|").replace(/\n/g, " ");

export function matrixMarkdown(profile: Profile, rows: MatrixRow[]): string {
  const count = (s: string) => rows.filter((r) => r.status === s).length;
  const out = [
    `# ${profile.title}`,
    "",
    `Standard: ${profile.standard}. ${count("met")} met, ${count("open")} open, ${count("n/a")} n/a.`,
    "",
    `> ${profile.note}`,
    "",
    "| Objective | Status | Evidence | Detail |",
    "|---|---|---|---|",
  ];
  for (const r of rows) {
    const evidence = [...new Map(r.results.flatMap((x) => x.evidence).map((e) => [e.path, e])).values()]
      .map((e) => `\`${e.path}\` (sha256 ${e.sha256.slice(0, 12)})`)
      .join("<br>");
    const detail = r.status === "n/a" ? `n/a: ${r.reason}` : r.results.map((x) => `${x.ok ? "✓" : "✗"} ${x.selector}: ${x.detail}`).join("<br>");
    out.push(`| **${r.objective}** ${cell(r.title)} | ${r.status} | ${evidence || "none"} | ${cell(detail)} |`);
  }
  return out.join("\n") + "\n";
}

export function matrixCsv(profile: Profile, rows: MatrixRow[]): string {
  const q = (s: string) => `"${s.replace(/"/g, '""')}"`;
  const lines = ["profile,objective,title,status,reason,selectors,evidence"];
  for (const r of rows) {
    lines.push(
      [
        profile.id,
        r.objective,
        r.title,
        r.status,
        r.reason ?? "",
        r.results.map((x) => `${x.ok ? "ok" : "open"} ${x.selector}: ${x.detail}`).join("; "),
        [...new Set(r.results.flatMap((x) => x.evidence.map((e) => `${e.path}@sha256:${e.sha256}`)))].join("; "),
      ]
        .map((x) => q(String(x)))
        .join(","),
    );
  }
  return lines.join("\n") + "\n";
}

// ---------- GSN assurance case ----------

export type GsnType = "goal" | "strategy" | "solution" | "context" | "assumption";
export type GsnStatus = "developed" | "undeveloped" | "stale";

export interface GsnNode {
  id: string;
  type: GsnType;
  text: string;
  status?: GsnStatus;
  evidence?: EvidenceFile;
  approvedBy?: string;
}

export interface Gsn {
  format: "fva-gsn";
  format_version: 1;
  title: string;
  nodes: GsnNode[];
  links: Array<{ from: string; to: string; kind: "supportedBy" | "inContextOf" }>;
}

export interface ClaimApproval {
  approved_by: string;
  approved_at: string;
  /** Evidence path -> sha256 at approval time. */
  evidence: Record<string, string>;
}

export function approvalsPath(root: string): string {
  return join(root, "assurance", "approvals.json");
}

export function readApprovals(root: string | null): Record<string, ClaimApproval> {
  if (!root) return {};
  return readJson<{ claims?: Record<string, ClaimApproval> }>(approvalsPath(root))?.claims ?? {};
}

/** Clean-diff condition, recomputed from the cases themselves (never
 *  trusting the summary alone): summary must claim clean AND no case may
 *  be non-equal. */
function diffRunClean(ctx: EvidenceContext): boolean {
  const d = ctx.diffRun;
  if (!d) return false;
  const s = d.summary;
  if (s && (s.diverged > 0 || s.oracle_failed > 0)) return false;
  return !(d.cases ?? []).some((c) => c.result?.differential?.outcome !== "equal");
}

/** Build the argument. Every goal is a draft until approved. */
export function buildGsn(ctx: EvidenceContext): Gsn {
  const nodes: GsnNode[] = [];
  const links: Gsn["links"] = [];
  const approvals = readApprovals(ctx.root);
  const title = ctx.receipt?.title ?? "project";
  const receipt = ctx.files.get("receipt.json");

  // Statuses are assigned after the whole graph exists (below), because a
  // parent claim's approval fingerprint covers its descendants' evidence,
  // which is only built further down.
  const claim = (id: string, text: string, _supports: EvidenceFile[]) => {
    nodes.push({ id, type: "goal", text, status: "undeveloped" });
  };
  const solution = (id: string, text: string, e: EvidenceFile | undefined, parent: string) => {
    nodes.push({ id, type: "solution", text, evidence: e });
    links.push({ from: parent, to: id, kind: "supportedBy" });
  };

  claim("G0", `${title} meets its requirements`, receipt ? [receipt] : []);
  nodes.push({ id: "C0", type: "context", text: `Requirements and evidence labels as recorded in receipt.json${receipt ? ` (sha256 ${receipt.sha256.slice(0, 12)})` : ""}` });
  links.push({ from: "G0", to: "C0", kind: "inContextOf" });

  const reqs = ctx.receipt?.requirements ?? [];
  const byLabel = new Map<string, typeof reqs>();
  for (const q of reqs) byLabel.set(q.evidence ?? "unlabelled", [...(byLabel.get(q.evidence ?? "unlabelled") ?? []), q]);
  const gates = new Map((ctx.receipt?.run?.gates ?? []).map((g) => [g.gate, g]));
  const gateFile = (g: string) => ctx.files.get(`results/${g}.json`) ?? receipt;

  for (const [label, items] of [...byLabel].sort(([a], [b]) => a.localeCompare(b))) {
    const sid = `S-${label}`;
    const how: Record<string, string> = {
      proved: "Argue over formal proof by the pinned prover (verify gate) and contract binding",
      tested: "Argue over tests that cite each requirement, and differential runs against the legacy oracle",
      assumed: "Argue over signed-off register entries (assumptions, not evidence of correctness)",
    };
    nodes.push({ id: sid, type: "strategy", text: how[label] ?? `Requirements labelled ${label}: no argument strategy` });
    links.push({ from: "G0", to: sid, kind: "supportedBy" });
    for (const q of items) {
      const gid = `G-${q.id}`;
      const support: EvidenceFile[] = [];
      const sols: Array<[string, string, EvidenceFile | undefined]> = [];
      const gate = label === "proved" ? "verify" : label === "tested" ? "test" : "escape-hatch";
      const g = gates.get(gate);
      if (g?.status === "pass") {
        const f = gateFile(gate);
        sols.push([`Sn-${q.id}-${gate}`, `${gate} gate: ${g.summary ?? "pass"}`, f]);
        if (f) support.push(f);
      }
      for (const c of ctx.diffRun?.cases ?? []) {
        // Differential evidence is `tested` evidence only: it must never
        // be the sole support of a `proved` requirement's claim.
        if (label === "tested" && c.requirement === q.id && c.result.differential.outcome === "equal") {
          const f = ctx.files.get("diff/diff-run.json");
          sols.push([`Sn-${q.id}-diff-${c.case_id}`, `fva diff case ${c.case_id}: equal to the legacy oracle (tested)`, f]);
          if (f && !support.includes(f)) support.push(f);
        }
      }
      claim(gid, `${q.id}: ${q.summary ?? ""}`.trim(), support);
      links.push({ from: sid, to: gid, kind: "supportedBy" });
      for (const [id, text, f] of sols) solution(id, text, f, gid);
    }
  }

  // Port pattern: equivalence to the legacy system, when a diff run exists.
  if (ctx.diffRun) {
    const dr = ctx.files.get("diff/diff-run.json");
    const s = ctx.diffRun.summary;
    claim("G-EQ", "The new code is equivalent to the legacy system it replaces", dr ? [dr] : []);
    links.push({ from: "G0", to: "G-EQ", kind: "supportedBy" });
    nodes.push({ id: "S-EQ", type: "strategy", text: "Argue over differential evidence, platform-hazard analysis and proofs" });
    links.push({ from: "G-EQ", to: "S-EQ", kind: "supportedBy" });
    nodes.push({ id: "A-EQ", type: "assumption", text: "The declared diff normalisers only remove differences that do not matter (each is listed with its reason in the run)" });
    links.push({ from: "G-EQ", to: "A-EQ", kind: "inContextOf" });
    claim("G-EQ-diff", `Differential runs are clean${s ? ` (${s.equal} equal, ${s.diverged} diverged, ${s.oracle_failed} oracle-failed)` : ""}`, dr && diffRunClean(ctx) ? [dr] : []);
    links.push({ from: "S-EQ", to: "G-EQ-diff", kind: "supportedBy" });
    if (dr) solution("Sn-EQ-diff", `fva diff run ${ctx.diffRun.run_id ?? ""}`, dr, "G-EQ-diff");
    claim("G-EQ-hazard", "Platform hazards of the move (AIX to Linux) are analysed (safety-analysis-toolkit#12)", []);
    links.push({ from: "S-EQ", to: "G-EQ-hazard", kind: "supportedBy" });
    const v = gates.get("verify");
    const vf = v?.status === "pass" ? gateFile("verify") : undefined;
    claim("G-EQ-proofs", "The ported core meets its locked specs", vf ? [vf] : []);
    links.push({ from: "S-EQ", to: "G-EQ-proofs", kind: "supportedBy" });
    if (vf) solution("Sn-EQ-proofs", `verify gate: ${v?.summary ?? "pass"}`, vf, "G-EQ-proofs");
  }

  const gsn: Gsn = { format: "fva-gsn", format_version: 1, title, nodes, links };
  // Assign approval statuses against each claim's full approval evidence
  // (descendants and requirement definitions included). A saved approval
  // whose evidence no longer matches — including when the current support
  // has become empty — is stale; a claim never approved stays undeveloped.
  for (const n of nodes) {
    if (n.type !== "goal") continue;
    const a = approvals[n.id];
    n.approvedBy = a?.approved_by;
    if (!a) {
      n.status = "undeveloped";
    } else {
      const now = Object.fromEntries(expandedEvidence(ctx, gsn, n.id).map((e) => [e.path, e.sha256]));
      const same =
        Object.keys(now).length > 0 &&
        Object.keys(a.evidence).length === Object.keys(now).length &&
        Object.entries(a.evidence).every(([p, h]) => now[p] === h);
      n.status = same ? "developed" : "stale";
    }
  }
  return gsn;
}

/** The evidence an approval of `claimId` actually covers: its solutions'
 *  files, every descendant solution's files (so G0/G-EQ go stale when
 *  differential or verification evidence changes), the receipt for G0,
 *  and — for requirement claims with real support — a fingerprint of the
 *  requirement definition itself (so rewording a requirement in the
 *  receipt invalidates its approval). */
function expandedEvidence(ctx: EvidenceContext, gsn: Gsn, claimId: string): EvidenceFile[] {
  // A nonclean run stays visible in the graph for diagnosis but is not
  // approval evidence for the "runs are clean" claim.
  if (claimId === "G-EQ-diff" && !diffRunClean(ctx)) return [];
  const out = new Map<string, EvidenceFile>();
  const visit = (id: string, seen: Set<string>) => {
    if (seen.has(id)) return;
    seen.add(id);
    for (const l of gsn.links) {
      if (l.from !== id || l.kind !== "supportedBy") continue;
      const n = gsn.nodes.find((x) => x.id === l.to);
      if (!n) continue;
      if (n.type === "solution") {
        if (n.evidence) out.set(n.evidence.path, n.evidence);
      } else {
        visit(n.id, seen);
      }
    }
  };
  visit(claimId, new Set());
  if (claimId === "G0") {
    const r = ctx.files.get("receipt.json");
    if (r) out.set(r.path, r);
  }
  if (!out.size) return [];
  const parents = new Set(["G0", "G-EQ", "G-EQ-diff", "G-EQ-hazard", "G-EQ-proofs"]);
  if (!parents.has(claimId) && claimId.startsWith("G-")) {
    const req = ctx.receipt?.requirements?.find((q) => q.id === claimId.slice(2));
    if (req) {
      const path = `receipt.json#requirements/${req.id}`;
      out.set(path, { path, sha256: createHash("sha256").update(JSON.stringify(req)).digest("hex") });
    }
  }
  return [...out.values()];
}

/** Canonical fingerprint of an evidence path->sha256 map. */
export function evidenceFingerprint(evidence: Record<string, string>): string {
  const h = createHash("sha256");
  for (const p of Object.keys(evidence).sort()) {
    h.update(p);
    h.update("\0");
    h.update(evidence[p]);
    h.update("\0");
  }
  return h.digest("hex");
}

/** The approval evidence for a claim in a fresh argument (see
 *  expandedEvidence). Used to bind approval requests to evidence hashes. */
export function claimApprovalEvidence(ctx: EvidenceContext, claimId: string): EvidenceFile[] {
  return expandedEvidence(ctx, buildGsn(ctx), claimId);
}

/** The evidence directly under a claim: its own solutions' files.
 *  (Approval records use the wider claimApprovalEvidence fingerprint.) */
export function claimEvidence(gsn: Gsn, claimId: string): EvidenceFile[] {
  const out = new Map<string, EvidenceFile>();
  for (const l of gsn.links) {
    if (l.from !== claimId || l.kind !== "supportedBy") continue;
    const n = gsn.nodes.find((x) => x.id === l.to);
    if (n?.type === "solution" && n.evidence) out.set(n.evidence.path, n.evidence);
  }
  return [...out.values()];
}

/** Record a named person's approval of a claim on its current evidence.
 *  When `expectedEvidenceFingerprint` is given (from the approval request
 *  the person decided), the current evidence must match it exactly —
 *  otherwise the decision covered different evidence and a fresh one is
 *  required. */
export function recordClaimApproval(
  root: string,
  ctx: EvidenceContext,
  claimId: string,
  by: string,
  opts: { expectedEvidenceFingerprint?: string } = {},
): ClaimApproval {
  const gsn = buildGsn(ctx);
  if (!gsn.nodes.some((n) => n.id === claimId && n.type === "goal")) throw new Error(`no claim ${claimId} in the argument`);
  const evidence = expandedEvidence(ctx, gsn, claimId);
  if (!evidence.length) throw new Error(`${claimId} has no evidence to approve: it stays undeveloped`);
  if (opts.expectedEvidenceFingerprint && opts.expectedEvidenceFingerprint !== evidenceFingerprint(Object.fromEntries(evidence.map((e) => [e.path, e.sha256])))) {
    throw new Error(`${claimId}: evidence changed since the approval request was made; a fresh decision is required`);
  }
  const p = approvalsPath(root);
  const all = readJson<{ claims?: Record<string, ClaimApproval> }>(p) ?? {};
  const a: ClaimApproval = {
    approved_by: by,
    approved_at: new Date().toISOString(),
    evidence: Object.fromEntries(evidence.map((e) => [e.path, e.sha256])),
  };
  all.claims = { ...(all.claims ?? {}), [claimId]: a };
  mkdirSync(join(p, ".."), { recursive: true });
  writeFileSync(p, JSON.stringify(all, null, 2) + "\n");
  return a;
}

// ---------- SVG view ----------

const esc = (s: string) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");

/** A top-down tree layout. Status is shown in text, never colour alone. */
export function gsnSvg(gsn: Gsn): string {
  const W = 230, H = 64, GX = 20, GY = 50;
  const children = new Map<string, string[]>();
  for (const l of gsn.links) children.set(l.from, [...(children.get(l.from) ?? []), l.to]);
  const pos = new Map<string, { x: number; y: number }>();
  let col = 0;
  const place = (id: string, depth: number): number => {
    if (pos.has(id)) return pos.get(id)!.x;
    const kids = children.get(id) ?? [];
    let x: number;
    if (!kids.length) x = col++ * (W + GX);
    else {
      const xs = kids.map((k) => place(k, depth + 1));
      x = (Math.min(...xs) + Math.max(...xs)) / 2;
    }
    pos.set(id, { x, y: depth * (H + GY) });
    return x;
  };
  place("G0", 0);
  for (const n of gsn.nodes) if (!pos.has(n.id)) place(n.id, 0);
  const width = Math.max(...[...pos.values()].map((p) => p.x)) + W + 20;
  const height = Math.max(...[...pos.values()].map((p) => p.y)) + H + 20;
  const parts: string[] = [];
  for (const l of gsn.links) {
    const a = pos.get(l.from)!, b = pos.get(l.to)!;
    parts.push(`<line x1="${a.x + W / 2 + 10}" y1="${a.y + H + 10}" x2="${b.x + W / 2 + 10}" y2="${b.y + 10}" stroke="#555"${l.kind === "inContextOf" ? ' stroke-dasharray="4 3"' : ""}/>`);
  }
  for (const n of gsn.nodes) {
    const p = pos.get(n.id)!;
    const x = p.x + 10, y = p.y + 10;
    const status = n.status ? ` [${n.status.toUpperCase()}]` : "";
    const shape =
      n.type === "strategy" ? `<polygon points="${x + 12},${y} ${x + W},${y} ${x + W - 12},${y + H} ${x},${y + H}"` :
      n.type === "solution" ? `<ellipse cx="${x + W / 2}" cy="${y + H / 2}" rx="${W / 2}" ry="${H / 2}"` :
      n.type === "context" || n.type === "assumption" ? `<rect x="${x}" y="${y}" width="${W}" height="${H}" rx="24"` :
      `<rect x="${x}" y="${y}" width="${W}" height="${H}"`;
    const fill = n.status === "developed" ? "#e6f4ea" : n.status === "stale" ? "#fdecea" : n.status === "undeveloped" ? "#fff8e1" : "#f5f5f5";
    const text = `${n.id}${status}: ${n.text}`;
    const lines = text.match(/.{1,34}(\s|$)/g)?.slice(0, 4) ?? [text];
    parts.push(
      `<g role="listitem" aria-label="${esc(`${n.type} ${text}`)}">${shape} fill="${fill}" stroke="#333"${n.status === "undeveloped" ? ' stroke-dasharray="6 3"' : ""}/>` +
        lines.map((t, i) => `<text x="${x + 10}" y="${y + 16 + i * 13}" font-size="11" font-family="sans-serif">${esc(t.trim())}</text>`).join("") +
        `</g>`,
    );
  }
  return `<svg xmlns="http://www.w3.org/2000/svg" role="list" aria-label="${esc(`Assurance case: ${gsn.title}`)}" width="${width}" height="${height}" viewBox="0 0 ${width} ${height}">${parts.join("")}</svg>\n`;
}
