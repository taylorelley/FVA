/**
 * The legacy assessment (design-spec.md §3.2): point `fva assess` at a
 * repository, run zero-spec analysis (Frama-C EVA) first so early results
 * arrive within minutes, then infer candidate invariants (Daikon) and
 * falsify them (AFL++) before anyone reviews them. Every reported result
 * states its LEVEL — "absence of runtime errors" is never mistaken for
 * "functional correctness" (design-spec.md §7).
 */
import { execFileSync, spawnSync } from "node:child_process";
import {
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import { updateCandidates } from "./review.js";

export type Depth = "quick" | "standard" | "deep";

/** One EVA analysis run's parsed summary (the [eva:summary] block). */
export interface EvaSummary {
  entryPoint: string;
  source: string;
  functionsAnalyzed: number;
  functionsTotal: number;
  statementsReached: number;
  statementsTotal: number;
  alarms: number;
  /** category -> {valid, unknown, invalid, total} */
  properties: Record<string, { valid: number; unknown: number; invalid: number; total: number }>;
  provenPercent: number;
  /** The raw block, kept as evidence. */
  raw: string;
  timedOut: boolean;
  failed: boolean;
}

/** Parse the "[eva:summary] ====== ANALYSIS SUMMARY ======" block. */
export function parseEvaSummary(output: string, entryPoint: string, source: string): EvaSummary {
  const start = output.indexOf("[eva:summary]");
  const raw = start >= 0 ? output.slice(start) : output;
  const num = (re: RegExp): number => {
    const m = raw.match(re);
    return m ? parseInt(m[1], 10) : 0;
  };
  const properties: EvaSummary["properties"] = {};
  for (const line of raw.split("\n")) {
    const m = line.match(
      /^\s*(Assertions|Preconditions|Allocations|Termination|Definedness|Overflow|DivZero|MemorySafety)\s+(\d+) valid\s+(\d+) unknown\s+(\d+) invalid\s+(\d+) total/,
    );
    if (m) {
      properties[m[1]] = {
        valid: parseInt(m[2], 10),
        unknown: parseInt(m[3], 10),
        invalid: parseInt(m[4], 10),
        total: parseInt(m[5], 10),
      };
    }
  }
  return {
    entryPoint,
    source,
    functionsAnalyzed: num(/(\d+) functions analyzed/),
    functionsTotal: num(/functions analyzed \(out of (\d+)\)/),
    statementsReached: num(/(\d+) statements reached/),
    statementsTotal: num(/statements reached \(out of (\d+)\)/),
    alarms: num(/(\d+) alarms generated/),
    properties,
    provenPercent: num(/(\d+)% of the logical properties/),
    raw,
    timedOut: false,
    failed: start < 0,
  };
}

export interface EvaOptions {
  /** The library directory (with its C sources). */
  targetDir: string;
  /** Entry points to analyse (public API functions). */
  entryPoints: string[];
  /** Preprocessor include args, e.g. "-Iinclude -Isrc". */
  includeArgs: string;
  /** Extra include dirs materialised for the assessment (config headers). */
  extraIncludes?: string[];
  perRunTimeoutSecs: number;
  /** Where EVA writes its session (tmp by default). */
  framaC?: string;
}

/** Run EVA for one entry point and parse its summary. */
export function runEva(opts: EvaOptions, entryPoint: string): EvaSummary {
  const framaC = opts.framaC ?? "frama-c";
  const sources = cSources(opts.targetDir);
  const args = [
    "-eva",
    "-main", entryPoint,
    // The = form: a value starting with -I would otherwise parse as an
    // option of its own.
    `-cpp-extra-args=${buildIncludes(opts)}`,
    ...sources,
  ];
  const run = spawnSync(framaC, args, {
    cwd: opts.targetDir,
    encoding: "utf-8",
    timeout: opts.perRunTimeoutSecs * 1000,
    maxBuffer: 64 * 1024 * 1024,
  });
  if (run.error && (run.error as NodeJS.ErrnoException).code === "ETIMEDOUT") {
    return { ...emptySummary(entryPoint), timedOut: true };
  }
  const output = `${run.stdout ?? ""}${run.stderr ?? ""}`;
  return { ...parseEvaSummary(output, entryPoint, opts.targetDir), failed: run.status !== 0 && !output.includes("[eva:summary]") };
}

function emptySummary(entryPoint: string): EvaSummary {
  return {
    entryPoint,
    source: "",
    functionsAnalyzed: 0,
    functionsTotal: 0,
    statementsReached: 0,
    statementsTotal: 0,
    alarms: 0,
    properties: {},
    provenPercent: 0,
    raw: "",
    timedOut: true,
    failed: true,
  };
}

function buildIncludes(opts: EvaOptions): string {
  const parts = [opts.includeArgs];
  for (const d of opts.extraIncludes ?? []) parts.push(`-I${d}`);
  return parts.filter(Boolean).join(" ");
}

function cSources(dir: string): string[] {
  const src = join(dir, "src");
  const base = existsSync(src) ? src : dir;
  return readdir(base)
    .filter((f) => f.endsWith(".c"))
    .map((f) => join(base, f));
}

function readdir(dir: string): string[] {
  try {
    return readdirSync(dir);
  } catch {
    return [];
  }
}

/** A Trust Map module row: what is proved, at which level, under which
 *  assumptions, and what remains unverified (design-spec.md §3.2.5). */
export interface TrustMapRow {
  module: string;
  entryPoint: string;
  /** The fixed verdict vocabulary plus the assessment levels. */
  level: "absence-of-runtime-errors" | "functional-correctness" | "unverified";
  status: string;
  coverage: string;
  assumptions: string[];
  evidence: string;
}

export interface TrustMap {
  generatedAt: string;
  depth: Depth;
  target: string;
  rows: TrustMapRow[];
  notes: string[];
}

/** Build the Trust Map from EVA summaries (quick/standard) — every row
 *  states its level; nothing claims functional correctness without a
 *  proof. */
export function trustMapFromEva(target: string, depth: Depth, summaries: EvaSummary[]): TrustMap {
  const rows: TrustMapRow[] = [];
  const notes: string[] = [];
  for (const s of summaries) {
    if (s.timedOut) {
      rows.push({
        module: s.source,
        entryPoint: s.entryPoint,
        level: "unverified",
        status: "eva-timeout",
        coverage: "0%",
        assumptions: [],
        evidence: "the analysis run exceeded its time budget; re-run or raise the budget",
      });
      notes.push(`${s.entryPoint}: EVA timed out — recorded as unverified, never as proved`);
      continue;
    }
    if (s.failed) {
      rows.push({
        module: s.source,
        entryPoint: s.entryPoint,
        level: "unverified",
        status: "eva-failed",
        coverage: "0%",
        assumptions: [],
        evidence: "EVA did not complete; see the raw summary in .fva/assess/",
      });
      continue;
    }
    const invalid = Object.values(s.properties).reduce((a, p) => a + p.invalid, 0);
    const unknown = Object.values(s.properties).reduce((a, p) => a + p.unknown, 0);
    let status: string;
    if (s.alarms > 0 || invalid > 0) status = "runtime-error-candidate";
    else if (unknown > 0) status = "partial-no-alarms";
    else status = "no-alarms";
    rows.push({
      module: s.source,
      entryPoint: s.entryPoint,
      // Quick/standard depth is runtime-error analysis only. Functional
      // correctness requires proofs (deep depth / M2-style gates) and is
      // never claimed here.
      level: "absence-of-runtime-errors",
      status,
      coverage: `${s.functionsAnalyzed}/${s.functionsTotal} functions, ${s.provenPercent}% properties proven`,
      assumptions: [],
      evidence: `.fva/assess/eva-${s.entryPoint}.txt`,
    });
  }
  return {
    generatedAt: new Date().toISOString(),
    depth,
    target,
    rows,
    notes,
  };
}

/** A candidate invariant awaiting review (design-spec.md §3.2.3). */
export interface Candidate {
  id: string;
  /** eva/daikon: inferred invariants. diff: a divergence from the
   *  legacy oracle (fva diff, issue #2) awaiting triage. */
  origin: "eva" | "daikon" | "diff";
  statement: string;
  evidence: string;
  /** Falsification status after fuzzing. */
  falsified: boolean;
  falsificationEvidence?: string;
  decision?: CandidateDecision;
  /** Entry point / module the candidate belongs to (issue #5). */
  entryPoint?: string;
  /** Why it was rejected (recorded, issue #5). */
  reason?: string;
  /** Divergences: the requirement, case and replay command. */
  requirement?: string;
  caseId?: string;
  /** Divergences: structured queue identity (stable dedup across runs). */
  diffProjectId?: string;
  caseSha256?: string;
  normalisersSha256?: string;
  diffOutcome?: "diverged" | "oracle-failed";
  replay?: string;
  /** fix-legacy: the change request that authorises the new behaviour. */
  changeRequest?: string;
}

/** Invariant candidates: promoted | rejected | suspicious. Divergences:
 *  port-bug (fix the new code), keep-legacy (the legacy behaviour is the
 *  requirement), fix-legacy (a legacy bug to fix: needs a change request,
 *  never a silent update of the expected output). */
export type CandidateDecision =
  | "promoted"
  | "rejected"
  | "suspicious"
  | "port-bug"
  | "keep-legacy"
  | "fix-legacy";

/** Write the assessment artefacts: per-entry EVA logs + the Trust Map. */
export function writeAssessArtifacts(root: string, summaries: EvaSummary[], map: TrustMap): void {
  const dir = join(root, ".fva", "assess");
  mkdirSync(dir, { recursive: true });
  for (const s of summaries) {
    writeFileSync(join(dir, `eva-${s.entryPoint}.txt`), s.raw);
  }
  writeFileSync(join(dir, "trustmap.json"), JSON.stringify(map, null, 2) + "\n");
  const candidates = candidatesFromEva(summaries);
  if (candidates.length) {
    // Differential candidates live in this same queue (review.ts): EVA
    // results replace EVA candidates, never the diff-owned ones (their
    // triage decisions and change-request links would be lost). The
    // read-merge-write is transactional (review.ts updateCandidates):
    // a corrupt queue throws and is left intact, and a concurrent triage
    // decision cannot be lost between our read and write.
    updateCandidates(root, (existing) => {
      const kept = existing.filter((c) => c.origin === "diff");
      existing.splice(0, existing.length, ...candidates, ...kept);
    });
  }
}

/** Convert Daikon invariants into review-queue candidates (origin:
 *  daikon). Each candidate keeps its evidence pointer. */
export function daikonCandidates(
  invariants: Array<{ procedure: string; kind: string; statement: string }>,
  evidence: string,
  startAt = 1,
): Candidate[] {
  return invariants.map((inv, i) => ({
    id: `CAND-D${String(startAt + i).padStart(3, "0")}`,
    origin: "daikon" as const,
    statement: `${inv.procedure}:::${inv.kind} ${inv.statement}`,
    evidence,
    entryPoint: procedureName(inv.procedure),
    falsified: false,
  }));
}

/** Daikon names procedures like `..parse(int, char *)` or `foo`. */
export function procedureName(p: string): string {
  const m = p.replace(/^\.+/, "").match(/([A-Za-z_]\w*)\s*(?:\(|$)/);
  return m ? m[1] : p;
}

/** EVA's observed value sets are candidate invariants: ranges and NULL
 *  membership of pointers are exactly what a reviewer promotes or rejects. */
export function candidatesFromEva(summaries: EvaSummary[]): Candidate[] {
  const out: Candidate[] = [];
  let n = 0;
  for (const s of summaries) {
    if (s.failed || s.timedOut) continue;
    for (const line of s.raw.split("\n")) {
      const m = line.match(/^\s*([A-Za-z_][\w.]*(?:\[[^\]]*\])?)\s*∈\s*\{\{?\s*(NULL\s*;\s*.*)$/);
      if (m && out.length < 50) {
        n++;
        out.push({
          id: `CAND-${String(n).padStart(3, "0")}`,
          origin: "eva",
          statement: `${m[1]} ∈ {${m[2].trim()}`,
          evidence: `.fva/assess/eva-${s.entryPoint}.txt`,
          falsified: false,
          entryPoint: s.entryPoint,
        });
      }
    }
  }
  return out;
}

export { execFileSync };
