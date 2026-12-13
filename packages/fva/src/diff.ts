/**
 * `fva diff` (issue #2): the harness side of the differential oracle
 * runner. The comparison itself runs in the tool layer (`fva-mcp diff`);
 * the harness puts every divergence into the review queue, where a person
 * decides whether it is a port bug or a legacy bug to keep or fix.
 * Fixing a legacy bug raises a change request: the expected output is
 * never updated silently.
 */
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { Candidate } from "./assess.js";
import { raiseChangeRequest } from "./changeRequests.js";
import { readCandidates, writeCandidates } from "./review.js";

export interface DiffCase {
  case_id: string;
  requirement?: string | null;
  exercises?: string[];
  result: {
    verdict: string;
    counterexample?: { input: string; trace?: string; replayable_test?: string };
    differential: { outcome: "equal" | "diverged" | "oracle-failed"; replay: string };
    coverage: { summary: string };
  };
}

export interface DiffRun {
  run_id?: string;
  citation?: string;
  normalisers_sha256: string;
  summary: { equal: number; diverged: number; oracle_failed: number };
  cases: DiffCase[];
}

/** Run the tool layer. Exit code 1 only means "not all equal". */
export function runDiff(fvaMcp: string, diffDir: string): DiffRun {
  // A diverged case embeds its input in the counterexample, so a record
  // can exceed Node's default 1 MiB subprocess buffer (ENOBUFS, status
  // null) even though it is complete valid JSON. Allow a generous limit.
  const opts = { encoding: "utf-8", maxBuffer: 64 * 1024 * 1024 } as const;
  try {
    return JSON.parse(execFileSync(fvaMcp, ["diff", "--config", diffDir, "--json"], opts)) as DiffRun;
  } catch (e) {
    const err = e as { status?: number; stdout?: string | Buffer; stderr?: string | Buffer };
    const stdout = err.stdout ? String(err.stdout) : "";
    if (err.status === 1 && stdout) return JSON.parse(stdout) as DiffRun;
    throw new Error(`fva-mcp diff failed: ${err.stderr ? String(err.stderr) : String(e)}`);
  }
}

/**
 * Queue every divergence and oracle failure that is not already queued
 * for the same case and normalisers. Returns the new candidates.
 */
export function queueDivergences(root: string, run: DiffRun): Candidate[] {
  const existing = readCandidates(root);
  const fresh: Candidate[] = [];
  let n = existing.length;
  // Exact identity: structured case id plus the normaliser hash recorded
  // as the first evidence token. A substring search would drop `bs`
  // whenever `tabs` (same hash) is already queued.
  const alreadyQueued = (caseId: string, hash: string) =>
    [...existing, ...fresh].some((x) => {
      if (x.origin !== "diff") return false;
      const first = x.evidence.split(/\s+/)[0] ?? "";
      const storedId = x.caseId ?? first.slice(0, first.lastIndexOf("@"));
      return storedId === caseId && first === `${caseId}@${hash}`;
    });
  for (const c of run.cases) {
    const outcome = c.result.differential.outcome;
    if (outcome === "equal") continue;
    const key = `${c.case_id}@${run.normalisers_sha256}`;
    if (alreadyQueued(c.case_id, run.normalisers_sha256)) continue;
    n += 1;
    fresh.push({
      id: `DIV-${String(n).padStart(3, "0")}`,
      origin: "diff",
      statement:
        outcome === "diverged"
          ? `case ${c.case_id}${c.requirement ? ` (${c.requirement})` : ""}: the candidate diverges from the legacy oracle`
          : `case ${c.case_id}: the oracle produced no reference (${c.result.coverage.summary})`,
      evidence: `${key} run ${run.run_id ?? "?"}\n${c.result.counterexample?.trace ?? c.result.coverage.summary}`,
      falsified: false,
      requirement: c.requirement ?? undefined,
      caseId: c.case_id,
      replay: c.result.differential.replay,
    });
  }
  writeCandidates(root, [...existing, ...fresh]);
  return fresh;
}

/** Record a triage decision on a divergence. fix-legacy raises a change
 *  request and links it; nothing edits the corpus or the normalisers. */
export function triageDivergence(
  root: string,
  id: string,
  decision: "port-bug" | "keep-legacy" | "fix-legacy",
  note = "",
): Candidate {
  const all = readCandidates(root);
  const c = all.find((x) => x.id === id);
  if (!c) throw new Error(`no candidate ${id}`);
  if (c.origin !== "diff") throw new Error(`${id} is not a divergence (origin ${c.origin})`);
  c.decision = decision;
  if (note) c.reason = note;
  if (decision === "fix-legacy") {
    const cr = raiseChangeRequest(root, {
      obligation: `${c.requirement ?? c.caseId ?? id}-legacy-fix`,
      what: `Change the required behaviour for ${c.requirement ?? "the requirement"} on case ${c.caseId}: the legacy output is a defect to fix in the port.`,
      why: note || "Triaged as a legacy bug to fix (fva review --fix-legacy).",
      tried: `Divergence ${id}:\n\n${c.evidence}\n\nReplay: ${c.replay ?? "?"}`,
      suggestion:
        "Update the requirement and the case's expected behaviour through review; the corpus and normalisers stay unchanged until this request is approved.",
    });
    c.changeRequest = cr.id;
  } else {
    // The decision changed away from fix-legacy: drop the stale link
    // (the historical change-request file itself stays).
    delete c.changeRequest;
  }
  writeCandidates(root, all);
  return c;
}

/**
 * PR check rule (issue #2): a normalisers file whose hash differs from
 * its approved lock fails the check until someone approves it again.
 * Returns problems found under `projectDir` (empty = fine).
 */
export function normaliserLockProblems(projectDir: string): string[] {
  const dir = join(projectDir, "diff");
  const cfgPath = join(dir, "diff.json");
  if (!existsSync(cfgPath)) return [];
  const cfg = JSON.parse(readFileSync(cfgPath, "utf-8")) as { normalisers?: string };
  const normPath = join(dir, cfg.normalisers ?? "normalisers.json");
  if (!existsSync(normPath)) return [`${normPath}: declared normalisers file is missing`];
  const sha = createHash("sha256").update(readFileSync(normPath)).digest("hex");
  const lockPath = join(dir, "normalisers.lock");
  if (!existsSync(lockPath)) return [`${normPath}: normalisers are not locked (approve them with fva-mcp diff-lock)`];
  const lock = JSON.parse(readFileSync(lockPath, "utf-8")) as { sha256?: string };
  if (lock.sha256 !== sha) {
    return [`${normPath}: changed since approval (lock ${lock.sha256}, file ${sha}); re-approve with fva-mcp diff-lock`];
  }
  return [];
}
