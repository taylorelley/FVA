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
import { updateCandidates } from "./review.js";

export interface DiffCase {
  case_id: string;
  case_sha256?: string;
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
  /** Producer digests (fva-mcp diff run records): stable identity of the
   *  diff configuration/corpus a run belongs to. */
  config_sha256?: string;
  corpus_sha256?: string;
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

/** Structured identity of a queued divergence: stable diff project +
 *  case id (spaces allowed) + producer case digest + normalisers digest
 *  + outcome. Stored field-by-field on new candidates; legacy records
 *  are matched through their complete evidence key (the `<case>@<hash>`
 *  head before the ` run ` delimiter, never a whitespace split), with
 *  absent structured fields acting as wildcards for project/case digest. */
interface DiffIdentity {
  projectId: string;
  caseId: string;
  caseSha256?: string;
  normalisersSha256: string;
  outcome: "diverged" | "oracle-failed";
}

function legacyCaseAndHash(x: Candidate): { caseId: string; hash: string } | null {
  const head = x.evidence.split("\n")[0] ?? "";
  const cut = head.indexOf(" run ");
  const key = cut >= 0 ? head.slice(0, cut) : head;
  const at = key.lastIndexOf("@");
  if (at < 0) return null;
  const caseId = x.caseId ?? key.slice(0, at);
  return { caseId, hash: key.slice(at + 1) };
}

function storedOutcome(x: Candidate): string | undefined {
  if (x.diffOutcome) return x.diffOutcome;
  if (/oracle produced no reference/.test(x.statement)) return "oracle-failed";
  if (/diverges from the legacy oracle/.test(x.statement)) return "diverged";
  return undefined;
}

function identityMatches(x: Candidate, id: DiffIdentity): boolean {
  if (x.origin !== "diff") return false;
  const legacy = x.normalisersSha256 === undefined ? legacyCaseAndHash(x) : null;
  const storedCaseId = x.caseId ?? legacy?.caseId;
  if (storedCaseId !== id.caseId) return false;
  const storedHash = x.normalisersSha256 ?? legacy?.hash;
  if (storedHash === undefined || storedHash !== id.normalisersSha256) return false;
  if (x.diffProjectId !== undefined && x.diffProjectId !== id.projectId) return false;
  if (x.caseSha256 !== undefined && id.caseSha256 !== undefined && x.caseSha256 !== id.caseSha256) return false;
  const outcome = storedOutcome(x);
  return outcome === undefined || outcome === id.outcome;
}

/** Next DIV number: one past the maximum existing DIV suffix (never the
 *  queue length, which assessments can shrink under retained DIVs). */
function nextDivNumber(existing: Candidate[]): number {
  let max = 0;
  for (const c of existing) {
    const m = /^DIV-(\d+)$/.exec(c.id);
    if (m) max = Math.max(max, parseInt(m[1], 10));
  }
  return max + 1;
}

/**
 * Queue every divergence and oracle failure that is not already queued
 * for the same structured identity (project + case + input digest +
 * normalisers + outcome). Returns the new candidates. The whole
 * read-modify-write runs under the review-queue lock.
 */
export function queueDivergences(root: string, run: DiffRun, projectHint?: string): Candidate[] {
  const projectId = projectHint ?? run.config_sha256 ?? run.corpus_sha256 ?? "diff";
  return updateCandidates(root, (existing) => {
    const fresh: Candidate[] = [];
    let n = nextDivNumber(existing);
    for (const c of run.cases) {
      const outcome = c.result.differential.outcome;
      if (outcome === "equal") continue;
      const identity: DiffIdentity = {
        projectId,
        caseId: c.case_id,
        caseSha256: c.case_sha256,
        normalisersSha256: run.normalisers_sha256,
        outcome,
      };
      if ([...existing, ...fresh].some((x) => identityMatches(x, identity))) continue;
      const key = `${c.case_id}@${run.normalisers_sha256}`;
      fresh.push({
        id: `DIV-${String(n++).padStart(3, "0")}`,
        origin: "diff",
        statement:
          outcome === "diverged"
            ? `case ${c.case_id}${c.requirement ? ` (${c.requirement})` : ""}: the candidate diverges from the legacy oracle`
            : `case ${c.case_id}: the oracle produced no reference (${c.result.coverage.summary})`,
        evidence: `${key} run ${run.run_id ?? "?"}\n${c.result.counterexample?.trace ?? c.result.coverage.summary}`,
        falsified: false,
        requirement: c.requirement ?? undefined,
        caseId: c.case_id,
        diffProjectId: projectId,
        caseSha256: c.case_sha256,
        normalisersSha256: run.normalisers_sha256,
        diffOutcome: outcome,
        replay: c.result.differential.replay,
      });
    }
    existing.push(...fresh);
    return fresh;
  });
}

/** Record a triage decision on a divergence. fix-legacy raises a change
 *  request and links it; nothing edits the corpus or the normalisers. */
export function triageDivergence(
  root: string,
  id: string,
  decision: "port-bug" | "keep-legacy" | "fix-legacy",
  note = "",
): Candidate {
  return updateCandidates(root, (all) => {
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
    return c;
  });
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
