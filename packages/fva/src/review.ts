/**
 * The review queue (design-spec.md §3.2.3): candidate invariants sorted
 * by impact, each showing the evidence it was inferred from and whether
 * fuzzing has falsified it. Decisions (promoted / rejected / suspicious)
 * are recorded; suspicious candidates are reported as potential defects,
 * never silently proved.
 *
 * candidates.json is shared by assess, review/triage and diff queueing,
 * so every read-modify-write goes through updateCandidates: an exclusive
 * lockfile (in-process and cross-process) held across read→merge→write,
 * with bounded retry and stale-lock reclaim. A corrupt or unreadable
 * queue is reported and left byte-identical — never silently replaced.
 */
import { randomBytes } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, renameSync, statSync, unlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { Candidate } from "./assess.js";

export function candidatesPath(root: string): string {
  return join(root, ".fva", "assess", "candidates.json");
}

function lockPath(root: string): string {
  return candidatesPath(root) + ".lock";
}

/** Validate a parsed queue at runtime before anyone trusts its entries. */
function validateQueue(parsed: unknown, p: string): Candidate[] {
  if (!Array.isArray(parsed)) throw new Error(`review queue ${p} is invalid: expected a JSON array`);
  for (let i = 0; i < parsed.length; i++) {
    const e = parsed[i] as unknown;
    if (typeof e !== "object" || e === null || Array.isArray(e)) {
      throw new Error(`review queue ${p} is invalid: entry ${i} is not an object`);
    }
  }
  return parsed as Candidate[];
}

/** Read the queue without taking the lock (callers that hold it use
 *  updateCandidates, which reads under the lock). Missing file → empty;
 *  a leading BOM is stripped; anything else unreadable/invalid throws
 *  and leaves the file intact. */
export function readCandidates(root: string): Candidate[] {
  const p = candidatesPath(root);
  if (!existsSync(p)) return [];
  let text: string;
  try {
    text = readFileSync(p, "utf-8");
  } catch (e) {
    throw new Error(`review queue ${p} could not be read: ${e instanceof Error ? e.message : String(e)}`);
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(text.replace(/^\uFEFF/, ""));
  } catch (e) {
    throw new Error(`review queue ${p} is corrupt: ${e instanceof Error ? e.message : String(e)}`);
  }
  return validateQueue(parsed, p);
}

let tmpSeq = 0;

/** Atomic write of the queue (tmp file + rename). Caller holds the lock
 *  (or is writeCandidates itself). */
function writeCandidatesUnlocked(root: string, candidates: Candidate[]): void {
  const p = candidatesPath(root);
  mkdirSync(join(p, ".."), { recursive: true });
  const tmp = `${p}.tmp-${process.pid}-${++tmpSeq}`;
  writeFileSync(tmp, JSON.stringify(candidates, null, 2) + "\n");
  renameSync(tmp, p);
}

/** Write the whole queue under the lock (seeding/simple writers). */
export function writeCandidates(root: string, candidates: Candidate[]): void {
  withQueueLock(root, () => writeCandidatesUnlocked(root, candidates));
}

const LOCK_TIMEOUT_MS = 5000;
const LOCK_STALE_MS = 30000;

/** Acquire the queue lock via exclusive create. Bounded retry; a lock
 *  older than LOCK_STALE_MS is reclaimed (its holder died). Returns the
 *  ownership token recorded in the lockfile. */
function acquireQueueLock(root: string): string {
  const p = lockPath(root);
  mkdirSync(join(p, ".."), { recursive: true });
  const token = `${process.pid}:${Date.now()}:${randomBytes(6).toString("hex")}`;
  const deadline = Date.now() + LOCK_TIMEOUT_MS;
  for (;;) {
    try {
      writeFileSync(p, token + "\n", { flag: "wx" });
      return token;
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code !== "EEXIST") throw e;
    }
    try {
      if (Date.now() - statSync(p).mtimeMs > LOCK_STALE_MS) {
        try { unlinkSync(p); } catch { /* another waiter reclaimed it */ }
        continue;
      }
    } catch {
      continue; // holder released between create attempt and stat
    }
    if (Date.now() > deadline) throw new Error(`timed out waiting for the review queue lock ${p}`);
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 10);
  }
}

function releaseQueueLock(root: string, token: string): void {
  const p = lockPath(root);
  try {
    if (readFileSync(p, "utf-8").trim() === token) unlinkSync(p);
  } catch { /* already gone */ }
}

/** Run `fn` holding the queue lock exactly once (no reentrancy: internal
 *  helpers used inside fn must be the unlocked variants). */
export function withQueueLock<T>(root: string, fn: () => T): T {
  const token = acquireQueueLock(root);
  try {
    return fn();
  } finally {
    releaseQueueLock(root, token);
  }
}

/** Transactional read-modify-write of the queue: locks, reads a validated
 *  queue, hands the (mutable) array to `fn` (which mutates it in place),
 *  then atomically writes it back. `fn`'s return value is passed through
 *  for the caller's convenience. A corrupt queue throws before any write. */
export function updateCandidates<T>(root: string, fn: (candidates: Candidate[]) => T): T {
  return withQueueLock(root, () => {
    const list = readCandidates(root);
    const result = fn(list);
    writeCandidatesUnlocked(root, list);
    return result;
  });
}

export function decideCandidate(
  root: string,
  id: string,
  decision: NonNullable<Candidate["decision"]>,
  reason?: string,
): Candidate {
  return updateCandidates(root, (candidates) => {
    const c = candidates.find((x) => x.id === id);
    if (!c) throw new Error(`no candidate ${id}`);
    c.decision = decision;
    if (reason) c.reason = reason;
    return c;
  });
}

/** Mark candidates falsified by fuzzing (fuzz results feed this). */
export function markFalsified(root: string, ids: string[], evidence: string): void {
  updateCandidates(root, (candidates) => {
    for (const c of candidates) {
      if (ids.includes(c.id)) {
        c.falsified = true;
        c.falsificationEvidence = evidence;
      }
    }
  });
}
