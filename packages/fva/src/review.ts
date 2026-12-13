/**
 * The review queue (design-spec.md §3.2.3): candidate invariants sorted
 * by impact, each showing the evidence it was inferred from and whether
 * fuzzing has falsified it. Decisions (promoted / rejected / suspicious)
 * are recorded; suspicious candidates are reported as potential defects,
 * never silently proved.
 */
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { Candidate } from "./assess.js";

export function candidatesPath(root: string): string {
  return join(root, ".fva", "assess", "candidates.json");
}

export function readCandidates(root: string): Candidate[] {
  const p = candidatesPath(root);
  if (!existsSync(p)) return [];
  return JSON.parse(readFileSync(p, "utf-8")) as Candidate[];
}

export function writeCandidates(root: string, candidates: Candidate[]): void {
  const p = candidatesPath(root);
  mkdirSync(join(p, ".."), { recursive: true });
  writeFileSync(p, JSON.stringify(candidates, null, 2) + "\n");
}

export function decideCandidate(
  root: string,
  id: string,
  decision: NonNullable<Candidate["decision"]>,
  reason?: string,
): Candidate {
  const candidates = readCandidates(root);
  const c = candidates.find((x) => x.id === id);
  if (!c) throw new Error(`no candidate ${id}`);
  c.decision = decision;
  if (reason) c.reason = reason;
  writeCandidates(root, candidates);
  return c;
}

/** Mark candidates falsified by fuzzing (fuzz results feed this). */
export function markFalsified(root: string, ids: string[], evidence: string): void {
  const candidates = readCandidates(root);
  for (const c of candidates) {
    if (ids.includes(c.id)) {
      c.falsified = true;
      c.falsificationEvidence = evidence;
    }
  }
  writeCandidates(root, candidates);
}
