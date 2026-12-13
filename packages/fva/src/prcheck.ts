/**
 * The PR check (design-spec.md §4.4): one line, and the regression rule
 * that is NOT configurable — an obligation proved on the base branch that
 * is not proved on the head fails the build.
 */
import { execFileSync } from "node:child_process";
import { existsSync } from "node:fs";
import { join } from "node:path";
import { HarnessConfig } from "./config.js";
import { normaliserLockProblems } from "./diff.js";

export interface ObligationState {
  status: string; // pass | fail (gate level)
  summary: string;
  assumptions: string[];
}

export interface PrCheckResult {
  line: string;
  newlyProved: number;
  regressed: number;
  newAssumptions: number;
  /** True when a base-proved obligation is no longer proved: the build fails. */
  regression: boolean;
}

interface CheckReport {
  gates: Array<{
    gate: string;
    status: string;
    summary?: string;
    findings?: Array<{ severity?: string; message?: string }>;
  }>;
}

function runCheck(config: HarnessConfig, configDir: string): CheckReport {
  const env = { ...process.env };
  const out = execFileSync(
    config.fvaMcp,
    ["check", "--config", configDir, "--all", "--json"],
    { encoding: "utf-8", env },
  );
  return JSON.parse(out) as CheckReport;
}

/** Assumption lines from gate findings that mention register entries. */
function assumptionsOf(report: CheckReport): string[] {
  const out: string[] = [];
  for (const g of report.gates) {
    for (const f of g.findings ?? []) {
      const m = f.message?.match(/(TCB-[0-9]+|[A-Z]{2,}-[0-9]+): sign-off pending/);
      if (m) out.push(m[1]);
    }
  }
  return out;
}

/**
 * Compare two gate runs (base and head directories) and print the
 * one-line summary. A base-proved obligation that is not proved on head
 * marks the check as a regression.
 */
export function prCheck(
  config: HarnessConfig,
  baseDir: string,
  headDir: string,
): PrCheckResult {
  const base = runCheck(config, baseDir);
  const head = runCheck(config, headDir);
  const baseStates = new Map(base.gates.map((g) => [g.gate, g]));
  let newlyProved = 0;
  let regressed = 0;
  for (const h of head.gates) {
    const b = baseStates.get(h.gate);
    const baseProved = b?.status === "pass";
    const headProved = h.status === "pass";
    if (headProved && !baseProved) newlyProved++;
    if (baseProved && !headProved) regressed++;
  }
  const baseAssumptions = new Set(assumptionsOf(base));
  const newAssumptions = assumptionsOf(head).filter((a) => !baseAssumptions.has(a)).length;
  const line = `${newlyProved} obligations newly proved, ${regressed} regressed, ${newAssumptions} new assumptions`;
  return { line, newlyProved, regressed, newAssumptions, regression: regressed > 0 };
}

/** The CLI-facing entry: run both sides and exit non-zero on regression. */
export function prCheckMain(config: HarnessConfig, baseDir: string, headDir: string): number {
  const r = prCheck(config, baseDir, headDir);
  console.log(r.line);
  // Differential normalisers are reviewed like a spec: an unapproved
  // change fails the check (issue #2).
  const problems = normaliserLockProblems(headDir);
  for (const p of problems) console.log(`normalisers: ${p}`);
  return r.regression || problems.length ? 1 : 0;
}

export { existsSync, join };
