/**
 * Falsification before review (design-spec.md §3.2.3): candidate
 * invariants are falsified with a fuzzer (libFuzzer via clang, or AFL++)
 * BEFORE anyone reviews them. A candidate the fuzzer falsifies is
 * reported as a potential defect, never silently proved.
 */
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, writeFileSync, readdirSync } from "node:fs";
import { join } from "node:path";

export interface FuzzOptions {
  /** Directory holding the driver and the target sources. */
  targetDir: string;
  /** A C file with main() that exercises the function under test from
   *  fuzz input (LLVMFuzzerTestOneInput is also supported). */
  driver: string;
  /** Target sources to link (relative to targetDir). */
  sources: string[];
  /** Extra compile flags (includes etc.). */
  cflags?: string[];
  /** Where crash artefacts land. */
  outDir: string;
  /** Wall-clock budget for the fuzz run. */
  maxSeconds: number;
  clang?: string;
}

export interface FuzzResult {
  crash: boolean;
  /** Path of the first crash artefact, when one was found. */
  artifact?: string;
  /** Evidence text for the review queue. */
  evidence: string;
  ran: boolean;
}

/** Build with libFuzzer+ASAN and run against the budget. */
export function runFuzz(opts: FuzzOptions): FuzzResult {
  const clang = opts.clang ?? "clang";
  mkdirSync(opts.outDir, { recursive: true });
  const bin = join(opts.outDir, "fuzzbin");
  const build = spawnSync(
    clang,
    [
      "-fsanitize=fuzzer,address",
      "-g",
      "-O1",
      ...(opts.cflags ?? []),
      join(opts.targetDir, opts.driver),
      ...opts.sources.map((s) => join(opts.targetDir, s)),
      "-o",
      bin,
    ],
    { encoding: "utf-8", timeout: 300_000 },
  );
  if (build.status !== 0) {
    return {
      crash: false,
      ran: false,
      evidence: `fuzz build failed: ${(build.stderr ?? "").slice(-400)}`,
    };
  }
  const run = spawnSync(bin, [`-max_total_time=${opts.maxSeconds}`, `-artifact_prefix=${opts.outDir}/`], {
    encoding: "utf-8",
    timeout: (opts.maxSeconds + 60) * 1000,
    cwd: opts.outDir,
  });
  const artifacts = readdirSync(opts.outDir).filter(
    (f) => f.startsWith("crash-") || f.startsWith("timeout-") || f.startsWith("oom-"),
  );
  if (artifacts.length) {
    const first = join(opts.outDir, artifacts[0]);
    return {
      crash: true,
      artifact: first,
      ran: true,
      evidence: `fuzzer found ${artifacts[0]}: ${readFirstBytes(first)}`,
    };
  }
  return {
    crash: false,
    ran: true,
    evidence: `no falsification within ${opts.maxSeconds}s (exit ${run.status})`,
  };
}

function readFirstBytes(p: string): string {
  try {
    const b = readFileSync(p);
    return `input ${b.length} bytes, first bytes: ${[...b.slice(0, 16)].map((x) => x.toString(16).padStart(2, "0")).join(" ")}`;
  } catch {
    return "(artefact unreadable)";
  }
}

/** AFL++ alternative: run afl-fuzz on a seed corpus dir (kept for the
 *  full-depth flows; libFuzzer is the default path). */
export function runAfl(opts: FuzzOptions & { seeds: string; aflBin?: string }): FuzzResult {
  const afl = opts.aflBin ?? "afl-fuzz";
  const out = join(opts.outDir, "afl-out");
  mkdirSync(out, { recursive: true });
  const run = spawnSync(
    afl,
    ["-i", opts.seeds, "-o", out, "-V", "total", "-m", "none", "--", binPath(opts)],
    { encoding: "utf-8", timeout: (opts.maxSeconds + 60) * 1000, env: { ...process.env, AFL_SKIP_CPUFREQ: "1" } },
  );
  const crashed = existsSync(join(out, "default", "crashes")) &&
    readdirSync(join(out, "default", "crashes")).some((f) => f.startsWith("id:"));
  return {
    crash: crashed,
    artifact: crashed ? join(out, "default", "crashes") : undefined,
    ran: true,
    evidence: `afl-fuzz ${crashed ? "found a crash" : "found nothing"} (exit ${run.status})`,
  };
}

function binPath(opts: FuzzOptions): string {
  return join(opts.outDir, "fuzzbin-afl");
}

/** Compile a plain binary for afl-fuzz (no sanitiser instrumentation
 *  beyond AFL's own). */
export function buildForAfl(opts: FuzzOptions): boolean {
  const clang = opts.clang ?? "clang";
  const r = spawnSync(
    clang,
    ["-g", "-O1", ...(opts.cflags ?? []), join(opts.targetDir, opts.driver),
     ...opts.sources.map((s) => join(opts.targetDir, s)), "-o", binPath(opts)],
    { encoding: "utf-8", timeout: 300_000 },
  );
  return r.status === 0;
}

export { writeFileSync };
