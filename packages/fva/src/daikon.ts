/**
 * Daikon integration (BUILD_BRIEF.md §4: "Daikon for candidate invariants").
 *
 * Daikon 5.9.2 is pinned (hash-verified) in toolchain/versions.env and
 * installed by scripts/install-tools.sh (Tier B). The distribution's
 * Chicory front end instruments and traces programs; `daikon.Daikon`
 * infers invariants from the trace. For C targets the front end is
 * Kvasir (built separately by the distribution's `make kvasir`); without
 * it, candidate generation falls back to EVA-observed value sets and the
 * gap is recorded (docs/change-requests/CR-001).
 *
 * Candidates are PROPOSALS: they enter the review queue with their
 * evidence, are falsified by fuzzing before review, and only a person
 * promotes them (design-spec.md §3.2).
 */
import { execFileSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";

export interface DaikonInfo {
  home: string;
  jar: string;
  /** Whether the Kvasir C/C++ front end is built. */
  kvasir: boolean;
}

/** Locate a Daikon distribution. With an explicit toolsDir (the test and
 *  CI case) only that dir and DAIKON_HOME are searched — an installation
 *  elsewhere on the machine must never satisfy it. Without one, the
 *  installer's default locations are searched too. */
export function locateDaikon(toolsDir?: string): DaikonInfo | null {
  const candidates = toolsDir
    ? [process.env.DAIKON_HOME, join(toolsDir, "daikon")].filter(Boolean) as string[]
    : [
        process.env.DAIKON_HOME,
        "/opt/fva-tools/daikon",
        "/opt/daikon",
      ].filter(Boolean) as string[];
  for (const home of candidates) {
    const jar = join(home, "daikon.jar");
    if (existsSync(jar)) {
      return {
        home,
        jar,
        kvasir: existsSync(join(home, "fjalar/valgrind/inst/bin/valgrind")),
      };
    }
  }
  return null;
}

/** One inferred invariant, as Daikon states it. */
export interface DaikonInvariant {
  procedure: string;
  kind: "OBJECT" | "ENTER" | "EXIT" | "OTHER";
  statement: string;
}

/** Parse Daikon's report: ===-ruled blocks with a `Proc:::KIND` header.
 *  Procedure names may carry front-end decoration (Kvasir writes
 *  `..sum_array()`), so the header is everything before `:::`. */
export function parseDaikonOutput(text: string): DaikonInvariant[] {
  const out: DaikonInvariant[] = [];
  const lines = text.split("\n");
  let current: { procedure: string; kind: DaikonInvariant["kind"] } | null = null;
  for (const line of lines) {
    const header = line.match(/^(.+):::(OBJECT|ENTER|EXIT)\s*$/);
    if (header && !line.startsWith("=")) {
      current = { procedure: header[1].trim(), kind: header[2] as DaikonInvariant["kind"] };
      continue;
    }
    if (/^=+$/.test(line.trim())) {
      current = null;
      continue;
    }
    if (current && line.trim() && !/^(Reading|No return|Exiting|Unterminated)/.test(line)) {
      out.push({ ...current, statement: line.trim() });
    }
  }
  return out;
}

/** Run inference on a trace file (Chicory's dtrace.gz or a Kvasir trace).
 *  Returns the invariants and the raw report path for evidence. */
export function runDaikonOnTrace(
  info: DaikonInfo,
  tracePath: string,
  cwd?: string,
): { invariants: DaikonInvariant[]; ran: boolean; evidence: string } {
  if (!existsSync(tracePath)) {
    return { invariants: [], ran: false, evidence: `no trace file at ${tracePath}` };
  }
  try {
    const out = execFileSync(
      "java",
      ["-cp", info.jar, "daikon.Daikon", tracePath],
      { encoding: "utf-8", timeout: 600_000, cwd },
    );
    const invariants = parseDaikonOutput(out);
    return {
      invariants,
      ran: true,
      evidence: `daikon.Daikon on ${tracePath}: ${invariants.length} invariants`,
    };
  } catch (e) {
    return { invariants: [], ran: false, evidence: `daikon failed: ${e}` };
  }
}

/** The Chicory invocation that produces a trace for a Java target (the
 *  distribution's own documented flow, used here for the demo target and
 *  for anything Java-shaped the assessment points at). */
export function chicoryTraceCommand(info: DaikonInfo, targetClass: string, cwd: string): string[] {
  return [
    "java",
    "-cp",
    `${cwd}:${info.jar}`,
    "daikon.Chicory",
    targetClass,
  ];
}

export interface DaikonCOptions {
  /** Directory with the C sources and the driver. */
  targetDir: string;
  /** A C file with main() exercising the functions under assessment. */
  driver: string;
  /** Extra C sources (relative to targetDir). */
  sources: string[];
  /** cflags (includes etc.). */
  cflags?: string[];
  /** Kvasir's dtrace wrapper (scripts/kvasir-dtrace in the distribution). */
  kvasirDtrace?: string;
}

/**
 * The Kvasir C pipeline: compile the driver with Kvasir's required flags
 * (-g -gdwarf-4 -no-pie, no optimisation), trace it with kvasir-dtrace,
 * infer with daikon.Daikon over the .decls + .dtrace pair, and return the
 * invariants as candidates. Every step's failure is reported, never
 * swallowed: a missing front end is the CR-001 state, not a silent pass.
 */
export function runDaikonC(
  info: DaikonInfo,
  opts: DaikonCOptions,
): { invariants: DaikonInvariant[]; ran: boolean; evidence: string } {
  const kvasir = opts.kvasirDtrace ?? join(info.home, "scripts", "kvasir-dtrace");
  const work = join(opts.targetDir, ".fva-daikon");
  try {
    execFileSync("mkdir", ["-p", work]);
    execFileSync(
      "gcc",
      [
        "-g",
        "-gdwarf-4",
        "-no-pie",
        ...(opts.cflags ?? []),
        "-o", join(work, "driver"),
        join(opts.targetDir, opts.driver),
        ...opts.sources.map((s) => join(opts.targetDir, s)),
      ],
      { cwd: opts.targetDir, timeout: 300_000 },
    );
    execFileSync(kvasir, [join(work, "driver")], {
      cwd: work,
      timeout: 600_000,
      env: { ...process.env, DAIKONDIR: info.home },
    });
    const decls = join(work, "daikon-output", "driver.decls");
    const dtrace = join(work, "daikon-output", "driver.dtrace");
    if (!existsSync(dtrace)) {
      return { invariants: [], ran: false, evidence: "kvasir produced no trace" };
    }
    const out = execFileSync(
      "java",
      ["-cp", info.jar, "daikon.Daikon", decls, dtrace],
      { encoding: "utf-8", cwd: work, timeout: 600_000 },
    );
    const invariants = parseDaikonOutput(out);
    return {
      invariants,
      ran: true,
      evidence: `kvasir+daikon on ${opts.driver}: ${invariants.length} invariants`,
    };
  } catch (e) {
    return { invariants: [], ran: false, evidence: `daikon C pipeline failed: ${e}` };
  }
}

/** Whether the C front end is available for C targets. */
export function cFrontendStatus(info: DaikonInfo | null): string {
  if (!info) return "daikon not installed (Tier B: FVA_TOOLS_C=1 scripts/install-tools.sh)";
  return info.kvasir
    ? "Kvasir C/C++ front end present"
    : "Kvasir C/C++ front end NOT built (run 'make -C <daikon-home> kvasir'); C candidates fall back to EVA-observed value sets (CR-001)";
}

