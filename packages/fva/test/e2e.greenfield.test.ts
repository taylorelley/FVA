/**
 * M5 end-to-end: the greenfield journey (design-spec.md §3.1) with a
 * recorded model and real Kani — Markdown requirement → proposed spec →
 * approved → locked → code generated → proved; then the PR-check
 * one-line summary and its non-configurable regression rule.
 *
 * Needs FVA_MCP_BIN + OPEN_PDD_BIN + Kani (CI: generic-example job);
 * staged off locally with a loud warning, never a silent pass.
 */
import { describe, it, expect, beforeAll } from "vitest";
import {
  cpSync,
  mkdtempSync,
  mkdirSync,
  readFileSync,
  writeFileSync,
  existsSync,
  rmSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { randomBytes } from "node:crypto";
import { fauxAssistantMessage } from "@earendil-works/pi-ai";
import { setupFauxModel } from "../src/model.js";
import { runGreenfieldJourney, parseIntent } from "../src/greenfield.js";
import { prCheck } from "../src/prcheck.js";
import { Ledger } from "../src/ledger.js";
import { DEFAULT_CONFIG, HarnessConfig } from "../src/config.js";
import { HumanGate } from "../src/gates.js";

const FVA_MCP = process.env.FVA_MCP_BIN;
const OPEN_PDD = process.env.OPEN_PDD_BIN;

const yesGate: HumanGate = { async decide() { return "yes"; } };

const SPEC_SOURCE = `pub fn clamp_pre(lo: i32, hi: i32) -> bool {
    lo <= hi
}

pub fn clamp_post(x: i32, lo: i32, hi: i32, r: i32) -> bool {
    r >= lo && r <= hi
}
`;

const IMPLEMENTATION = `pub mod harnesses;
pub mod spec;

/// [GF-001] Clamp x into [lo, hi].
pub fn clamp(x: i32, lo: i32, hi: i32) -> i32 {
    if x < lo {
        lo
    } else if x > hi {
        hi
    } else {
        x
    }
}
`;

const HARNESS = `//! Kani proof harnesses.

#[cfg(kani)]
mod verification {
    use crate::spec::*;
    use kani::*;

    /// Harness: clamp
    #[kani::proof]
    fn proof_clamp() {
        let x: i32 = any();
        let lo: i32 = any();
        let hi: i32 = any();
        assume(clamp_pre(lo, hi)); // TRUSTED: TCB-01
        assert!(clamp_post(x, lo, hi, crate::clamp(x, lo, hi)));
    }
}
`;

function projectTemplate(dir: string): void {
  mkdirSync(join(dir, "src"), { recursive: true });
  writeFileSync(
    join(dir, "Cargo.toml"),
    `[package]
name = "greenfield-demo"
version = "0.1.0"
edition = "2021"

[lib]
path = "src/lib.rs"

[workspace]
`,
  );
  writeFileSync(
    join(dir, "intent.md"),
    `# Intent: clamp (greenfield demo)

Status: FVA greenfield-journey demo. Neutral domain.

## Requirements

### GF-001
Clamp. clamp(x, lo, hi) returns x when lo <= x <= hi, lo when x < lo, and
hi when x > hi; the result is always within [lo, hi] when lo <= hi.

Evidence: proved
`,
  );
  writeFileSync(
    join(dir, "trusted.md"),
    `# Trusted register: clamp demo

## TCB-01
**Covers requirement:** GF-001
The proof harness assumes the spec precondition (lo <= hi) with
kani::assume; the library function itself is total.
**Sign-off:** _pending_
`,
  );
  writeFileSync(join(dir, "mutants.json"), '{"file": "src/lib.rs", "mutants": []}\n');
  writeFileSync(
    join(dir, "open-pdd.toml"),
    `[project]
name = "Clamp (greenfield demo)"
package = "greenfield-demo"
workspace = "."
profile = "generic"

[backend]
language = "rust"
prover = "kani"

[requirements]
file = "intent.md"

[register]
file = "trusted.md"
id_pattern = "TCB-[0-9]+"
require_signoff = false

[sources]
src = "src"
spec = ["src/spec.rs"]
core = ["src/lib.rs"]
tests = ["tests"]

[lock]
file = "pdd.lock"
files = [
    "open-pdd.toml",
    "intent.md",
    "trusted.md",
    "src/spec.rs",
    "mutants.json",
]

[results]
dir = "pdd/results"

[receipt]
file = "receipt.md"
`,
  );
}

function recordedModel(): ReturnType<typeof setupFauxModel> {
  return setupFauxModel([
    fauxAssistantMessage(
      JSON.stringify({
        readback:
          "This says: the result of clamp is always within [lo, hi] when lo <= hi, and equals the clamped input.",
        specSource: SPEC_SOURCE,
        contracts: [
          {
            // Kani convention: every bound clause appears verbatim as an
            // assert! in the harness (requires stay empty; the harness
            // assumes the precondition, registered as TCB-01).
            fn: "clamp",
            req: "GF-001",
            requires: [],
            ensures: ["clamp_post(x, lo, hi, crate::clamp(x, lo, hi))"],
          },
        ],
      }),
    ),
    fauxAssistantMessage(
      JSON.stringify({ implementation: IMPLEMENTATION, harness: HARNESS }),
    ),
  ]);
}

function configFor(root: string): HarnessConfig {
  return { ...DEFAULT_CONFIG, fvaMcp: FVA_MCP! };
}

describe.skipIf(!FVA_MCP || !OPEN_PDD)(
  "greenfield journey end to end (recorded model, real Kani)",
  () => {
    beforeAll(() => {
      process.env.OPEN_PDD_BIN = OPEN_PDD;
      if (!process.env.RUSTUP_TOOLCHAIN) {
        process.env.RUSTUP_TOOLCHAIN = "nightly-2026-08-21";
      }
    });

    it(
      "requirement → proposed spec → approved → locked → code → proved; pr-check one-liner",
      async () => {
        const root = mkdtempSync(join(tmpdir(), "fva-gf-"));
        const proj = join(root, "clamp-demo");
        projectTemplate(proj);
        mkdirSync(join(root, ".fva"), { recursive: true });
        writeFileSync(join(root, ".fva", "secret"), randomBytes(32).toString("hex") + "\n", { mode: 0o600 });

        // The requirement parses as expected before anything else happens.
        const reqs = parseIntent(join(proj, "intent.md"));
        expect(reqs.map((r) => r.id)).toEqual(["GF-001"]);

        const ledger = new Ledger(root, proj);
        const result = await runGreenfieldJourney({
          root,
          configDir: proj,
          config: configFor(root),
          model: recordedModel(),
          gate: yesGate,
          ledger,
        });
        expect(result.specsProposed).toBe(1);
        expect(result.specsApproved).toBe(1);
        expect(result.locked).toBe(true);
        expect(result.implementations).toBe(1);

        // The spec is locked: pdd.lock exists and names it.
        const lock = readFileSync(join(proj, "pdd.lock"), "utf-8");
        expect(lock).toContain("src/spec.rs");
        expect(existsSync(join(proj, "src", "spec.rs"))).toBe(true);
        expect(readFileSync(join(proj, "src", "lib.rs"), "utf-8")).toContain("pub fn clamp");

        // The provers decide: every gate passes with the generated code.
        const { execFileSync } = await import("node:child_process");
        const out = execFileSync(
          FVA_MCP!,
          ["check", "--config", proj, "--all", "--json"],
          { encoding: "utf-8" },
        );
        const report = JSON.parse(out);
        expect(report.status).toBe("pass");
        const failed = report.gates.filter((g: { status: string }) => g.status === "fail");
        expect(failed.map((g: { gate: string }) => g.gate)).toEqual([]);

        // --- PR check: a good base vs a broken head regresses ---
        const goodDir = join(root, "good");
        cpSync(proj, goodDir, { recursive: true });
        const brokenDir = join(root, "broken");
        cpSync(proj, brokenDir, { recursive: true });
        // Break the implementation: clamp ignores hi.
        const libPath = join(brokenDir, "src", "lib.rs");
        writeFileSync(
          libPath,
          readFileSync(libPath, "utf-8").replace(
            "    } else if x > hi {\n        hi\n    } else {",
            "    } else {",
          ),
        );
        const check = prCheck(configFor(root), goodDir, brokenDir);
        expect(check.regression).toBe(true);
        // Breaking clamp fails the verify gate and, through it, the
        // mutate baseline — the count is whatever regressed; the rule
        // that matters is that ANY regression fails the build.
        expect(check.regressed).toBeGreaterThanOrEqual(1);
        expect(check.line).toMatch(/regressed/);

        // --- PR check: nothing proved on base, proved on head ---
        const noCodeDir = join(root, "nocode");
        mkdirSync(join(noCodeDir, "src"), { recursive: true });
        cpSync(join(proj, "Cargo.toml"), join(noCodeDir, "Cargo.toml"));
        cpSync(join(proj, "intent.md"), join(noCodeDir, "intent.md"));
        cpSync(join(proj, "trusted.md"), join(noCodeDir, "trusted.md"));
        cpSync(join(proj, "mutants.json"), join(noCodeDir, "mutants.json"));
        cpSync(join(proj, "open-pdd.toml"), join(noCodeDir, "open-pdd.toml"));
        cpSync(join(proj, "pdd.lock"), join(noCodeDir, "pdd.lock"));
        cpSync(join(proj, "src", "spec.rs"), join(noCodeDir, "src", "spec.rs"));
        writeFileSync(join(noCodeDir, "src", "lib.rs"), "//! no implementation yet\n");
        const check2 = prCheck(configFor(root), noCodeDir, goodDir);
        expect(check2.newlyProved).toBeGreaterThanOrEqual(1);
        expect(check2.regression).toBe(false);

        rmSync(root, { recursive: true, force: true });
      },
      1_200_000,
    );
  },
);

if (!FVA_MCP || !OPEN_PDD) {
  console.warn(
    "e2e.greenfield.test: FVA_MCP_BIN/OPEN_PDD_BIN not set — staged off " +
      "locally, runs in CI (generic-example job). Documented staging.",
  );
}
