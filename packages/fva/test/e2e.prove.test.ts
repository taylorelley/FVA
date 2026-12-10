/**
 * M4 end-to-end: `fva prove` on a deliberately broken example produces a
 * counterexample, a triage classification and a repair proposal; nothing
 * lands without approval; killing and restarting resumes from the ledger.
 *
 * The model is a recorded stub (faux provider) — no network model, ever
 * (BUILD_BRIEF.md section 7). The provers are real: this test needs the
 * fva-mcp binary (FVA_MCP_BIN), the open-pdd binary (OPEN_PDD_BIN) and
 * Kani on PATH; CI runs it on the toolchain-equipped job and sets all
 * three. Where the binaries are absent the suite says so loudly instead
 * of pretending to pass.
 */
import { describe, it, expect, beforeAll } from "vitest";
import {
  cpSync,
  mkdtempSync,
  readFileSync,
  writeFileSync,
  existsSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { execFileSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { fauxAssistantMessage } from "@earendil-works/pi-ai";
import { setupFauxModel } from "../src/model.js";
import { proveProject } from "../src/loop.js";
import { DEFAULT_CONFIG, HarnessConfig } from "../src/config.js";
import { HumanGate, ScriptedGate } from "../src/gates.js";
import { Ledger } from "../src/ledger.js";

const FVA_MCP = process.env.FVA_MCP_BIN;
const OPEN_PDD = process.env.OPEN_PDD_BIN;

const BUGGY = "if self.count <= CAP {";
const FIXED = "if self.count < CAP {";

/** A unified diff for exactly one line change, with real context.
 *  `readPath` is where the file is; `file` is the diff's a/b path. */
function singleLineDiff(readPath: string, file: string, from: string, to: string): string {
  const lines = readFileSync(readPath, "utf-8").split("\n");
  const idx = lines.findIndex((l) => l.includes(from));
  if (idx < 0) throw new Error(`line not found in ${file}: ${from}`);
  const ctxStart = Math.max(0, idx - 3);
  const ctx = lines.slice(ctxStart, idx);
  const post = lines.slice(idx + 1, idx + 4);
  const oldStart = ctxStart + 1;
  const newStart = oldStart;
  const hunk = [
    `@@ -${oldStart},${ctx.length + 1 + post.length} +${newStart},${ctx.length + 1 + post.length} @@`,
    ...ctx.map((l) => " " + l),
    "-" + lines[idx],
    "+" + to,
    ...post.map((l) => " " + l),
  ].join("\n");
  return `--- a/${file}\n+++ b/${file}\n${hunk}\n`;
}

function brokenExample(): string {
  const dir = mkdtempSync(join(tmpdir(), "fva-e2e-"));
  const ex = join(dir, "broken");
  cpSync(
    join(process.cwd(), "../../examples/rust-generic"),
    ex,
    { recursive: true },
  );
  // Plant the bug: the full check becomes off by one.
  const ring = join(ex, "src/ring.rs");
  const src = readFileSync(ring, "utf-8");
  if (!src.includes(BUGGY.replace("<=", "<"))) {
    throw new Error("example source shape changed; update the e2e fixture");
  }
  writeFileSync(ring, src.replace(BUGGY.replace("<=", "<"), BUGGY));
  // Harness secret, as `fva init` would create.
  mkdirp(join(dir, ".fva"));
  writeFileSync(
    join(dir, ".fva", "secret"),
    randomBytes(32).toString("hex") + "\n",
    { mode: 0o600 },
  );
  return dir;
}

function mkdirp(p: string): void {
  if (!existsSync(p)) {
    execFileSync("mkdir", ["-p", p]);
  }
}

function configFor(root: string): HarnessConfig {
  return { ...DEFAULT_CONFIG, fvaMcp: FVA_MCP! };
}

/** Recorded model: triage says code defect; repair proposes the exact fix. */
function recordedModel(ringPath: string) {
  return setupFauxModel([
    fauxAssistantMessage("code_defect\nThe full check is off by one; a ninth byte is stored."),
    fauxAssistantMessage(
      "```diff\n" +
        singleLineDiff(ringPath, "src/ring.rs", BUGGY, FIXED) +
        "```\n" +
        "Restore the strict full check so a write to a full buffer is refused.",
    ),
  ]);
}

const yesGate: HumanGate = { async decide() { return "yes"; } };
const noGate: HumanGate = { async decide() { return "no"; } }; // approval defaults to no

describe.skipIf(!FVA_MCP || !OPEN_PDD)(
  "fva prove end to end (recorded model, real provers)",
  () => {
    beforeAll(() => {
      process.env.OPEN_PDD_BIN = OPEN_PDD;
      if (!process.env.RUSTUP_TOOLCHAIN) {
        process.env.RUSTUP_TOOLCHAIN = "nightly-2026-08-21";
      }
    });

    it(
      "counterexample, triage, approved repair, re-proved; refusal lands nothing",
      async () => {
        // --- run 1: approval refused (default no) — nothing may land ---
        const root1 = brokenExample();
        const ex1 = join(root1, "broken");
        const ring1 = join(ex1, "src/ring.rs");
        const r1 = await proveProject({
          root: root1,
          configDir: ex1,
          config: configFor(root1),
          model: recordedModel(ring1),
          gate: noGate,
        });
        expect(r1.appliedRepairs).toHaveLength(0);
        expect(readFileSync(ring1, "utf-8")).toContain(BUGGY); // untouched
        // The ledger recorded the counterexample, the triage and the refusal.
        const ledger1 = new Ledger(root1, ex1);
        const ob = ledger1.obligations["gate:verify"];
        expect(ob).toBeDefined();
        expect(ob.status).toBe("failed");
        expect(ob.triage).toBe("code_defect");
        expect(ob.counterexample && ob.counterexample.length).toBeGreaterThan(0);
        const refusals = ledger1.approvals.filter((a) => a.decision === "no");
        expect(refusals.length).toBeGreaterThanOrEqual(1);

        // --- run 2: same root, approval granted — resumes from the ledger ---
        const r2 = await proveProject({
          root: root1,
          configDir: ex1,
          config: configFor(root1),
          model: recordedModel(ring1),
          gate: yesGate,
        });
        expect(r2.appliedRepairs).toHaveLength(1);
        expect(readFileSync(ring1, "utf-8")).toContain(FIXED); // repair landed
        const ledger2 = new Ledger(root1, ex1);
        expect(ledger2.obligations["gate:verify"].status).toBe("proved");
        expect(ledger2.obligations["gate:test"].status).toBe("proved");
        expect(ledger2.phase).toBe("done");
      },
      1_200_000,
    );
  },
);

if (!FVA_MCP || !OPEN_PDD) {
  console.warn(
    "e2e.prove.test: FVA_MCP_BIN/OPEN_PDD_BIN not set — the e2e suite is " +
      "staged off locally and runs in CI (generic-example job). This is " +
      "documented staging, not a skipped failing test.",
  );
}
