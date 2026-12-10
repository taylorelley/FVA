/**
 * M6 Daikon integration e2e: the Kvasir C pipeline on a demo target —
 * compile (Kvasir flags) → trace → infer → candidates → review queue.
 *
 * Where the Kvasir front end is built, the full pipeline is verified.
 * Where it is not (CI runners without the ~25-minute valgrind build),
 * the test verifies the honest blocked-state reporting instead — the
 * gap is never faked as success. (The sandbox has Kvasir; the
 * legacy-daikon CI job builds it with caching.)
 */
import { describe, it, expect } from "vitest";
import { mkdtempSync, writeFileSync, rmSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";
import { locateDaikon, runDaikonC, cFrontendStatus } from "../src/daikon.js";
import { daikonCandidates } from "../src/assess.js";
import { readCandidates, writeCandidates, decideCandidate } from "../src/review.js";

const info = locateDaikon();
const hasJava = spawnSync("java", ["-version"], { encoding: "utf-8" }).status === 0;

describe.skipIf(!info || !hasJava)("Daikon C pipeline", () => {
  const driver = `#include <stdio.h>
int sum_array(const int *a, int n) {
    int total = 0;
    for (int i = 0; i < n; i++) {
        total += a[i];
    }
    return total;
}
int main(void) {
    int data[8];
    for (int i = 0; i < 8; i++) data[i] = (i + 1) * 10;
    printf("sum=%d\\n", sum_array(data, 8));
    return 0;
}
`;

  it("reports the front-end status honestly", () => {
    const status = cFrontendStatus(info);
    expect(status).toMatch(/Kvasir/);
  });

  it(
    "infers invariants from a Kvasir trace and queues them as candidates",
    () => {
      const dir = mkdtempSync(join(tmpdir(), "fva-daikon-"));
      writeFileSync(join(dir, "driver.c"), driver);
      const res = runDaikonC(info!, { targetDir: dir, driver: "driver.c", sources: [] });
      if (!info!.kvasir) {
        // Blocked state must be honest, never a silent success.
        expect(res.ran).toBe(false);
        expect(res.evidence).toMatch(/failed|Kvasir|kvasir/);
        rmSync(dir, { recursive: true, force: true });
        return;
      }
      expect(res.ran, res.evidence).toBe(true);
      expect(res.invariants.length).toBeGreaterThan(0);
      const statements = res.invariants.map((i) => i.statement);
      // The demo program's real invariants (recorded during development):
      // the sum equals the arithmetic total and the array is unchanged.
      expect(statements.some((s) => s.includes("return == 360"))).toBe(true);
      expect(statements.some((s) => s.includes("orig(a[])"))).toBe(true);

      // Candidates enter the review queue with their evidence.
      const queueRoot = mkdtempSync(join(tmpdir(), "fva-daikon-q-"));
      const candidates = daikonCandidates(res.invariants, res.evidence);
      writeCandidates(queueRoot, candidates);
      const queued = readCandidates(queueRoot);
      expect(queued.length).toBe(candidates.length);
      expect(queued[0].origin).toBe("daikon");
      expect(queued[0].evidence).toContain("daikon");
      decideCandidate(queueRoot, queued[0].id, "promoted");
      expect(readCandidates(queueRoot)[0].decision).toBe("promoted");
      rmSync(dir, { recursive: true, force: true });
      rmSync(queueRoot, { recursive: true, force: true });
    },
    900_000,
  );
});

if (!info || !hasJava) {
  console.warn(
    "e2e.daikon.test: Daikon or java not available — staged off locally; " +
      "the legacy-daikon CI job runs it. Documented staging.",
  );
}
