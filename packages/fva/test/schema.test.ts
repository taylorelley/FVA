import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { validateResult } from "../src/validate.js";

const golden = (name: string): unknown =>
  JSON.parse(
    readFileSync(fileURLToPath(new URL(`./goldens/${name}.json`, import.meta.url)), "utf-8"),
  );

describe("result schema goldens", () => {
  it("accepts proved", () => {
    expect(validateResult(golden("proved"))).toBeNull();
  });

  it("accepts failed with a counterexample", () => {
    expect(validateResult(golden("failed"))).toBeNull();
  });

  it("accepts unknown", () => {
    expect(validateResult(golden("unknown"))).toBeNull();
  });

  it("accepts timeout", () => {
    expect(validateResult(golden("timeout"))).toBeNull();
  });

  it("rejects failed without a counterexample", () => {
    const v = golden("failed") as Record<string, unknown>;
    delete v.counterexample;
    expect(validateResult(v)).not.toBeNull();
  });

  it("rejects a verdict without prover identity", () => {
    const v = golden("proved") as Record<string, unknown>;
    delete v.prover;
    expect(validateResult(v)).not.toBeNull();
  });

  it("rejects an unknown verdict", () => {
    const v = golden("proved") as Record<string, unknown>;
    v.verdict = "maybe";
    expect(validateResult(v)).not.toBeNull();
  });
});
