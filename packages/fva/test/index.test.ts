import { describe, it, expect } from "vitest";
import { VERSION } from "../src/index.js";

describe("harness scaffold", () => {
  it("has a version", () => {
    expect(VERSION).not.toHaveLength(0);
  });
});
