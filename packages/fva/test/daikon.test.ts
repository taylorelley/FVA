import { describe, it, expect } from "vitest";
import { parseDaikonOutput, locateDaikon, cFrontendStatus } from "../src/daikon.js";

describe("Daikon report parsing", () => {
  it("reads the recorded Java-example inference", () => {
    // Recorded from the distribution's own StackAr example (Daikon 5.9.2).
    const out = `===========================================================================
DataStructures.StackAr:::OBJECT
this.theArray != null
this.topOfStack >= -1
this.topOfStack <= size(this.theArray[])-1
===========================================================================
DataStructures.MyInteger.MyInteger(int):::EXIT
this.value == orig(arg0)
`;
    const inv = parseDaikonOutput(out);
    expect(inv).toHaveLength(4);
    expect(inv[0]).toEqual({
      procedure: "DataStructures.StackAr",
      kind: "OBJECT",
      statement: "this.theArray != null",
    });
    expect(inv[1].statement).toBe("this.topOfStack >= -1");
    expect(inv[3].procedure).toBe("DataStructures.MyInteger.MyInteger(int)");
    expect(inv[3].kind).toBe("EXIT");
  });

  it("reads the recorded Kvasir C inference", () => {
    // Recorded from the M6 C demo (Kvasir trace of sum_array).
    const out = `===========================================================================
..sum_array():::ENTER
n == size(a[])
a[] == [10, 20, 30, 40, 50, 60, 70, 80]
n == 8
===========================================================================
..sum_array():::EXIT
a[] == orig(a[])
return == 360
Exiting Daikon.
`;
    const inv = parseDaikonOutput(out);
    expect(inv).toHaveLength(5);
    expect(inv[0].procedure).toBe("..sum_array()");
    expect(inv[4].statement).toBe("return == 360");
  });
});

describe("Daikon location", () => {
  it("finds the sandbox installation and reports the front-end status honestly", () => {
    const info = locateDaikon();
    if (info) {
      expect(info.jar.endsWith("daikon.jar")).toBe(true);
      const status = cFrontendStatus(info);
      expect(status).toMatch(/Kvasir/);
    }
    // A bogus tools dir finds nothing rather than inventing something —
    // unless DAIKON_HOME explicitly points somewhere (the override wins).
    const saved = process.env.DAIKON_HOME;
    delete process.env.DAIKON_HOME;
    try {
      expect(locateDaikon("/nonexistent-tools")).toBeNull();
    } finally {
      if (saved !== undefined) process.env.DAIKON_HOME = saved;
    }
  });
});
