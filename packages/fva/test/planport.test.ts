/**
 * `fva plan-port` (taylorelley/FVA#6). The fixture is a hand-written
 * trace.json in safety-analysis-toolkit's format, modelled on a slice of
 * uriparser (five translation units). Its cycle (UriCommon <-> UriNormalize)
 * and its unknown edge (UriIp4.c left out of the build) are planted for
 * these tests; the indirect call models uriparser's memory-manager
 * function pointers. It is not output of the toolkit on real uriparser.
 */
import { describe, it, expect } from "vitest";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import {
  parseTraceGraph,
  parseModuleMap,
  parseResolutions,
  planPort,
  planPortMain,
  renderPlan,
  validateRunPlanText,
  tarjan,
  leafFirst,
  slugify,
  globToRegExp,
  TraceGraph,
  TraceSymbol,
} from "../src/planport.js";

const FIX = join(__dirname, "fixtures", "planport");
const graphText = readFileSync(join(FIX, "uriparser-slice.trace.json"), "utf-8");
const graph = (): TraceGraph => parseTraceGraph(graphText);
const map = parseModuleMap(readFileSync(join(FIX, "uriparser-slice.map.json"), "utf-8"));
const resolveFile = parseResolutions(readFileSync(join(FIX, "uriparser-slice.resolve.json"), "utf-8"));

function sym(p: Partial<TraceSymbol> & { usr: string; file: string }): TraceSymbol {
  return { name: p.usr.replace(/^.*@/, ""), line: 1, column: 1, definition: true, calls: [], ...p };
}

describe("trace graph input (toolkit trace.json)", () => {
  it("reads the toolkit's { manifest, variant_graphs, symbols } shape", () => {
    const g = graph();
    expect(g.symbols.length).toBeGreaterThan(10);
    expect(g.variant_graphs).toHaveProperty("default");
  });

  it("refuses a graph without symbols", () => {
    expect(() => parseTraceGraph('{"manifest": {}}')).toThrow(/no `symbols` array/);
  });

  it("refuses definitions without call edges (older toolkit output), never guessing", () => {
    const g = { symbols: [{ usr: "c:@F@f", name: "f", file: "/a/f.c", line: 1, column: 1, definition: true }] };
    expect(() => parseTraceGraph(JSON.stringify(g))).toThrow(/no `calls` list/);
  });

  it("needs --build when the graph has several builds", () => {
    const g: TraceGraph = {
      symbols: [
        sym({ usr: "c:@F@a", file: "/p/a.c", build_group: "debug" }),
        sym({ usr: "c:@F@a", file: "/p/a.c", build_group: "release" }),
      ],
    };
    expect(() => planPort(g, { group: "tu" })).toThrow(/2 builds \(debug, release\)/);
    expect(planPort(g, { group: "tu", build: "release" }).build).toBe("release");
    expect(() => planPort(g, { group: "tu", build: "nope" })).toThrow(/not in the trace graph/);
  });
});

describe("grouping", () => {
  it("tu: one module per translation unit, relative to the source root", () => {
    const plan = planPort(graph(), { group: "tu" });
    expect(plan.sourceRoot).toBe("/work/uriparser");
    expect(plan.modules.map((m) => m.name).sort()).toEqual([
      "src/UriCommon",
      "src/UriMemory",
      "src/UriNormalize",
      "src/UriParse",
      "src/UriRecompose",
    ]);
    const parse = plan.modules.find((m) => m.name === "src/UriParse")!;
    expect(parse.functions.map((f) => f.name)).toEqual(["uriParseUriA", "uriParseUriExA", "uriParseUriExMm"]);
    expect(parse.files).toEqual(["src/UriParse.c"]);
  });

  it("dir: one module per directory", () => {
    const g: TraceGraph = {
      symbols: [
        sym({ usr: "c:@F@lex", file: "/p/lib/lex/a.c" }),
        sym({ usr: "c:@F@lex2", file: "/p/lib/lex/b.c" }),
        sym({ usr: "c:@F@parse", file: "/p/lib/parse/p.c", calls: ["c:@F@lex"] }),
      ],
    };
    const plan = planPort(g, { group: "dir" });
    expect(plan.modules.map((m) => [m.name, m.functions.length])).toEqual([
      ["lex", 2],
      ["parse", 1],
    ]);
    // The whole uriparser slice sits in src/: one module.
    expect(planPort(graph(), { group: "dir" }).modules.map((m) => m.name)).toEqual(["src"]);
  });

  it("map: modules from file globs, and the map can absorb a cycle", () => {
    const plan = planPort(graph(), { group: "map", map });
    expect(plan.modules.map((m) => m.name)).toEqual(["memory", "core", "parse", "recompose"]);
    expect(plan.gaps.map((g) => g.kind)).toEqual(["indirect", "unknown"]);
  });

  it("map: function entries win over file globs", () => {
    const m = parseModuleMap(
      JSON.stringify({
        version: 1,
        modules: [...map.modules, { name: "hosts", functions: ["uriIsHostSetA"] }],
      }),
    );
    const plan = planPort(graph(), { group: "map", map: m });
    expect(plan.modules.find((x) => x.name === "hosts")!.functions.map((f) => f.name)).toEqual(["uriIsHostSetA"]);
  });

  it("map: a function in no module, or in two, is an error", () => {
    const partial = parseModuleMap(JSON.stringify({ version: 1, modules: map.modules.slice(0, 3) }));
    expect(() => planPort(graph(), { group: "map", map: partial })).toThrow(/in no module: .*uriToStringA/);
    const twice = parseModuleMap(
      JSON.stringify({ version: 1, modules: [...map.modules, { name: "dup", files: ["src/UriRecompose.c"] }] }),
    );
    expect(() => planPort(graph(), { group: "map", map: twice })).toThrow(/several map modules/);
  });

  it("slugs and globs follow superswarm's rules", () => {
    expect(slugify("src/UriParse")).toBe("src-uriparse");
    expect(slugify("none")).toBe("m-none");
    expect(slugify("gap-01")).toBe("m-gap-01");
    expect(slugify("x".repeat(80)).length).toBeLessThanOrEqual(36);
    expect(globToRegExp("src/**/*.c").test("src/a/b/c.c")).toBe(true);
    expect(globToRegExp("src/**/*.c").test("src/c.c")).toBe(true);
    expect(globToRegExp("src/*.c").test("src/a/c.c")).toBe(false);
  });
});

describe("SCCs and leaf-first order", () => {
  it("Tarjan finds the planted cycle and nothing else", () => {
    const plan = planPort(graph(), { group: "tu" });
    const cycles = plan.gaps.filter((g) => g.kind === "cycle");
    expect(cycles.map((g) => g.id)).toEqual(["cycle:src/UriCommon,src/UriNormalize"]);
  });

  it("orders leaves first, a cycle's members together", () => {
    const plan = planPort(graph(), { group: "tu" });
    expect(plan.modules.map((m) => m.slug)).toEqual([
      "src-urimemory",
      "src-uricommon",
      "src-urinormalize",
      "src-uriparse",
      "src-urirecompose",
    ]);
  });

  it("breaks ties by name, whatever order the input arrives in", () => {
    const edges: Record<string, string[]> = { d: ["b", "c"], c: ["a"], b: ["a"], a: [], e: [] };
    const comps = tarjan(Object.keys(edges), (n) => edges[n]);
    expect(leafFirst(comps, (n) => edges[n]).flat()).toEqual(["a", "b", "c", "d", "e"]);
    const rev = Object.keys(edges).reverse();
    expect(leafFirst(tarjan(rev, (n) => edges[n]), (n) => edges[n]).flat()).toEqual(["a", "b", "c", "d", "e"]);
  });
});

describe("gaps block epics until a person resolves them", () => {
  const plan = planPort(graph(), { group: "tu" });
  const text = renderPlan(plan);

  it("lists every cycle, indirect call and unknown edge as a gap", () => {
    expect(plan.gaps.map((g) => [g.slug, g.id])).toEqual([
      ["gap-01", "cycle:src/UriCommon,src/UriNormalize"],
      ["gap-02", "indirect:c:@F@uriEmulateCalloc"],
      ["gap-03", "unknown:c:@F@uriParseIpFourAddressA"],
    ]);
    // The toolkit's own wording for unresolved calls.
    expect(plan.gaps[1].message).toBe("1 indirect, virtual or lambda call relationships unresolved for uriEmulateCalloc");
    expect(text).toContain("**Status:** NOT READY. 3 trace gap(s)");
  });

  it("calls into undeclared (system-header) functions are C imports, not gaps", () => {
    const mem = plan.modules.find((m) => m.slug === "src-urimemory")!;
    expect(mem.externalCalls).toEqual(["c:@F@malloc", "c:@F@memset"]);
  });

  it("blocked epics depend on their gap epics; the open cycle is not in Depends on", () => {
    expect(text).toContain("### Epic gap-01: Resolve cycle gap `cycle:src/UriCommon,src/UriNormalize`");
    expect(epicField(text, "src-urimemory", "Depends on")).toBe("gap-02");
    expect(epicField(text, "src-uricommon", "Depends on")).toBe("src-urimemory, gap-01");
    expect(epicField(text, "src-urinormalize", "Depends on")).toBe("gap-01");
    expect(epicField(text, "src-uriparse", "Depends on")).toBe("src-uricommon, src-urimemory, gap-03");
    expect(epicField(text, "src-urirecompose", "Depends on")).toBe("src-uricommon");
    expect(text).toContain("Calls into src-urinormalize are part of an open cycle (gap-01)");
    expect(text).toContain("BLOCKED until gap-03 is resolved by a person.");
  });

  it("the plan with open gaps still passes the run-plan rules", () => {
    expect(validateRunPlanText(text)).toEqual([]);
  });
});

describe("decisions (--resolve)", () => {
  it("resolving every gap unblocks every epic", () => {
    const plan = planPort(graph(), { group: "tu", resolve: resolveFile });
    expect(plan.gaps).toEqual([]);
    expect(plan.applied).toEqual([
      "indirect:c:@F@uriEmulateCalloc",
      "unknown:c:@F@uriParseIpFourAddressA",
      "cycle:src/UriCommon,src/UriNormalize",
    ]);
    expect(plan.modules.map((m) => m.name)).toEqual(["src/UriMemory", "src/UriCore", "src/UriParse", "src/UriRecompose"]);
    expect(plan.modules.every((m) => m.blockedBy.length === 0)).toBe(true);
    const text = renderPlan(plan);
    expect(text).toContain("**Status:** no open trace gaps");
    expect(text).not.toContain("### Epic gap-");
    expect(epicField(text, "src-uricore", "Depends on")).toBe("src-urimemory");
    expect(validateRunPlanText(text)).toEqual([]);
  });

  it("break drops a named module edge and orders the rest leaf-first", () => {
    const r = parseResolutions(
      JSON.stringify({
        version: 1,
        decisions: [
          {
            gap: "cycle:src/UriCommon,src/UriNormalize",
            action: "break",
            drop: [{ from: "src/UriCommon", to: "src/UriNormalize" }],
            rationale: "Common keeps calling the C Normalize until both are ported.",
          },
        ],
      }),
    );
    const plan = planPort(graph(), { group: "tu", resolve: r });
    expect(plan.gaps.map((g) => g.kind)).toEqual(["indirect", "unknown"]);
    const order = plan.modules.map((m) => m.slug);
    expect(order.indexOf("src-uricommon")).toBeLessThan(order.indexOf("src-urinormalize"));
  });

  it("an indirect call's named targets become edges", () => {
    const r = parseResolutions(
      JSON.stringify({
        version: 1,
        decisions: [{ gap: "indirect:c:@F@uriEmulateCalloc", targets: ["uriToStringA"], rationale: "test" }],
      }),
    );
    const plan = planPort(graph(), { group: "tu", resolve: r });
    expect(plan.modules.find((m) => m.slug === "src-urimemory")!.deps).toEqual(["src/UriRecompose"]);
  });

  it("stale, unexplained or malformed decisions are errors, never ignored", () => {
    const stale = parseResolutions(
      JSON.stringify({ version: 1, decisions: [{ gap: "indirect:c:@F@gone", targets: [], rationale: "x" }] }),
    );
    expect(() => planPort(graph(), { group: "tu", resolve: stale })).toThrow(/not in this graph: indirect:c:@F@gone/);
    expect(() =>
      parseResolutions(JSON.stringify({ version: 1, decisions: [{ gap: "cycle:a,b", action: "merge" }] })),
    ).toThrow(/no rationale/);
    const bad = parseResolutions(
      JSON.stringify({
        version: 1,
        decisions: [{ gap: "cycle:src/UriCommon,src/UriNormalize", action: "break", drop: [{ from: "src/UriParse", to: "src/UriCommon" }], rationale: "x" }],
      }),
    );
    expect(() => planPort(graph(), { group: "tu", resolve: bad })).toThrow(/not an edge of this cycle/);
    const unknownTarget = parseResolutions(
      JSON.stringify({ version: 1, decisions: [{ gap: "indirect:c:@F@uriEmulateCalloc", targets: ["nope"], rationale: "x" }] }),
    );
    expect(() => planPort(graph(), { group: "tu", resolve: unknownTarget })).toThrow(/not a function defined/);
  });
});

describe("plan rendering", () => {
  const plan = planPort(graph(), { group: "tu", graphLabel: "`fixture`", graphSha256: "abc" });
  const text = renderPlan(plan);

  it("has superswarm's sections: Contracts with fenced files, Epics with fields", () => {
    expect(text).toMatch(/^## Contracts$/m);
    expect(text).toMatch(/^## Epics$/m);
    expect(text).toContain("### Contract: `port-contracts/src-uriparse.h`");
    expect(epicField(text, "src-uriparse", "Writes")).toBe("`port/src-uriparse/**`");
    expect(epicField(text, "src-uriparse", "Verify")).toBe("`cargo test --manifest-path port/src-uriparse/Cargo.toml`");
  });

  it("contracts state the C ABI from the graph, and say what the graph lacks", () => {
    expect(text).toContain("// uriMemoryManagerIsComplete  [called from other modules]");
    expect(text).toContain("//   declared: src/UriMemory.h:60");
    expect(text).toContain("prototype: not recorded in the trace graph");
    expect(text).toContain('pub extern "C" fn uriParseUriA(');
    expect(text).toContain("`fva shim` (taylorelley/FVA#7)");
    // File-local (static) functions are not in the ABI.
    expect(text).not.toContain("// uriParseUriExMm");
    expect(text).toContain("1 function(s) with internal linkage are not part of the ABI.");
  });

  it("each module epic carries the open-pdd task flow", () => {
    const body = epicBody(text, "src-urirecompose");
    for (const needle of [
      "`fva assess --emit-intent`",
      "Spec lock",
      "`fva shim`",
      "`fva diff --diff port/src-urirecompose/diff`",
      "at least 90%",
      "`fva prove`",
      "proved, tested or assumed",
    ]) {
      expect(body).toContain(needle);
    }
    expect(text).not.toMatch(/\u2014/); // no em dashes anywhere in the plan
  });

  it("is deterministic: same input, same bytes, whatever the symbol order", () => {
    const again = renderPlan(planPort(graph(), { group: "tu", graphLabel: "`fixture`", graphSha256: "abc" }));
    expect(again).toBe(text);
    const g = graph();
    g.symbols.reverse();
    expect(renderPlan(planPort(g, { group: "tu", graphLabel: "`fixture`", graphSha256: "abc" }))).toBe(text);
  });
});

describe("run-plan validator (superswarm's documented rules)", () => {
  const base = renderPlan(planPort(graph(), { group: "tu", resolve: resolveFile }));

  it("rejects a dependency cycle, an unknown dependency and a missing Writes", () => {
    const cyc = base.replace("**Depends on:** none\n**Writes:** `port/src-urimemory/**`", "**Depends on:** src-urirecompose\n**Writes:** `port/src-urimemory/**`");
    expect(validateRunPlanText(cyc).join()).toMatch(/epic dependency cycle/);
    const unk = base.replace("**Depends on:** none", "**Depends on:** ghost");
    expect(validateRunPlanText(unk).join()).toMatch(/unknown epic ghost/);
    const nowrite = base.replace("**Writes:** `port/src-urimemory/**`", "**Writes:**");
    expect(validateRunPlanText(nowrite).join()).toMatch(/src-urimemory has no \*\*Writes:\*\*/);
  });

  it("rejects parallel epics sharing paths and epics writing contracts", () => {
    const shared = base.replace("`port/src-urirecompose/**`", "`port/src-uriparse/**`");
    expect(validateRunPlanText(shared).join()).toMatch(/can run at the same time/);
    const contract = base.replace("`port/src-urimemory/**`", "`port-contracts/**`");
    expect(validateRunPlanText(contract).join()).toMatch(/may write contract/);
  });
});

describe("CLI entry (plan-port)", () => {
  it("writes the plan and reports open gaps", () => {
    const dir = mkdtempSync(join(tmpdir(), "fva-planport-"));
    const out = join(dir, "plans", "port.md");
    const logs: string[] = [];
    const orig = console.log;
    console.log = (s: string) => logs.push(s);
    try {
      planPortMain({ graph: join(FIX, "uriparser-slice.trace.json"), out });
    } finally {
      console.log = orig;
    }
    const text = readFileSync(out, "utf-8");
    expect(text).toContain("sha256 `");
    expect(logs.join("\n")).toMatch(/3 open trace gap\(s\)/);
    expect(() => planPortMain({ graph: join(FIX, "uriparser-slice.trace.json"), out, group: "map" })).toThrow(/needs --map/);
  });
});

describe("review fixes: grouping identity, internal cross-module calls, assigned callees", () => {
  it("tu: keeps foo.c and foo.cpp as distinct modules", () => {
    const g: TraceGraph = {
      symbols: [
        sym({ usr: "c:@F@a", file: "/p/foo.c" }),
        sym({ usr: "c:@F@b", file: "/p/foo.cpp", calls: ["c:@F@a"] }),
      ],
    };
    const plan = planPort(g, { group: "tu" });
    expect(plan.modules).toHaveLength(2);
    expect(new Set(plan.modules.map((m) => m.slug)).size).toBe(2);
    expect(plan.modules.map((m) => m.files)).toEqual(expect.arrayContaining([["foo.c"], ["foo.cpp"]]));
  });

  it("dir: the source root is distinct from a nested directory with the same basename", () => {
    const g: TraceGraph = {
      symbols: [
        sym({ usr: "c:@F@a", file: "/p/src/a.c" }),
        sym({ usr: "c:@F@b", file: "/p/src/src/b.c", calls: ["c:@F@a"] }),
      ],
    };
    const plan = planPort(g, { group: "dir" });
    expect(plan.modules).toHaveLength(2);
    expect(new Set(plan.modules.map((m) => m.slug)).size).toBe(2);
    expect(plan.modules.map((m) => m.files)).toEqual(expect.arrayContaining([["a.c"], ["src/b.c"]]));
  });

  it("an internal (static) helper called from another module is a gap; same-module calls are not", () => {
    const helper = "c:/p/mod.c@F@helper";
    const g: TraceGraph = {
      symbols: [
        sym({ usr: "c:@F@api", file: "/p/mod.c", calls: [helper] }),
        sym({ usr: helper, file: "/p/mod.c" }),
      ],
    };
    const split = parseModuleMap(
      JSON.stringify({
        version: 1,
        modules: [
          { name: "A", functions: ["api"] },
          { name: "B", functions: ["helper"] },
        ],
      }),
    );
    const plan = planPort(g, { group: "map", map: split });
    const gap = plan.gaps.find((x) => x.id === `internal:${helper}`);
    expect(gap).toBeDefined();
    expect(gap!.kind).toBe("internal");
    expect(plan.modules.find((m) => m.name === "B")!.blockedBy).toContain(gap!.slug);
    expect(renderPlan(plan)).toContain("internal linkage");

    const together = parseModuleMap(
      JSON.stringify({ version: 1, modules: [{ name: "A", functions: ["api", "helper"] }] }),
    );
    expect(planPort(g, { group: "map", map: together }).gaps.filter((x) => x.kind === "internal")).toEqual([]);
  });

  it("an assigned unknown callee stays an implementation obligation of its module", () => {
    const g: TraceGraph = {
      symbols: [
        sym({ usr: "c:@F@a", file: "/p/a.c", calls: ["c:@F@x"] }),
        sym({ usr: "c:@F@b", file: "/p/b.c" }),
        sym({ usr: "c:@F@x", file: "/p/x.h", definition: false, calls: undefined }),
      ],
    };
    const m = parseModuleMap(
      JSON.stringify({
        version: 1,
        modules: [
          { name: "A", functions: ["a"] },
          { name: "B", functions: ["b"] },
        ],
      }),
    );
    const assigned = parseResolutions(
      JSON.stringify({
        version: 1,
        decisions: [{ gap: "unknown:c:@F@x", module: "B", rationale: "B will define x" }],
      }),
    );
    const plan = planPort(g, { group: "map", map: m, resolve: assigned });
    expect(plan.gaps).toEqual([]);
    const b = plan.modules.find((x) => x.name === "B")!;
    expect(b.assigned).toEqual([{ usr: "c:@F@x", name: "x", declaredAt: ["x.h:1"] }]);
    const text = renderPlan(plan);
    expect(text).toContain("must define");
    expect(text).toContain("x");

    const external = parseResolutions(
      JSON.stringify({
        version: 1,
        decisions: [{ gap: "unknown:c:@F@x", external: true, rationale: "keeps calling C x" }],
      }),
    );
    const plan2 = planPort(g, { group: "map", map: m, resolve: external });
    expect(plan2.modules.find((x) => x.name === "A")!.externalCalls).toEqual(["c:@F@x"]);
    expect(plan2.modules.find((x) => x.name === "B")!.assigned).toEqual([]);
  });
});

describe("review fixes round 2: unique displays, merge-name collisions", () => {
  it("allocates globally unique display names (foo.c / foo.cpp / foo.c.c)", () => {
    const g: TraceGraph = {
      symbols: [
        sym({ usr: "c:@F@a", file: "/p/foo.c" }),
        sym({ usr: "c:@F@b", file: "/p/foo.cpp" }),
        sym({ usr: "c:@F@c", file: "/p/foo.c.c", calls: ["c:@F@a"] }),
      ],
    };
    const plan = planPort(g, { group: "tu" });
    expect(new Set(plan.modules.map((m) => m.name)).size).toBe(3);
    const text = renderPlan(plan);
    const caller = plan.modules.find((m) => m.files.includes("foo.c.c"))!;
    const callee = plan.modules.find((m) => m.files.includes("foo.c"))!;
    expect(epicField(text, caller.slug, "Depends on")).toBe(callee.slug);
    expect(validateRunPlanText(text)).toEqual([]);
  });

  it("rejects a merge name matching a surviving module's display name; fresh names stay valid", () => {
    const g: TraceGraph = {
      symbols: [
        sym({ usr: "c:@F@a", file: "/p/a.c", calls: ["c:@F@b"] }),
        sym({ usr: "c:@F@b", file: "/p/b.c", calls: ["c:@F@a"] }),
        sym({ usr: "c:@F@z", file: "/p/z.c" }),
        sym({ usr: "c:@F@t", file: "/p/t.c", calls: ["c:@F@a"] }),
      ],
    };
    const clash = parseResolutions(
      JSON.stringify({
        version: 1,
        decisions: [{ gap: "cycle:a,b", action: "merge", name: "z", rationale: "test" }],
      }),
    );
    expect(() => planPort(g, { group: "tu", resolve: clash })).toThrow(/display name/);

    const fresh = parseResolutions(
      JSON.stringify({
        version: 1,
        decisions: [{ gap: "cycle:a,b", action: "merge", name: "z-merged", rationale: "test" }],
      }),
    );
    const plan = planPort(g, { group: "tu", resolve: fresh });
    expect(plan.modules.map((m) => m.name)).toEqual(expect.arrayContaining(["z", "z-merged"]));
    const text = renderPlan(plan);
    expect(validateRunPlanText(text)).toEqual([]);
    const merged = plan.modules.find((m) => m.name === "z-merged")!;
    const t = plan.modules.find((m) => m.name === "t")!;
    expect(epicField(text, t.slug, "Depends on")).toContain(merged.slug);
  });
});

// superswarm is not vendored. When SUPERSWARM_DIR points at a checkout,
// the generated plans go through superswarm's own parser (the one its
// broker runs at `superswarm start`). Without it this block is reported as
// skipped by vitest, and docs/status.md says so.
const SUPERSWARM_DIR = process.env.SUPERSWARM_DIR;
describe.skipIf(!SUPERSWARM_DIR)("superswarm's own run-plan parser (SUPERSWARM_DIR)", () => {
  it("accepts the generated plans, with and without open gaps", () => {
    const dir = mkdtempSync(join(tmpdir(), "fva-planport-ss-"));
    const open = join(dir, "open.md");
    const resolved = join(dir, "resolved.md");
    const mapped = join(dir, "mapped.md");
    writeFileSync(open, renderPlan(planPort(graph(), { group: "tu" })));
    writeFileSync(resolved, renderPlan(planPort(graph(), { group: "tu", resolve: resolveFile })));
    writeFileSync(mapped, renderPlan(planPort(graph(), { group: "map", map })));
    const script = resolve(__dirname, "..", "..", "..", "scripts", "validate-run-plan.mjs");
    const r = spawnSync("node", [script, SUPERSWARM_DIR!, open, resolved, mapped], { encoding: "utf-8" });
    expect(r.stderr).toBe("");
    expect(r.status).toBe(0);
    expect(r.stdout).toContain("open.md: accepted by superswarm parseRunPlan: 8 epics, 5 contracts");
    expect(r.stdout).toContain("src-uricommon<-[src-urimemory,gap-01]");
    expect(r.stdout).toContain("resolved.md: accepted by superswarm parseRunPlan: 4 epics, 4 contracts");
  });

  it("superswarm itself rejects a plan that leaves the cycle in Depends on", () => {
    const dir = mkdtempSync(join(tmpdir(), "fva-planport-ss-"));
    const bad = join(dir, "bad.md");
    const text = renderPlan(planPort(graph(), { group: "tu" })).replace(
      "**Depends on:** src-urimemory, gap-01",
      "**Depends on:** src-urimemory, gap-01, src-urinormalize",
    ).replace("**Depends on:** gap-01\n", "**Depends on:** gap-01, src-uricommon\n");
    writeFileSync(bad, text);
    const script = resolve(__dirname, "..", "..", "..", "scripts", "validate-run-plan.mjs");
    const r = spawnSync("node", [script, SUPERSWARM_DIR!, bad], { encoding: "utf-8" });
    expect(r.status).toBe(1);
    expect(r.stderr).toMatch(/epic dependency cycle/);
    expect(validateRunPlanText(text).join()).toMatch(/epic dependency cycle/);
  });
});
if (!SUPERSWARM_DIR) {
  console.warn(
    "planport.test: SUPERSWARM_DIR not set; the check against superswarm's own parser " +
      "(scripts/validate-run-plan.mjs) is skipped here. The in-repo validator tests above still run.",
  );
}

function epicSection(text: string, slug: string): string {
  const start = text.indexOf(`### Epic ${slug}:`);
  expect(start).toBeGreaterThanOrEqual(0);
  const next = text.indexOf("\n### ", start + 1);
  return text.slice(start, next < 0 ? undefined : next);
}
function epicField(text: string, slug: string, field: string): string {
  const m = epicSection(text, slug).match(new RegExp(`^\\*\\*${field}:\\*\\*\\s*(.*)$`, "m"));
  return m ? m[1].trim() : "";
}
function epicBody(text: string, slug: string): string {
  return epicSection(text, slug);
}
