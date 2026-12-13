/**
 * `fva plan-port` (taylorelley/FVA#6): turn a legacy call graph into a
 * superswarm run plan of leaf-first epics, one per module.
 *
 * Input: the `trace.json` that safety-analysis-toolkit's `safety trace`
 * writes into its run directory: `{ manifest, variant_graphs, symbols }`.
 * Each symbol is one record from the toolkit's Clang source index
 * (`safety-source-index`): USR, qualified name, file, line, column,
 * definition flag, direct callee USRs (`calls`) and a count of call sites
 * it could not resolve (`unresolved_calls`: indirect, virtual or lambda),
 * tagged with the logical build (`build_group`) it was indexed under.
 * The graph is per build; this module reads one build at a time.
 *
 * Output: a run plan in superswarm's format (swarm/run-plan.js): an
 * `## Contracts` section (one `### Contract: \`path\`` per module, with
 * its content in a code block) and an `## Epics` section (one
 * `### Epic <slug>: <title>` per module, with `**Depends on:**`,
 * `**Writes:**` and `**Verify:**`).
 *
 * Nothing is broken silently. Every module cycle, every call the toolkit
 * could not resolve and every edge to a function that is declared in the
 * sources but defined nowhere in this build is a listed gap. Each gap gets
 * its own epic that a person must close; the affected module epics depend
 * on it, so superswarm cannot start them first. A person resolves gaps by
 * regrouping (the `--map` file) or by recording decisions in a
 * `--resolve` file, then regenerates the plan.
 *
 * What the trace graph does not carry is said out loud: it records names,
 * USRs and locations, not types, so the contracts name each function and
 * where it is declared, and leave the prototype to `fva shim`
 * (taylorelley/FVA#7), which reads the headers.
 */
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { basename, dirname, extname, relative, sep } from "node:path";

// ---------------------------------------------------------------- input

/** One record of the toolkit's source index (src/trace.rs `Symbol`). */
export interface TraceSymbol {
  usr: string;
  name: string;
  file: string;
  line: number;
  column: number;
  definition: boolean;
  comment?: string;
  macro_expansion?: boolean;
  template_parent?: string;
  template_kind?: string;
  calls?: string[];
  unresolved_calls?: number;
  build_group?: string;
  variant?: string;
}

/** The toolkit's `trace.json`. Only `symbols` is read here. */
export interface TraceGraph {
  manifest?: unknown;
  variant_graphs?: Record<string, unknown>;
  symbols: TraceSymbol[];
}

export type GroupMode = "dir" | "tu" | "map";

/** `--map` file: which files or functions make up each module. */
export interface ModuleMap {
  version: 1;
  modules: { name: string; files?: string[]; functions?: string[] }[];
}

/**
 * `--resolve` file: one decision per gap, keyed by the gap id the plan
 * prints. Every decision needs a rationale; a decision for a gap that is
 * not in the graph is an error (stale decisions are never ignored).
 */
export interface Resolutions {
  version: 1;
  decisions: Decision[];
}

export interface Decision {
  gap: string;
  rationale: string;
  /** indirect: the functions (USR or unique name) the call sites can reach. */
  targets?: string[];
  /** unknown: the callee is outside the port (a library the port keeps calling). */
  external?: boolean;
  /** unknown: the module that will define the callee. */
  module?: string;
  /** cycle: merge the modules into one epic, or break named module edges. */
  action?: "merge" | "break";
  /** cycle + merge: the merged module's name (default: members joined by "+"). */
  name?: string;
  /** cycle + break: module edges to drop (the caller keeps calling the C side). */
  drop?: { from: string; to: string }[];
}

export interface PlanPortOptions {
  group: GroupMode;
  map?: ModuleMap;
  resolve?: Resolutions;
  /** Which `build_group` to plan; required when the graph has several. */
  build?: string;
  /** Paths are made relative to this; default: the common directory of every symbol in the build. */
  sourceRoot?: string;
  /** Shown in the plan header; default "trace graph". */
  graphLabel?: string;
  /** Shown in the plan header (sha256 of the graph file), for provenance. */
  graphSha256?: string;
}

// --------------------------------------------------------------- output

export interface PortFunction {
  usr: string;
  name: string;
  file: string; // relative to the source root
  line: number;
  module: string;
  /** External linkage, as far as the USR shows (a `c:<file>@F@` USR is file-local). */
  external: boolean;
  /** Where the toolkit saw it declared (non-defining records), relative. */
  declaredAt: string[];
  unresolvedCalls: number;
  calledFromOtherModules: boolean;
  cxx: boolean;
}

export interface PortModule {
  name: string;
  slug: string;
  files: string[];
  functions: PortFunction[];
  /** Modules this one calls (after decisions), excluding itself. */
  deps: string[];
  /** Callee USRs outside the indexed sources (e.g. the C library). */
  externalCalls: string[];
  /**
   * Declared-but-undefined callees a `--resolve` decision assigns to this
   * module: not functions indexed here, but this module must define them.
   */
  assigned?: { usr: string; name: string; declaredAt: string[] }[];
  /** Gap ids that block this module directly. */
  blockedBy: string[];
  /** Index into the leaf-first order. */
  order: number;
}

export type GapKind = "cycle" | "indirect" | "unknown" | "internal";

export interface Gap {
  id: string;
  slug: string;
  kind: GapKind;
  message: string;
  modules: string[];
  where?: string;
  howToResolve: string;
}

export interface PortPlan {
  title: string;
  build: string;
  sourceRoot: string;
  group: GroupMode;
  modules: PortModule[]; // leaf-first
  gaps: Gap[];
  /** Decisions applied from --resolve, in the order applied. */
  applied: string[];
  graphLabel: string;
  graphSha256?: string;
}

export class PlanPortError extends Error {}

// ------------------------------------------------------------ parsing

export function parseTraceGraph(text: string): TraceGraph {
  let raw: unknown;
  try {
    raw = JSON.parse(text);
  } catch (e) {
    throw new PlanPortError(`trace graph is not JSON: ${(e as Error).message}`);
  }
  if (!raw || typeof raw !== "object" || !Array.isArray((raw as TraceGraph).symbols)) {
    throw new PlanPortError(
      "trace graph has no `symbols` array: expected the trace.json that `safety trace` writes " +
        "({ manifest, variant_graphs, symbols })",
    );
  }
  const g = raw as TraceGraph;
  g.symbols.forEach((s, i) => {
    for (const k of ["usr", "name", "file"] as const) {
      if (typeof s[k] !== "string" || !s[k]) {
        throw new PlanPortError(`symbol ${i} has no ${k}`);
      }
    }
    if (typeof s.definition !== "boolean") throw new PlanPortError(`symbol ${i} (${s.name}) has no definition flag`);
    if (s.definition && !Array.isArray(s.calls)) {
      throw new PlanPortError(
        `symbol ${s.name} has no \`calls\` list: this trace graph carries no call edges ` +
          "(it predates the toolkit's call export); re-run `safety trace` with a current toolkit",
      );
    }
  });
  return g;
}

export function parseModuleMap(text: string): ModuleMap {
  const m = JSON.parse(text) as ModuleMap;
  if (m.version !== 1 || !Array.isArray(m.modules)) {
    throw new PlanPortError('map file must be {"version": 1, "modules": [{"name", "files"?, "functions"?}]}');
  }
  const names = new Set<string>();
  for (const mod of m.modules) {
    if (!mod.name) throw new PlanPortError("map module without a name");
    if (names.has(mod.name)) throw new PlanPortError(`map module ${mod.name} appears twice`);
    names.add(mod.name);
  }
  return m;
}

export function parseResolutions(text: string): Resolutions {
  const r = JSON.parse(text) as Resolutions;
  if (r.version !== 1 || !Array.isArray(r.decisions)) {
    throw new PlanPortError('resolve file must be {"version": 1, "decisions": [...]}');
  }
  const seen = new Set<string>();
  for (const d of r.decisions) {
    if (!d.gap) throw new PlanPortError("decision without a gap id");
    if (seen.has(d.gap)) throw new PlanPortError(`two decisions for ${d.gap}`);
    seen.add(d.gap);
    if (typeof d.rationale !== "string" || !d.rationale.trim()) {
      throw new PlanPortError(`decision for ${d.gap} has no rationale (a person states why)`);
    }
  }
  return r;
}

// ---------------------------------------------------------- utilities

/** Glob to RegExp: `**` crosses `/`, `*` and `?` do not. */
export function globToRegExp(glob: string): RegExp {
  let re = "";
  for (let i = 0; i < glob.length; i++) {
    const c = glob[i];
    if (c === "*") {
      if (glob[i + 1] === "*") {
        i++;
        if (glob[i + 1] === "/") {
          i++;
          re += "(?:.*/)?";
        } else {
          re += ".*";
        }
      } else {
        re += "[^/]*";
      }
    } else if (c === "?") {
      re += "[^/]";
    } else {
      re += c.replace(/[.+^${}()|[\]\\]/g, "\\$&");
    }
  }
  return new RegExp(`^${re}$`);
}

function commonDir(files: string[]): string {
  if (!files.length) return "";
  const parts = files.map((f) => dirname(f).split(sep));
  const first = parts[0];
  let n = first.length;
  for (const p of parts) {
    let i = 0;
    while (i < n && i < p.length && p[i] === first[i]) i++;
    n = i;
  }
  return first.slice(0, n).join(sep) || sep;
}

function toPosix(p: string): string {
  return p.split(sep).join("/");
}

/** A superswarm epic slug: lowercase letters, digits and dashes, at most 40. */
export function slugify(name: string): string {
  let s = name
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "");
  if (!s) s = "module";
  if (s === "none" || /^gap-\d/.test(s)) s = `m-${s}`;
  return s.slice(0, 36).replace(/-+$/, "");
}

/** A C function USR with a file prefix (`c:UriParse.c@F@x`) has internal linkage. */
function hasExternalLinkage(usr: string): boolean {
  return !/^c:[^@]+@F@/.test(usr);
}

const byString = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);

// ------------------------------------------------------------- Tarjan

/**
 * Tarjan's strongly connected components. Nodes and successors are visited
 * in sorted order, so the result is deterministic. Each component's
 * members are sorted.
 */
export function tarjan(nodes: string[], succ: (n: string) => string[]): string[][] {
  let index = 0;
  const idx = new Map<string, number>();
  const low = new Map<string, number>();
  const onStack = new Set<string>();
  const stack: string[] = [];
  const out: string[][] = [];
  const strong = (v: string): void => {
    idx.set(v, index);
    low.set(v, index);
    index++;
    stack.push(v);
    onStack.add(v);
    for (const w of [...succ(v)].sort(byString)) {
      if (!idx.has(w)) {
        strong(w);
        low.set(v, Math.min(low.get(v)!, low.get(w)!));
      } else if (onStack.has(w)) {
        low.set(v, Math.min(low.get(v)!, idx.get(w)!));
      }
    }
    if (low.get(v) === idx.get(v)) {
      const comp: string[] = [];
      let w: string;
      do {
        w = stack.pop()!;
        onStack.delete(w);
        comp.push(w);
      } while (w !== v);
      out.push(comp.sort(byString));
    }
  };
  for (const n of [...nodes].sort(byString)) if (!idx.has(n)) strong(n);
  return out;
}

/**
 * Leaf-first order of the components: a component comes after every
 * component it depends on. Ties go to the component whose first member
 * sorts first.
 */
export function leafFirst(comps: string[][], deps: (n: string) => string[]): string[][] {
  const compOf = new Map<string, number>();
  comps.forEach((c, i) => c.forEach((n) => compOf.set(n, i)));
  const needs = comps.map((c, i) => {
    const s = new Set<number>();
    for (const n of c) for (const d of deps(n)) if (compOf.get(d) !== i) s.add(compOf.get(d)!);
    return s;
  });
  const placed = new Set<number>();
  const order: string[][] = [];
  while (order.length < comps.length) {
    const ready = comps
      .map((c, i) => ({ c, i }))
      .filter(({ i }) => !placed.has(i) && [...needs[i]].every((d) => placed.has(d)))
      .sort((a, b) => byString(a.c[0], b.c[0]));
    // The condensation is acyclic, so something is always ready.
    const next = ready[0];
    placed.add(next.i);
    order.push(next.c);
  }
  return order;
}

// ------------------------------------------------------------ planning

interface Fn {
  usr: string;
  name: string;
  file: string;
  line: number;
  calls: Set<string>;
  unresolved: number;
  cxx: boolean;
}

/** Build the port plan from a trace graph. Pure: data in, data out. */
export function planPort(graph: TraceGraph, opts: PlanPortOptions): PortPlan {
  // -- the build
  const groups = [...new Set(graph.symbols.map((s) => s.build_group || "default"))].sort(byString);
  let build = opts.build;
  if (!build) {
    if (groups.length > 1) {
      throw new PlanPortError(
        `the trace graph has ${groups.length} builds (${groups.join(", ")}); pick one with --build <name>`,
      );
    }
    build = groups[0] ?? "default";
  } else if (!groups.includes(build)) {
    throw new PlanPortError(`build ${build} is not in the trace graph (has: ${groups.join(", ")})`);
  }
  const symbols = graph.symbols.filter((s) => (s.build_group || "default") === build);

  // -- functions (a USR defined in several variants or headers merges)
  const fns = new Map<string, Fn>();
  const declared = new Map<string, Set<string>>();
  for (const s of symbols) {
    if (!s.definition) {
      const set = declared.get(s.usr) ?? new Set<string>();
      set.add(`${s.file}:${s.line}`);
      declared.set(s.usr, set);
      continue;
    }
    const prev = fns.get(s.usr);
    const calls = new Set(s.calls ?? []);
    const unresolved = s.unresolved_calls ?? 0;
    const cxx = s.name.includes("::") || (s.template_kind ?? "none") !== "none";
    if (!prev) {
      fns.set(s.usr, { usr: s.usr, name: s.name, file: s.file, line: s.line, calls, unresolved, cxx });
    } else {
      for (const c of calls) prev.calls.add(c);
      prev.unresolved = Math.max(prev.unresolved, unresolved);
      if (s.file < prev.file || (s.file === prev.file && s.line < prev.line)) {
        prev.file = s.file;
        prev.line = s.line;
      }
    }
  }
  if (!fns.size) throw new PlanPortError(`build ${build} has no function definitions`);
  const root = opts.sourceRoot ?? commonDir(symbols.map((s) => s.file));
  const rel = (f: string): string => toPosix(relative(root, f) || basename(f));

  // -- modules
  // Grouping identity is distinct from the display name: two translation
  // units (`foo.c`, `foo.cpp`) display alike but are different modules, and
  // the source-root directory (identity `.`) is distinct from a nested
  // directory that happens to share the root's basename. Slugs come from
  // the display name and are deduplicated where displays collide.
  const moduleOf = new Map<string, string>();
  const displayById = new Map<string, string>();
  const unmapped: string[] = [];
  for (const f of [...fns.values()].sort((a, b) => byString(a.usr, b.usr))) {
    const r = rel(f.file);
    let m: string | undefined;
    if (opts.group === "tu") {
      m = r;
      displayById.set(m, r.slice(0, r.length - extname(r).length));
    } else if (opts.group === "dir") {
      const d = dirname(r);
      m = d;
      displayById.set(m, d === "." ? basename(root) || "root" : d);
    } else {
      if (!opts.map) throw new PlanPortError("--group map needs --map <file>");
      const byFn = opts.map.modules.filter((x) => (x.functions ?? []).some((n) => n === f.name || n === f.usr));
      const byFile = opts.map.modules.filter((x) => (x.files ?? []).some((g) => globToRegExp(g).test(r)));
      const hits = byFn.length ? byFn : byFile;
      if (hits.length > 1) {
        throw new PlanPortError(
          `${f.name} (${r}) matches several map modules: ${hits.map((h) => h.name).join(", ")}`,
        );
      }
      m = hits[0]?.name;
      if (!m) unmapped.push(`${f.name} (${r})`);
    }
    if (m) {
      moduleOf.set(f.usr, m);
      if (!displayById.has(m)) displayById.set(m, m);
    }
  }
  if (unmapped.length) {
    throw new PlanPortError(`the map leaves ${unmapped.length} function(s) in no module: ${unmapped.join(", ")}`);
  }
  // Allocate globally unique display names, replacements included: claiming
  // in identity order, a taken base falls back to the full identity (the
  // source root to "<basename> (root)"), then to numbered suffixes. A naive
  // one-pass fixup can itself collide (foo.c.c already displays as foo.c,
  // which is foo.c's fallback), leaving two modules sharing one display
  // name — which renderPlan's name-keyed slug map then resolves to the
  // wrong (or self) epic.
  const claimedDisplays = new Set<string>();
  const claimDisplay = (base: string, fallback: string): string => {
    let cand = claimedDisplays.has(base) ? fallback : base;
    for (let k = 2; claimedDisplays.has(cand); k++) cand = `${fallback}-${k}`;
    claimedDisplays.add(cand);
    return cand;
  };
  for (const id of [...displayById.keys()].sort(byString)) {
    const base = displayById.get(id)!;
    displayById.set(id, claimDisplay(base, id === "." ? `${base} (root)` : id));
  }
  const displayOf = (id: string): string => displayById.get(id) ?? id;
  /** A decision names modules by display name; resolve back to the grouping identity. */
  const identityForDisplay = (name: string, gap: string): string => {
    const hits = [...displayById.entries()].filter(([, d]) => d === name).map(([i]) => i);
    if (hits.length === 1) return hits[0];
    if (hits.length > 1) {
      throw new PlanPortError(
        `decision ${gap}: module ${name} is ambiguous (${hits.sort(byString).join(", ")} share that display name); regroup or rename in the map`,
      );
    }
    throw new PlanPortError(`decision ${gap}: no module ${name}`);
  };

  // -- decisions
  const decisions = new Map((opts.resolve?.decisions ?? []).map((d) => [d.gap, d]));
  const used = new Set<string>();
  const applied: string[] = [];
  const resolveFn = (ref: string, gap: string): string => {
    if (fns.has(ref)) return ref;
    const named = [...fns.values()].filter((f) => f.name === ref);
    if (named.length === 1) return named[0].usr;
    throw new PlanPortError(
      `decision ${gap}: target ${ref} is ${named.length ? "ambiguous (give its USR)" : "not a function defined in this build"}`,
    );
  };

  // -- function-level edges, gaps for unresolved and unknown calls
  const gaps: Gap[] = [];
  const modEdges = new Map<string, Set<string>>();
  const externalCalls = new Map<string, Set<string>>();
  const allModules = [...new Set(moduleOf.values())].sort(byString);
  for (const m of allModules) {
    modEdges.set(m, new Set());
    externalCalls.set(m, new Set());
  }
  const addEdge = (from: string, toUsr: string): void => {
    const to = moduleOf.get(toUsr)!;
    if (to !== from) modEdges.get(from)!.add(to);
  };
  const fnEdges: [string, string][] = [];
  const unknownCalls = new Map<string, { callers: string[]; modules: Set<string> }>();
  /** Declared-but-undefined callees assigned to a module by decision, keyed by module identity then callee USR. */
  const assignedById = new Map<string, Map<string, { usr: string; name: string; declaredAt: string[] }>>();
  const nameOfUsr = (usr: string): string => usr.split("@F@")[1] ?? usr;
  const relLoc = (x: string): string => {
    const lm = x.match(/^(.*):(\d+)$/)!;
    return `${rel(lm[1])}:${lm[2]}`;
  };
  for (const f of [...fns.values()].sort((a, b) => byString(a.usr, b.usr))) {
    const m = moduleOf.get(f.usr)!;
    const where = `${rel(f.file)}:${f.line}`;
    for (const c of [...f.calls].sort(byString)) {
      if (fns.has(c)) {
        addEdge(m, c);
        fnEdges.push([f.usr, c]);
        continue;
      }
      if (!declared.has(c)) {
        // The index skips system headers: a callee it never saw declared
        // is outside the sources (the C library, a platform API).
        externalCalls.get(m)!.add(c);
        continue;
      }
      const id = `unknown:${c}`;
      const d = decisions.get(id);
      if (d) {
        used.add(id);
        if (d.external) {
          externalCalls.get(m)!.add(c);
        } else if (d.module) {
          const target = identityForDisplay(d.module, id);
          if (!modEdges.has(target)) throw new PlanPortError(`decision ${id}: no module ${d.module}`);
          if (target !== m) modEdges.get(m)!.add(target);
          // The dependency alone does not tell the target module to write
          // the callee (it has no definition here): keep the obligation.
          const per = assignedById.get(target) ?? new Map<string, { usr: string; name: string; declaredAt: string[] }>();
          per.set(c, {
            usr: c,
            name: nameOfUsr(c),
            declaredAt: [...(declared.get(c) ?? [])].map(relLoc).sort(byString),
          });
          assignedById.set(target, per);
        } else {
          throw new PlanPortError(`decision ${id} needs "external": true or "module": "<name>"`);
        }
        if (!applied.includes(id)) applied.push(id);
        continue;
      }
      const u = unknownCalls.get(c) ?? { callers: [], modules: new Set<string>() };
      u.callers.push(`${f.name} (${where})`);
      u.modules.add(m);
      unknownCalls.set(c, u);
    }
    if (f.unresolved > 0) {
      const id = `indirect:${f.usr}`;
      const d = decisions.get(id);
      if (d) {
        used.add(id);
        if (!Array.isArray(d.targets)) {
          throw new PlanPortError(`decision ${id} needs "targets": [...] (an empty list states the calls stay outside the port)`);
        }
        for (const t of d.targets) {
          const u = resolveFn(t, id);
          addEdge(m, u);
          fnEdges.push([f.usr, u]);
        }
        applied.push(id);
      } else {
        gaps.push({
          id,
          slug: "",
          kind: "indirect",
          // The toolkit's own wording (src/trace.rs), so the two reports match.
          message: `${f.unresolved} indirect, virtual or lambda call relationships unresolved for ${f.name}`,
          modules: [m],
          where,
          howToResolve:
            `name every function the call sites can reach: ` +
            `{"gap": "${id}", "targets": ["<usr or name>", ...], "rationale": "..."}`,
        });
      }
    }
  }

  for (const [c, u] of [...unknownCalls].sort((a, b) => byString(a[0], b[0]))) {
    const id = `unknown:${c}`;
    const decl = [...declared.get(c)!].map(relLoc).sort(byString);
    gaps.push({
      id,
      slug: "",
      kind: "unknown",
      message: `${c} is declared at ${decl.join(", ")} but defined nowhere in build ${build}; called by ${u.callers.join(", ")}`,
      modules: [...u.modules],
      howToResolve:
        `add the defining translation unit to the build and re-run \`safety trace\`, or record ` +
        `{"gap": "${id}", "external": true, "rationale": "..."} (the port keeps calling it as a C import) or ` +
        `{"gap": "${id}", "module": "<name>", "rationale": "..."} (that module will define it)`,
    });
  }

  // -- cycles: apply merge/break decisions until none applies, then the
  //    cycles left are gaps.
  const members = new Map<string, string[]>(allModules.map((m) => [m, [m]]));
  for (;;) {
    const comps = tarjan([...modEdges.keys()], (n) => [...modEdges.get(n)!]).filter((c) => c.length > 1);
    let changed = false;
    for (const comp of comps) {
      const id = `cycle:${comp.map(displayOf).join(",")}`;
      const d = decisions.get(id);
      if (!d) continue;
      used.add(id);
      applied.push(id);
      changed = true;
      if (d.action === "merge") {
        const name = d.name ?? comp.map(displayOf).join("+");
        if (modEdges.has(name) && !comp.includes(name)) {
          throw new PlanPortError(`decision ${id}: merged name ${name} is already a module`);
        }
        // Identity is not the whole story: a surviving module may display
        // under this name (TU grouping: z.c displays as z). Two modules
        // sharing a display name break name-keyed rendering/ordering.
        const clashId = [...displayById.entries()].find(([mid, disp]) => disp === name && !comp.includes(mid))?.[0];
        if (clashId !== undefined) {
          throw new PlanPortError(
            `decision ${id}: merged name ${name} is already the display name of surviving module ${clashId} (${name}); pick a fresh name`,
          );
        }
        const edges = new Set<string>();
        const ext = new Set<string>();
        const mem: string[] = [];
        const asg = new Map<string, { usr: string; name: string; declaredAt: string[] }>();
        for (const c of comp) {
          for (const e of modEdges.get(c)!) if (!comp.includes(e)) edges.add(e);
          for (const e of externalCalls.get(c)!) ext.add(e);
          for (const [usr, v] of assignedById.get(c) ?? []) asg.set(usr, v);
          mem.push(...members.get(c)!);
          modEdges.delete(c);
          externalCalls.delete(c);
          assignedById.delete(c);
          members.delete(c);
          displayById.delete(c);
        }
        if (asg.size) assignedById.set(name, asg);
        displayById.set(name, name);
        modEdges.set(name, edges);
        externalCalls.set(name, ext);
        members.set(name, mem.sort(byString));
        for (const [, s] of modEdges) {
          if ([...s].some((x) => comp.includes(x))) {
            for (const c of comp) s.delete(c);
            s.add(name);
          }
        }
        for (const [usr, m] of moduleOf) if (comp.includes(m)) moduleOf.set(usr, name);
        for (const g of gaps) g.modules = [...new Set(g.modules.map((m) => (comp.includes(m) ? name : m)))];
      } else if (d.action === "break") {
        if (!d.drop?.length) throw new PlanPortError(`decision ${id}: "break" needs "drop": [{"from", "to"}]`);
        for (const e of d.drop) {
          const from = identityForDisplay(e.from, id);
          const to = identityForDisplay(e.to, id);
          if (!comp.includes(from) || !comp.includes(to) || !modEdges.get(from)!.has(to)) {
            throw new PlanPortError(`decision ${id}: ${e.from} -> ${e.to} is not an edge of this cycle`);
          }
          modEdges.get(from)!.delete(to);
        }
      } else {
        throw new PlanPortError(`decision ${id} needs "action": "merge" or "break"`);
      }
    }
    if (!changed) break;
  }
  const stale = [...decisions.keys()].filter((k) => !used.has(k)).sort(byString);
  if (stale.length) {
    throw new PlanPortError(
      `decision(s) for gaps not in this graph: ${stale.join(", ")} (stale decisions are not ignored; remove or fix them)`,
    );
  }

  // Internal-linkage helpers called across a module boundary: the callee's
  // module ABI excludes them, so separate Rust modules cannot follow the
  // stated contract for that call until the split changes. Same-module
  // callers are fine and stay excluded without a gap.
  const internalCallers = new Map<string, string[]>();
  for (const [a, b] of fnEdges) {
    if (moduleOf.get(a) !== moduleOf.get(b) && !hasExternalLinkage(b)) {
      const caller = fns.get(a)!;
      const list = internalCallers.get(b) ?? [];
      list.push(`${caller.name} (${rel(caller.file)}:${caller.line})`);
      internalCallers.set(b, list);
    }
  }
  for (const [usr, callers] of [...internalCallers].sort((x, y) => byString(x[0], y[0]))) {
    const callee = fns.get(usr)!;
    const where = `${rel(callee.file)}:${callee.line}`;
    gaps.push({
      id: `internal:${usr}`,
      slug: "",
      kind: "internal",
      message:
        `${callee.name} (${where}) has internal linkage but is called from another module by ` +
        `${[...new Set(callers)].sort(byString).join(", ")}; its module's ABI contract excludes it, ` +
        "so the split needs a linkage change or regrouping",
      modules: [moduleOf.get(usr)!],
      where,
      howToResolve:
        `regroup so ${callee.name} and its callers share a module, or give ${callee.name} external linkage ` +
        `(drop static) and re-run \`safety trace\``,
    });
  }

  const comps = tarjan([...modEdges.keys()], (n) => [...modEdges.get(n)!]);
  const cycleGaps: Gap[] = [];
  for (const comp of comps.filter((c) => c.length > 1)) {
    const id = `cycle:${comp.map(displayOf).join(",")}`;
    const edges = comp.flatMap((a) => [...modEdges.get(a)!].filter((b) => comp.includes(b)).sort(byString).map((b) => `${a} -> ${b}`));
    cycleGaps.push({
      id,
      slug: "",
      kind: "cycle",
      message: `module cycle: ${edges.join(", ")}`,
      modules: [...comp],
      howToResolve:
        `regroup in the map file so the cycle sits in one module, or record ` +
        `{"gap": "${id}", "action": "merge", "name"?: "...", "rationale": "..."} or ` +
        `{"gap": "${id}", "action": "break", "drop": [{"from": "...", "to": "..."}], "rationale": "..."} ` +
        `(a dropped edge means the caller keeps calling the C side through the ABI until both are ported)`,
    });
  }
  const kindRank: Record<GapKind, number> = { cycle: 0, indirect: 1, internal: 2, unknown: 3 };
  const allGaps = [...cycleGaps, ...gaps].sort((a, b) => kindRank[a.kind] - kindRank[b.kind] || byString(a.id, b.id));
  allGaps.forEach((g, i) => {
    g.slug = `gap-${String(i + 1).padStart(2, "0")}`;
    g.modules = [...new Set(g.modules.map((x) => displayOf(x)))].sort(byString);
  });

  // -- order, slugs, module records
  const order = leafFirst(comps, (n) => [...modEdges.get(n)!]).flat();
  const slugs = new Map<string, string>();
  const taken = new Set<string>();
  for (const m of [...order].sort(byString)) {
    const base = slugify(displayOf(m));
    let s = base;
    for (let k = 2; taken.has(s); k++) s = `${base}-${k}`;
    taken.add(s);
    slugs.set(m, s);
  }
  const fnList = [...fns.values()];
  const calledFromOther = new Set(fnEdges.filter(([a, b]) => moduleOf.get(a) !== moduleOf.get(b)).map(([, b]) => b));
  const modules: PortModule[] = order.map((m, i) => {
    const mine = fnList
      .filter((f) => moduleOf.get(f.usr) === m)
      .sort((a, b) => byString(a.name, b.name) || byString(a.usr, b.usr))
      .map<PortFunction>((f) => ({
        usr: f.usr,
        name: f.name,
        file: rel(f.file),
        line: f.line,
        module: m,
        external: hasExternalLinkage(f.usr),
        declaredAt: [...(declared.get(f.usr) ?? [])].map(relLoc).sort(byString),
        unresolvedCalls: f.unresolved,
        calledFromOtherModules: calledFromOther.has(f.usr),
        cxx: f.cxx,
      }));
    return {
      name: displayOf(m),
      slug: slugs.get(m)!,
      files: [...new Set(mine.map((f) => f.file))].sort(byString),
      functions: mine,
      deps: [...new Set([...modEdges.get(m)!].map(displayOf))].sort(byString),
      externalCalls: [...externalCalls.get(m)!].sort(byString),
      assigned: [...(assignedById.get(m)?.values() ?? [])].sort((a, b) => byString(a.usr, b.usr)),
      blockedBy: allGaps.filter((g) => g.modules.includes(displayOf(m))).map((g) => g.slug),
      order: i,
    };
  });

  return {
    title: `Port run plan: ${basename(root) || "sources"} (build ${build}, grouped by ${opts.group})`,
    build,
    sourceRoot: root,
    group: opts.group,
    modules,
    gaps: allGaps,
    applied,
    graphLabel: opts.graphLabel ?? "trace graph",
    graphSha256: opts.graphSha256,
  };
}

// ------------------------------------------------------------ rendering

export const CONTRACT_DIR = "port-contracts";
export const PORT_DIR = "port";
export const GAP_DIR = "port-gaps";

export function contractPath(m: PortModule): string {
  return `${CONTRACT_DIR}/${m.slug}.h`;
}

/** The contract file: the module's C ABI, as far as the graph shows it. */
export function renderContract(m: PortModule, plan: PortPlan): string {
  const abi = m.functions.filter((f) => f.external);
  const internal = m.functions.length - abi.length;
  const L: string[] = [];
  L.push(`// C ABI contract: module ${m.name} (epic ${m.slug}).`);
  L.push(`// Generated by \`fva plan-port\` from ${plan.graphLabel}, build ${plan.build}.`);
  L.push("// Contracts change only by an architect decision; no task edits this file.");
  L.push("//");
  L.push("// The trace graph records names, USRs and locations, not types, so no");
  L.push("// prototype below is invented. Take each prototype from the declaration");
  L.push("// named; `fva shim` (taylorelley/FVA#7) generates the header and the Rust");
  L.push("// `extern \"C\"` signatures from it.");
  L.push("");
  L.push(`#ifndef FVA_PORT_${m.slug.toUpperCase().replace(/-/g, "_")}_H`);
  L.push(`#define FVA_PORT_${m.slug.toUpperCase().replace(/-/g, "_")}_H`);
  L.push("");
  if (!abi.length) {
    L.push("// No function with external linkage: this module exports no C ABI.");
  }
  for (const f of abi) {
    L.push(`// ${f.name}${f.calledFromOtherModules ? "  [called from other modules]" : ""}`);
    L.push(`//   USR: ${f.usr}`);
    L.push(`//   defined: ${f.file}:${f.line}`);
    L.push(`//   declared: ${f.declaredAt.length ? f.declaredAt.join(", ") : "no separate declaration indexed"}`);
    L.push("//   prototype: not recorded in the trace graph (see the declaration)");
    if (f.cxx) {
      L.push("//   note: a C++ symbol; it needs an extern \"C\" wrapper before it is a C ABI");
    }
    L.push("//   Rust shape (types from the C prototype):");
    L.push("//     #[no_mangle]");
    L.push(`//     pub extern "C" fn ${f.cxx ? f.name.replace(/\W+/g, "_") : f.name}(/* C parameters */) -> /* C return type */`);
    L.push("");
  }
  if (m.assigned?.length) {
    L.push("// Functions this module must define (assigned by a --resolve decision:");
    L.push("// declared in the sources, defined nowhere in this build):");
    for (const a of m.assigned) {
      L.push(`// ${a.name}  [must define]`);
      L.push(`//   USR: ${a.usr}`);
      L.push(`//   declared: ${a.declaredAt.join(", ")}`);
      L.push("//   prototype: not recorded in the trace graph (see the declaration)");
    }
    L.push("");
  }
  if (internal) {
    L.push(`// ${internal} function(s) with internal linkage are not part of the ABI.`);
    L.push("");
  }
  L.push(`#endif`);
  return L.join("\n");
}

function epicTitle(m: PortModule): string {
  return `Port ${m.name} to Rust behind its C ABI`;
}

export function renderPlan(plan: PortPlan): string {
  const L: string[] = [];
  const blocked = plan.modules.filter((m) => m.blockedBy.length);
  const bySlugOfName = new Map(plan.modules.map((m) => [m.name, m.slug]));
  L.push(`# ${plan.title}`);
  L.push("");
  L.push(
    `**Goal:** port the ${plan.modules.length} module(s) of build \`${plan.build}\` leaf-first, ` +
      "each behind its C ABI, following the open-pdd flow (intent, spec lock, translation, " +
      "differential tests, coverage, proofs).",
  );
  L.push("");
  L.push(
    `Generated by \`fva plan-port\` from ${plan.graphLabel}` +
      (plan.graphSha256 ? ` (sha256 \`${plan.graphSha256}\`)` : "") +
      `; source root \`${toPosix(plan.sourceRoot)}\`, grouped by ${plan.group}. ` +
      "Regenerate rather than edit: the plan is a function of the graph, the grouping and the decisions.",
  );
  L.push("");
  if (plan.gaps.length) {
    L.push(
      `**Status:** NOT READY. ${plan.gaps.length} trace gap(s) need a person's decision; ` +
        `${blocked.length} of ${plan.modules.length} module epic(s) are blocked on them directly, ` +
        "and every epic that depends on a blocked epic waits too.",
    );
  } else {
    L.push("**Status:** no open trace gaps in this build.");
  }
  L.push("");

  L.push("## Trace gaps");
  L.push("");
  if (!plan.gaps.length) {
    L.push("None open.");
  } else {
    L.push("Each gap is an epic below that a person must close. Nothing here was resolved automatically.");
    L.push("");
    L.push("| Gap | Id | Kind | What | Blocks |");
    L.push("|---|---|---|---|---|");
    for (const g of plan.gaps) {
      L.push(
        `| ${g.slug} | \`${g.id}\` | ${g.kind} | ${g.message.replace(/\|/g, "\\|")}${g.where ? ` (${g.where})` : ""} | ` +
          `${g.modules.map((m) => bySlugOfName.get(m)).join(", ")} |`,
      );
    }
  }
  if (plan.applied.length) {
    L.push("");
    L.push("Decisions applied from the resolve file: " + plan.applied.map((a) => `\`${a}\``).join(", ") + ".");
  }
  L.push("");

  L.push("## Leaf-first order");
  L.push("");
  L.push("| # | Epic | Module | Functions | Calls modules | Blocked by |");
  L.push("|---|---|---|---|---|---|");
  for (const m of plan.modules) {
    L.push(
      `| ${m.order + 1} | ${m.slug} | ${m.name} | ${m.functions.length} | ` +
        `${m.deps.map((d) => bySlugOfName.get(d)).join(", ") || "none"} | ${m.blockedBy.join(", ") || "none"} |`,
    );
  }
  L.push("");

  L.push("## Contracts");
  L.push("");
  for (const m of plan.modules) {
    L.push(`### Contract: \`${contractPath(m)}\``);
    L.push("");
    L.push("```c");
    L.push(renderContract(m, plan));
    L.push("```");
    L.push("");
  }

  L.push("## Epics");
  L.push("");
  for (const g of plan.gaps) {
    L.push(`### Epic ${g.slug}: Resolve ${g.kind} gap \`${g.id}\``);
    L.push("");
    L.push("**Depends on:** none");
    L.push(`**Writes:** \`${GAP_DIR}/${g.slug}.md\``);
    L.push("");
    L.push(`${g.message}${g.where ? ` (${g.where})` : ""}.`);
    L.push("");
    L.push(
      "A person decides this gap; an agent must not guess it. The lead escalates, and the " +
        `person records the decision and its rationale in \`${GAP_DIR}/${g.slug}.md\` and in the ` +
        "resolve file, then regenerates the plan with `fva plan-port --resolve <file>`, which " +
        "drops this gap.",
    );
    L.push("");
    L.push(`How to resolve: ${g.howToResolve}.`);
    L.push("");
    L.push(`Blocks: ${g.modules.map((m) => bySlugOfName.get(m)).join(", ")}.`);
    L.push("");
  }
  for (const m of plan.modules) {
    const deps = [...m.deps.map((d) => bySlugOfName.get(d)!), ...m.blockedBy];
    // A cycle that is still open cannot appear in Depends on (superswarm
    // rejects cyclic plans). Its edges are stated here instead, and the
    // epic waits on the gap that owns them.
    const cycleGap = plan.gaps.find((g) => g.kind === "cycle" && g.modules.includes(m.name));
    const intra = cycleGap ? m.deps.filter((d) => cycleGap.modules.includes(d)) : [];
    const shown = deps.filter((d) => !intra.map((x) => bySlugOfName.get(x)).includes(d));
    L.push(`### Epic ${m.slug}: ${epicTitle(m)}`);
    L.push("");
    L.push(`**Depends on:** ${shown.length ? shown.join(", ") : "none"}`);
    L.push(`**Writes:** \`${PORT_DIR}/${m.slug}/**\``);
    L.push(`**Verify:** \`cargo test --manifest-path ${PORT_DIR}/${m.slug}/Cargo.toml\``);
    L.push("");
    if (m.blockedBy.length) {
      L.push(`BLOCKED until ${m.blockedBy.join(", ")} ${m.blockedBy.length > 1 ? "are" : "is"} resolved by a person.`);
      L.push("");
    }
    if (intra.length) {
      L.push(
        `Calls into ${intra.map((d) => bySlugOfName.get(d)).join(", ")} are part of an open cycle ` +
          `(${cycleGap!.slug}) and are left out of **Depends on:** until it is resolved.`,
      );
      L.push("");
    }
    const abi = m.functions.filter((f) => f.external);
    L.push(
      `Port module \`${m.name}\` (${m.functions.length} function(s) in ${m.files.map((f) => `\`${f}\``).join(", ")}) ` +
        `to Rust in \`${PORT_DIR}/${m.slug}/\`, keeping its C ABI as stated in contract ` +
        `\`${contractPath(m)}\` (${abi.length} function(s) with external linkage, ` +
        `${abi.filter((f) => f.calledFromOtherModules).length} called from other modules).`,
    );
    if (m.externalCalls.length) {
      L.push("");
      L.push(
        `Calls outside the indexed sources (kept as C imports): ${m.externalCalls.map((c) => `\`${c}\``).join(", ")}.`,
      );
    }
    if (m.assigned?.length) {
      L.push("");
      L.push(
        `Also defines (assigned by decision; declared but defined nowhere in this build, so this module must define them): ` +
          m.assigned.map((a) => `\`${a.name}\``).join(", ") +
          ".",
      );
    }
    L.push("");
    L.push("Tasks, in the open-pdd order:");
    L.push("");
    L.push(
      "1. Intent draft: `fva assess --emit-intent` over this module's functions " +
        "(taylorelley/FVA#5). The draft is a proposal; a person reviews it.",
    );
    L.push("2. Spec lock: a person approves the requirements and the open-pdd spec lock records their hashes.");
    L.push(
      `3. Translation: Rust in \`${PORT_DIR}/${m.slug}/\` exporting each contract function as ` +
        "`#[no_mangle] pub extern \"C\"`, with the header and signatures from `fva shim` (taylorelley/FVA#7).",
    );
    L.push(
      `4. Differential tests green: \`fva diff --diff ${PORT_DIR}/${m.slug}/diff\` runs the original ` +
        "binary as the oracle against the port over the corpus, with the normalisers locked by a " +
        "person (taylorelley/FVA#2, docs/diff.md); every case equal, none diverged or oracle-failed. " +
        "Evidence label: tested.",
    );
    L.push(`5. Coverage: at least 90% of \`${PORT_DIR}/${m.slug}/\` covered by tests (taylorelley/open-pdd#23).`);
    L.push(
      "6. Proofs: `fva prove`; each requirement ends with an evidence label (proved, tested or " +
        "assumed) in the open-pdd receipt.",
    );
    L.push("");
  }
  return L.join("\n").replace(/\n+$/, "\n");
}

export function sha256(text: string): string {
  return createHash("sha256").update(text).digest("hex");
}

// ----------------------------------------------------------- validator

/**
 * Check a run plan against the rules superswarm documents and enforces in
 * swarm/run-plan.js (`parseRunPlan`): `## Contracts` with fenced content,
 * `## Epics` with valid unique slugs, known and acyclic `Depends on`,
 * `Writes` on every epic, no epic writing a contract, and no two epics that
 * can run at the same time sharing write paths. This is a re-statement,
 * not superswarm itself: the real parser is run by
 * scripts/validate-run-plan.mjs when a superswarm checkout is available.
 * Returns the problems found; empty means the plan passes these rules.
 */
export function validateRunPlanText(text: string): string[] {
  const problems: string[] = [];
  const lines = text.split(/\r?\n/);
  type E = { slug: string; deps: string[]; writes: string[] };
  const epics: E[] = [];
  const contracts: { path: string; hasBlock: boolean }[] = [];
  let section = "none";
  let inFence = false;
  let epic: E | null = null;
  let contract: { path: string; hasBlock: boolean } | null = null;
  for (const line of lines) {
    if (/^ {0,3}(`{3,}|~{3,})/.test(line)) {
      if (!inFence && contract && !contract.hasBlock) contract.hasBlock = true;
      inFence = !inFence;
      continue;
    }
    if (inFence) continue;
    const h2 = line.match(/^##\s+(.*)$/);
    if (h2) {
      section = h2[1].trim() === "Contracts" ? "contracts" : h2[1].trim() === "Epics" ? "epics" : "none";
      epic = null;
      contract = null;
      continue;
    }
    if (section === "contracts") {
      const c = line.match(/^###\s+Contract:\s*`([^`]+)`\s*$/);
      if (c) {
        contract = { path: c[1].trim(), hasBlock: false };
        contracts.push(contract);
      }
    } else if (section === "epics") {
      const e = line.match(/^###\s+Epic\s+([^\s:]+)\s*:\s*(.*)$/);
      if (e) {
        epic = { slug: e[1], deps: [], writes: [] };
        epics.push(epic);
        continue;
      }
      const f = epic && line.match(/^\*\*(Depends on|Writes|Verify|Plan):\*\*\s*(.*)$/);
      if (f && epic) {
        if (f[1] === "Depends on") {
          const v = f[2].replace(/`/g, "").trim();
          epic.deps = /^(none|[\u2014\u2013-]+)?$/i.test(v) ? [] : [...new Set(v.split(/[,\s]+/).filter(Boolean))];
        } else if (f[1] === "Writes") {
          epic.writes = [...f[2].matchAll(/`([^`]+)`/g)].map((x) => x[1].trim());
        }
      }
    }
  }
  if (!epics.length) problems.push('the ## Epics section has no "### Epic" headings');
  const cpaths = new Set<string>();
  for (const c of contracts) {
    if (!c.hasBlock) problems.push(`contract ${c.path} has no code block with its content`);
    if (/[*?[\]{}]/.test(c.path) || c.path.startsWith("/") || c.path.split("/").includes("..")) {
      problems.push(`contract path ${c.path} must be a plain relative file path`);
    }
    if (cpaths.has(c.path)) problems.push(`contract ${c.path} appears twice`);
    cpaths.add(c.path);
  }
  const slugs = new Set<string>();
  for (const e of epics) {
    if (!/^[a-z0-9][a-z0-9-]{0,39}$/.test(e.slug)) problems.push(`epic slug "${e.slug}" is not a valid slug`);
    if (e.slug === "none") problems.push('"none" cannot name an epic');
    if (slugs.has(e.slug)) problems.push(`epic ${e.slug} appears twice`);
    slugs.add(e.slug);
    if (!e.writes.length) problems.push(`epic ${e.slug} has no **Writes:** paths`);
    for (const c of cpaths) {
      if (e.writes.some((g) => globToRegExp(g).test(c))) problems.push(`epic ${e.slug} may write contract ${c}`);
    }
  }
  const bySlug = new Map(epics.map((e) => [e.slug, e]));
  for (const e of epics) {
    for (const d of e.deps) {
      if (d === e.slug) problems.push(`epic ${e.slug} depends on itself`);
      else if (!bySlug.has(d)) problems.push(`epic ${e.slug} depends on unknown epic ${d}`);
    }
  }
  const cyc = tarjan(
    epics.map((e) => e.slug),
    (s) => (bySlug.get(s)?.deps ?? []).filter((d) => bySlug.has(d)),
  ).filter((c) => c.length > 1);
  for (const c of cyc) problems.push(`epic dependency cycle: ${c.join(", ")}`);
  if (!cyc.length) {
    const reach = (from: string, to: string): boolean => {
      const seen = new Set<string>();
      const stack = [...(bySlug.get(from)?.deps ?? [])];
      while (stack.length) {
        const s = stack.pop()!;
        if (s === to) return true;
        if (seen.has(s)) continue;
        seen.add(s);
        stack.push(...(bySlug.get(s)?.deps ?? []));
      }
      return false;
    };
    const prefix = (g: string): string => g.split(/[*?]/)[0];
    const overlap = (a: string, b: string): boolean =>
      a === b ||
      globToRegExp(a).test(prefix(b)) ||
      globToRegExp(b).test(prefix(a)) ||
      prefix(a).startsWith(prefix(b)) ||
      prefix(b).startsWith(prefix(a));
    for (const a of epics) {
      for (const b of epics) {
        if (a.slug >= b.slug || reach(a.slug, b.slug) || reach(b.slug, a.slug)) continue;
        const clash = a.writes.find((g) => b.writes.some((h) => overlap(g, h)));
        if (clash) problems.push(`epics ${a.slug} and ${b.slug} can run at the same time but both may write ${clash}`);
      }
    }
  }
  return problems;
}

/** The machine-readable summary `--json` prints. */
export function planSummary(plan: PortPlan): unknown {
  return {
    title: plan.title,
    build: plan.build,
    group: plan.group,
    sourceRoot: toPosix(plan.sourceRoot),
    graphSha256: plan.graphSha256 ?? null,
    order: plan.modules.map((m) => m.slug),
    modules: plan.modules.map((m) => ({
      name: m.name,
      slug: m.slug,
      files: m.files,
      functions: m.functions.map((f) => f.name),
      deps: m.deps,
      externalCalls: m.externalCalls,
      assigned: (m.assigned ?? []).map((a) => a.usr),
      blockedBy: m.blockedBy,
      contract: contractPath(m),
    })),
    gaps: plan.gaps,
    applied: plan.applied,
    ready: plan.gaps.length === 0,
  };
}

// ------------------------------------------------------------------ CLI

/**
 * `fva plan-port --graph <trace.json> [--group dir|tu|map] [--map <file>]
 * [--resolve <file>] [--build <name>] [--source-root <dir>] --out <plan.md> [--json]`.
 * Writes the plan only after it passes validateRunPlanText; open gaps are
 * reported, and the plan still carries them as blocking epics.
 */
export function planPortMain(flags: Record<string, string | boolean>): void {
  const str = (k: string): string | undefined => (typeof flags[k] === "string" ? (flags[k] as string) : undefined);
  const graphPath = str("graph");
  const out = str("out");
  if (!graphPath) throw new PlanPortError("plan-port needs --graph <trace.json> (from `safety trace`)");
  if (!out) throw new PlanPortError("plan-port needs --out <plan.md>");
  const group = (str("group") ?? "tu") as GroupMode;
  if (!["dir", "tu", "map"].includes(group)) throw new PlanPortError(`unknown --group ${group} (dir, tu or map)`);
  const mapPath = str("map");
  if (group === "map" && !mapPath) throw new PlanPortError("--group map needs --map <file>");
  if (mapPath && group !== "map") throw new PlanPortError("--map is only read with --group map");
  const graphText = readFileSync(graphPath, "utf-8");
  const resolvePath = str("resolve");
  const plan = planPort(parseTraceGraph(graphText), {
    group,
    map: mapPath ? parseModuleMap(readFileSync(mapPath, "utf-8")) : undefined,
    resolve: resolvePath ? parseResolutions(readFileSync(resolvePath, "utf-8")) : undefined,
    build: str("build"),
    sourceRoot: str("source-root"),
    graphLabel: `\`${basename(graphPath)}\``,
    graphSha256: sha256(graphText),
  });
  const text = renderPlan(plan);
  const problems = validateRunPlanText(text);
  if (problems.length) {
    // A bug here, not a user error: never write a plan superswarm would reject.
    throw new PlanPortError(`generated plan fails the run-plan rules: ${problems.join("; ")}`);
  }
  mkdirSync(dirname(out), { recursive: true });
  writeFileSync(out, text);
  if (flags.json) {
    console.log(JSON.stringify(planSummary(plan), null, 2));
    return;
  }
  console.log(`wrote ${out}: ${plan.modules.length} module epic(s), leaf-first: ${plan.modules.map((m) => m.slug).join(", ")}`);
  if (plan.gaps.length) {
    console.log(`${plan.gaps.length} open trace gap(s); a person must resolve them before the blocked epics run:`);
    for (const g of plan.gaps) {
      console.log(`  ${g.slug} [${g.kind}] ${g.id} blocks ${g.modules.join(", ")}`);
    }
  } else {
    console.log("no open trace gaps");
  }
}
