/**
 * Draft open-pdd intent files from legacy assessment candidates (issue #5).
 *
 * `fva assess --emit-intent DIR` (or `fva emit-intent --out DIR`) writes
 * one `intent.md` per entry point in open-pdd's format. Every item is a
 * candidate: it carries its source (EVA, Daikon or a differential case),
 * a stated confidence and its review state. Nothing here locks anything;
 * the usual reviews decide. Rejected candidates are listed with the
 * reason and never become requirements.
 */
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { Candidate, procedureName } from "./assess.js";
import { readCandidates } from "./review.js";

/** open-pdd's default requirement ID pattern (config.rs DEFAULT_REQ_PATTERN). */
export const REQ_ID_PATTERN = "[A-Z]{2,}-[0-9]+[a-z]?";
const LABELS = ["proved", "tested", "assumed"];

export interface DiffCaseLink {
  case_id: string;
  requirement?: string | null;
  exercises?: string[];
  result?: { differential?: { outcome?: string } };
}

export interface EmitOptions {
  /** fva diff run records (results/diff-run.json) to link cases from. */
  diffRuns?: Array<{ run_id?: string; cases: DiffCaseLink[] }>;
}

/** What kind of property a candidate states. */
export function candidateKind(c: Candidate): "precondition" | "postcondition" | "invariant" | "observed value set" {
  if (c.origin === "eva") return "observed value set";
  if (/:::ENTER\b/.test(c.statement)) return "precondition";
  if (/:::EXIT\d*\b/.test(c.statement)) return "postcondition";
  return "invariant";
}

/** A plain statement of how much the source supports the candidate. */
export function confidence(c: Candidate): string {
  if (c.falsified) return "none: falsified by fuzzing";
  switch (c.origin) {
    case "eva":
      return "low: EVA's over-approximated value set at the end of the analysed entry point; it can include values no execution reaches";
    case "daikon":
      return "medium: held on every traced sample from the driver; true only for the behaviour the driver exercised";
    default:
      return "low: observed on differential cases only";
  }
}

/** The entry point a candidate belongs to (older records lack the field). */
export function entryOf(c: Candidate): string {
  if (c.entryPoint) return c.entryPoint;
  const eva = c.evidence.match(/eva-([A-Za-z_]\w*)\.txt/);
  if (eva) return eva[1];
  const dk = c.statement.match(/^(.*?):::/);
  if (dk) return procedureName(dk[1]);
  return "unassigned";
}

/** Requirement-ID prefix from an entry point name: its letters, upper-cased. */
export function idPrefix(entry: string): string {
  const letters = entry.replace(/[^A-Za-z]/g, "").toUpperCase().slice(0, 8);
  return letters.length >= 2 ? letters : `LG${letters}`;
}

interface IdMap {
  [candidateId: string]: string;
}

function idMapPath(root: string): string {
  return join(root, ".fva", "assess", "intent-ids.json");
}

/** Identity a requirement ID is keyed by: origin + entry point + statement.
 *  Queue IDs (CAND-001...) restart on every assessment, so keying by them
 *  would hand a vanished candidate's requirement ID to whichever candidate
 *  happens to be renumbered into its slot. */
function stableKey(c: Candidate, entry: string): string {
  return `${c.origin}|${entry}|${c.statement}`;
}

/** Stable candidate -> requirement ID assignment across regenerations.
 *  The persisted map is keyed by stableKey (which embeds the statement,
 *  so identity-keyed entries self-confirm); the returned map is keyed by
 *  this run's candidate IDs for rendering. Legacy maps keyed only by
 *  candidate ID carry no statement metadata, so their bindings can never
 *  be confirmed after renumbering: those IDs stay reserved forever and
 *  are never allocated to another statement. */
function assignIds(root: string, groups: Map<string, Candidate[]>): IdMap {
  const p = idMapPath(root);
  const persisted: IdMap = existsSync(p) ? (JSON.parse(readFileSync(p, "utf-8")) as IdMap) : {};
  const used = new Set(Object.values(persisted));
  const out: IdMap = {};
  for (const [entry, cands] of groups) {
    const prefix = idPrefix(entry);
    let n = 0;
    const assignedKeys = new Set<string>();
    for (const c of cands) {
      // Identical statements are distinct candidates: suffix repeat keys
      // so each still gets its own requirement ID.
      let key = stableKey(c, entry);
      for (let suffix = 2; assignedKeys.has(key); suffix++) key = `${stableKey(c, entry)}#${suffix}`;
      assignedKeys.add(key);
      // No legacy migration: a candidate-id-keyed entry cannot be tied
      // to this statement (renumbering may have happened first). Its ID
      // remains in `used`, reserved forever; allocate a fresh
      // identity-keyed ID instead.
      let id = persisted[key];
      if (!id) {
        do {
          n++;
          id = `${prefix}-${String(n).padStart(2, "0")}`;
        } while (used.has(id));
        used.add(id);
        persisted[key] = id;
      }
      out[c.id] = id;
    }
  }
  mkdirSync(join(p, ".."), { recursive: true });
  writeFileSync(p, JSON.stringify(persisted, null, 2) + "\n");
  return out;
}

function reviewState(c: Candidate): string {
  if (c.falsified) return "falsified by fuzzing: shown for the record; do not promote";
  if (c.decision === "promoted") return "promoted by review: ready to become a spec proposal (still a draft until R1/R2 sign the spec)";
  if (c.decision === "suspicious") return "marked suspicious: a potential legacy defect, not a requirement until resolved";
  return "candidate: awaiting review (`fva review " + c.id + " --promote|--reject`)";
}

/** Render one entry point's draft intent file. */
export function renderIntent(
  entry: string,
  cands: Candidate[],
  ids: IdMap,
  links: Map<string, string[]>,
): string {
  const live = cands.filter((c) => c.decision !== "rejected");
  const rejected = cands.filter((c) => c.decision === "rejected");
  const cases = links.get(entry) ?? [];
  const out: string[] = [];
  out.push(`# Intent: ${entry} (draft inferred from the legacy code)`);
  out.push("");
  out.push(
    "Status: DRAFT generated by `fva assess --emit-intent`. Every requirement below is a **candidate** inferred from the legacy implementation, not a statement of what anyone asked for. Nothing here is locked; each item goes through the usual R1/R2 review before it becomes a spec.",
  );
  out.push("");
  out.push("## 1. What the user asked for (in their words)");
  out.push("");
  out.push(
    "> Not yet stated. The requirement owner replaces this with the intended behaviour; candidates that contradict it are legacy behaviour to keep or fix (see `fva diff` triage).",
  );
  out.push("");
  out.push("## 2. Requirements");
  out.push("");
  out.push(
    "Each candidate is labelled `assumed` until review: it is behaviour the legacy code appears to have, with its source and confidence below.",
  );
  out.push("");
  for (const c of live) {
    out.push(`### ${ids[c.id]}`);
    out.push(`Candidate ${candidateKind(c)} for \`${entry}\`: \`${c.statement.replace(/`/g, "'")}\``);
    out.push("");
    out.push(`- Candidate: ${c.id} (origin: ${c.origin})`);
    out.push(`- Source: ${c.evidence.split("\n")[0]}`);
    out.push(`- Confidence: ${confidence(c)}`);
    out.push(`- Review: ${reviewState(c)}`);
    out.push(
      `- Differential cases: ${cases.length ? cases.join(", ") : "none link to this entry point yet (add \`exercises\` to fva diff cases)"}`,
    );
    out.push("");
    out.push("Evidence: assumed");
    out.push("");
  }
  if (!live.length) {
    out.push("No live candidates for this entry point.");
    out.push("");
  }
  out.push("## 3. Spec landscape");
  out.push("");
  out.push("To be planned after review: which candidates become proved specs, which are tested against the legacy oracle, which stay assumed.");
  out.push("");
  out.push("## 4. Rejected candidates");
  out.push("");
  if (!rejected.length) out.push("None.");
  for (const c of rejected) {
    out.push(`- ${c.id} \`${c.statement.replace(/`/g, "'")}\`: rejected. Reason: ${c.reason ?? "(no reason recorded)"}`);
  }
  out.push("");
  return out.join("\n");
}

/** Group candidates by entry point and link diff cases to entry points. */
export function emitIntentDrafts(root: string, outDir: string, opts: EmitOptions = {}): string[] {
  const candidates = readCandidates(root).filter((c) => c.origin !== "diff");
  const groups = new Map<string, Candidate[]>();
  for (const c of candidates) {
    const e = entryOf(c);
    groups.set(e, [...(groups.get(e) ?? []), c]);
  }
  const links = new Map<string, string[]>();
  for (const run of opts.diffRuns ?? []) {
    for (const k of run.cases) {
      const outcome = k.result?.differential?.outcome ?? "?";
      const label = `${k.case_id} (${outcome}${k.requirement ? `, ${k.requirement}` : ""}${run.run_id ? `, run ${run.run_id}` : ""})`;
      for (const fn of k.exercises ?? []) {
        links.set(fn, [...(links.get(fn) ?? []), label]);
      }
    }
  }
  const ids = assignIds(root, groups);
  const written: string[] = [];
  for (const [entry, cands] of [...groups].sort(([a], [b]) => a.localeCompare(b))) {
    const dir = join(outDir, entry);
    mkdirSync(dir, { recursive: true });
    const path = join(dir, "intent.md");
    writeFileSync(path, renderIntent(entry, cands, ids, links));
    written.push(path);
  }
  return written;
}

/**
 * The parse-level checks open-pdd's trace gate applies to an intent file
 * (crates/open-pdd/src/project.rs at the pinned rev): requirement headings
 * `##`-`####` starting with an ID, IDs unique, each with an
 * `Evidence: proved|tested|assumed` line. Link rules (citations, tests,
 * register entries) apply once code exists and are not checked here.
 * Returns problems (empty = the format is accepted).
 */
export function checkIntentFormat(text: string, idPattern = REQ_ID_PATTERN): string[] {
  const masked = maskFences(text);
  const head = new RegExp(`^#{2,4}[ \\t]+(${idPattern})\\b`, "gm");
  const anyHead = /^#{1,6}[ \t]/gm;
  const problems: string[] = [];
  const seen = new Set<string>();
  let count = 0;
  for (const m of masked.matchAll(head)) {
    count++;
    const id = m[1];
    if (seen.has(id)) problems.push(`${id} is defined more than once`);
    seen.add(id);
    const bodyStart = masked.indexOf("\n", m.index!) + 1 || masked.length;
    anyHead.lastIndex = bodyStart;
    const next = anyHead.exec(masked);
    const body = masked.slice(bodyStart, next ? next.index : masked.length);
    const ev = body.match(/^\s*\**Evidence:?\**:?\s*\**([A-Za-z]+)/m);
    if (!ev) problems.push(`${id} has no 'Evidence: proved|tested|assumed' line`);
    else if (!LABELS.includes(ev[1].toLowerCase())) problems.push(`${id}: evidence must be proved, tested or assumed, not '${ev[1]}'`);
  }
  if (!count) problems.push("defines no requirements (expected headings such as '### ABC-01')");
  return problems;
}

function maskFences(text: string): string {
  let fence: string | null = null;
  return text
    .split("\n")
    .map((line) => {
      const t = line.trimStart();
      const m = t.match(/^(`{3,}|~{3,})/);
      if (fence) {
        if (m && m[1][0] === fence[0] && m[1].length >= fence.length && !t.slice(m[1].length).trim()) fence = null;
        return " ".repeat(line.length);
      }
      if (m) {
        fence = m[1];
        return " ".repeat(line.length);
      }
      return line;
    })
    .join("\n");
}
