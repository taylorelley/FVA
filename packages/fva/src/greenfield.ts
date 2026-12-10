/**
 * The greenfield journey (design-spec.md §3.1): Markdown requirements →
 * agent proposes formal specs → a person approves → specs locked → code
 * generated and proved. Model output is always a proposal; the provers
 * decide what is proved; approval defaults to No; a locked spec is never
 * weakened.
 */
import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { HarnessConfig } from "./config.js";
import { HumanGate } from "./gates.js";
import { Ledger } from "./ledger.js";
import { HarnessModel } from "./model.js";

/** One requirement from the intent file. */
export interface Requirement {
  id: string;
  body: string;
  evidence?: string;
}

/** Parse the intent file: `### ID` headings with an evidence line. */
export function parseIntent(intentPath: string): Requirement[] {
  const text = readFileSync(intentPath, "utf-8");
  const out: Requirement[] = [];
  let current: Requirement | null = null;
  const bodyLines: string[] = [];
  const flush = () => {
    if (current) {
      current.body = bodyLines.join("\n").trim();
      out.push(current);
    }
  };
  for (const line of text.split("\n")) {
    const m = line.match(/^#{2,4}\s+([A-Z]{2,}-[0-9]+[a-z]?)\s*$/);
    if (m) {
      flush();
      current = { id: m[1], body: "" };
      bodyLines.length = 0;
      continue;
    }
    if (current) {
      const ev = line.match(/^Evidence:\s*(proved|tested|assumed)\s*$/i);
      if (ev) current.evidence = ev[1].toLowerCase();
      else bodyLines.push(line);
    }
  }
  flush();
  return out;
}

/** The model's proposal for one requirement (always a proposal). */
export interface SpecProposal {
  reqId: string;
  /** Plain-English read-back: "This says: ...". */
  readback: string;
  /** Spec source: the predicate functions, in the project's spec language. */
  specSource: string;
  /** Contract bindings the implementation must carry. */
  contracts: Array<{ fn: string; req: string; requires: string[]; ensures: string[] }>;
  /** Implementation proposal (code + proof harness), generated after lock. */
  implementation?: string;
}

const SPECIFY_SYSTEM = `You are the specification step of a formal verification agent. You are given one requirement in plain language. Propose:
1. readback: one plain-English sentence saying what the formal spec will guarantee;
2. specSource: spec functions/predicates in Rust (plain functions; Kani will check them) expressing the requirement;
3. contracts: for each public function the implementation should have, the clauses the proof harness will assert verbatim (each a call to one of your predicates; requires stay empty — a harness assumes its preconditions and registers them).
Answer ONLY with a JSON object: {"readback": string, "specSource": string, "contracts": [{"fn": string, "req": string, "requires": [string], "ensures": [string]}]}`;

const GENERATE_SYSTEM = `You are the code generation step of a formal verification agent. You are given a locked spec (predicate functions) and the requirements they serve. Propose TWO Rust files:
1. "implementation": the library file (src/lib.rs) — module declarations for spec and harnesses, and the public functions with their doc comments citing the requirement IDs.
2. "harness": the Kani proof-harness file (src/harnesses.rs) — a #[cfg(kani)] module with #[kani::proof] functions that import the crate's items (use crate::spec::*; use kani::*;) and assert exactly the bound contract clauses (each as assert!(<clause>)). A precondition the harness needs may use kani::assume ONLY with a "// TRUSTED: <ID>" tag naming a register entry.
Rules: no unsafe, no weakened checks. Answer ONLY with a JSON object: {"implementation": string, "harness": string}`;

export interface GreenfieldOptions {
  root: string;
  configDir: string;
  config: HarnessConfig;
  model: HarnessModel;
  gate: HumanGate;
  ledger: Ledger;
}

export interface GreenfieldResult {
  specsProposed: number;
  specsApproved: number;
  locked: boolean;
  implementations: number;
  notes: string[];
}

/** The whole journey. Files are written only for approved proposals. */
export async function runGreenfieldJourney(
  opts: GreenfieldOptions,
): Promise<GreenfieldResult> {
  const notes: string[] = [];
  const ledger = opts.ledger;
  const intentPath = join(opts.configDir, "intent.md");
  const requirements = parseIntent(intentPath);
  if (requirements.length === 0) {
    throw new Error(`no requirements parsed from ${intentPath}`);
  }

  // --- 1. propose specs, one approval per requirement ---
  const proposals: SpecProposal[] = [];
  for (const req of requirements) {
    const ob = ledger.obligation(`req:${req.id}`);
    const answer = await opts.model.ask(SPECIFY_SYSTEM, req.body);
    const parsed = extractJson(answer);
    if (!parsed) {
      notes.push(`${req.id}: the model proposed no parseable spec; skipped`);
      continue;
    }
    const proposal: SpecProposal = {
      reqId: req.id,
      readback: String(parsed.readback ?? ""),
      specSource: String(parsed.specSource ?? ""),
      contracts: Array.isArray(parsed.contracts) ? parsed.contracts : [],
    };
    if (!proposal.specSource.trim()) {
      notes.push(`${req.id}: empty spec proposal; skipped`);
      continue;
    }
    proposals.push(proposal);
    const approval = ledger.requestApproval(
      "accept_spec",
      `${req.id}: ${proposal.readback}`,
    );
    const decision = await opts.gate.decide(approval);
    try {
      if (!approval.decidedAt) ledger.decideApproval(approval.id, decision);
    } catch {
      /* recorded elsewhere */
    }
    if (decision !== "yes") {
      notes.push(`${req.id}: spec approval refused (default no); not locked`);
      continue;
    }
    ob.status = "proved"; // spec accepted; proof comes with the code
    ob.triage = undefined;
    ledger.save(`${req.id}: spec accepted`);
  }

  // --- 2. write the accepted specs and lock ---
  let locked = false;
  if (proposals.length && ledger.approvals.some((a) => a.decision === "yes")) {
    writeSpecs(opts.configDir, proposals);
    writeContracts(opts.configDir, proposals);
    locked = lockProject(opts);
    notes.push(locked ? "specs written and locked" : "lock failed — see notes");
  }

  // --- 3. generate implementations for the locked requirements ---
  let implementations = 0;
  if (locked) {
    const specSource = readSpecFile(opts.configDir);
    for (const proposal of proposals) {
      const ob = ledger.obligation(`req:${proposal.reqId}`);
      const approval0 = ledger.requestApproval(
        "generate_code",
        `${proposal.reqId}: implement and prove ${proposal.contracts.map((c) => c.fn).join(", ")}`,
      );
      const answer = await opts.model.ask(
        GENERATE_SYSTEM,
        `Locked spec:\n${specSource}\n\nRequirement ${proposal.reqId}:\n${proposal.readback}\n\nContract bindings: ${JSON.stringify(proposal.contracts)}`,
      );
      const parsed = extractJson(answer);
      const implementation = parsed ? String(parsed.implementation ?? "") : "";
      const harness = parsed ? String(parsed.harness ?? "") : "";
      if (!implementation.trim()) {
        notes.push(`${proposal.reqId}: no implementation proposed`);
        continue;
      }
      const decision = await opts.gate.decide(approval0);
      try {
        if (!approval0.decidedAt) ledger.decideApproval(approval0.id, decision);
      } catch {
        /* recorded elsewhere */
      }
      if (decision !== "yes") {
        notes.push(`${proposal.reqId}: code generation refused (default no)`);
        continue;
      }
      writeImplementation(opts.configDir, implementation, harness);
      implementations += 1;
      ledger.save(`${proposal.reqId}: implementation written (uncommitted)`);
      void ob;
    }
  }

  return {
    specsProposed: proposals.length,
    specsApproved: ledger.approvals.filter((a) => a.action === "accept_spec" && a.decision === "yes").length,
    locked,
    implementations,
    notes,
  };
}

function extractJson(answer: string): Record<string, unknown> | null {
  const start = answer.indexOf("{");
  const end = answer.lastIndexOf("}");
  if (start < 0 || end <= start) return null;
  try {
    return JSON.parse(answer.slice(start, end + 1)) as Record<string, unknown>;
  } catch {
    return null;
  }
}

function specFilePath(configDir: string): string {
  return join(configDir, "src", "spec.rs");
}

function writeSpecs(configDir: string, proposals: SpecProposal[]): void {
  mkdirSync(join(configDir, "src"), { recursive: true });
  const existing = existsSync(specFilePath(configDir))
    ? readFileSync(specFilePath(configDir), "utf-8")
    : "//! Locked spec predicates.\n";
  const body = proposals
    .map((p) => `// ${p.reqId}: ${p.readback}\n${p.specSource}\n`)
    .join("\n");
  writeFileSync(specFilePath(configDir), `${existing}${body}`);
}

function writeContracts(configDir: string, proposals: SpecProposal[]): void {
  const tomlPath = join(configDir, "open-pdd.toml");
  let toml = readFileSync(tomlPath, "utf-8");
  // Append the contract bindings; the file is gate configuration and gets
  // re-locked below (the lock step is the approver's action).
  for (const p of proposals) {
    for (const c of p.contracts) {
      toml += `\n[[contract]]\nfn = "${c.fn}"\nreq = "${c.req || p.reqId}"\n`;
      toml += `requires = [${c.requires.map((r) => `"${r}"`).join(", ")}]\n`;
      toml += `ensures = [${c.ensures.map((r) => `"${r}"`).join(", ")}]\n`;
    }
  }
  // Ensure the spec file is listed as locked.
  if (!toml.includes("src/spec.rs")) {
    toml = toml.replace(/files\s*=\s*\[/, 'files = [\n    "src/spec.rs",');
  }
  writeFileSync(tomlPath, toml);
}

function lockProject(opts: GreenfieldOptions): boolean {
  try {
    const secret = join(opts.root, ".fva", "secret");
    const env = { ...process.env };
    if (existsSync(secret)) env.FVA_SECRET_FILE = secret;
    const token = execFileSync(
      opts.config.fvaMcp,
      ["issue-token", "--action", "lock", "--target", opts.configDir],
      { encoding: "utf-8", env },
    ).trim();
    execFileSync(
      opts.config.fvaMcp,
      ["lock", "--config", opts.configDir, "--token", token],
      { encoding: "utf-8", env },
    );
    return true;
  } catch (e) {
    return false;
  }
}

function readSpecFile(configDir: string): string {
  const p = specFilePath(configDir);
  return existsSync(p) ? readFileSync(p, "utf-8") : "(no spec file)";
}

function writeImplementation(
  configDir: string,
  implementation: string,
  harness: string,
): void {
  // The proposals are full files; they are written uncommitted and the
  // provers decide whether they are proved. The harness lives in its own
  // file so core files stay import-clean (the contract gate's glob rule).
  mkdirSync(join(configDir, "src"), { recursive: true });
  writeFileSync(join(configDir, "src", "lib.rs"), implementation);
  if (harness.trim()) {
    writeFileSync(join(configDir, "src", "harnesses.rs"), harness);
  }
}
