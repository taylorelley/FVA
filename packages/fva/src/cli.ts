#!/usr/bin/env node
/**
 * `fva` — the harness CLI (design-spec.md section 4.1).
 * Human-readable by default, --json everywhere; long runs can be detached
 * and resumed because the state lives in the ledger.
 */
import { randomBytes } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { loadConfig, DEFAULT_CONFIG } from "./config.js";
import { CliGate, LedgerGate } from "./gates.js";
import { Ledger } from "./ledger.js";
import { setupModel, setupFauxModel } from "./model.js";
import { proveProject, type IdentifiedModel } from "./loop.js";
import { prCheckMain } from "./prcheck.js";
import {
  Depth,
  runEva,
  trustMapFromEva,
  writeAssessArtifacts,
  daikonCandidates,
  EvaSummary,
  Candidate,
} from "./assess.js";
import { locateDaikon, runDaikonC, cFrontendStatus } from "./daikon.js";
import { readCandidates, updateCandidates, decideCandidate } from "./review.js";
import { runDiff, queueDivergences, triageDivergence } from "./diff.js";
import { emitIntentDrafts } from "./intent.js";
import { supplyChainReview } from "./supplychain.js";
import {
  buildGsn,
  claimApprovalEvidence,
  evidenceFingerprint,
  gsnSvg,
  loadContext,
  loadProfile,
  matrix,
  matrixCsv,
  matrixMarkdown,
  recordClaimApproval,
} from "./assurance.js";
import { fileURLToPath } from "node:url";
import { planPortMain } from "./planport.js";
import { shimCommand } from "./shim.js";

const USAGE = `fva: the Formal Verification Agent harness

Usage:
  fva init [--root <dir>]
  fva prove [--config <dir>] [--root <dir>] [--json] [--model-stub <file>]
  fva status [--root <dir>] [--json]
  fva approve <id> --yes|--no [--root <dir>]
  fva approvals [--root <dir>] [--json]
  fva pr-check --config <dir> --base-dir <dir> [--json]
  fva assess --target <dir> --depth quick|standard|deep [--entry <fn>]...
             [--include <args>] [--emit-intent <dir>] [--diff-run <file>]...
             [--root <dir>] [--json]
  fva emit-intent --out <dir> [--diff-run <file>]... [--root <dir>]
  fva review [--root <dir>] [--json]
  fva review <CAND-ID> --promote|--reject|--suspicious [--reason <text>] [--root <dir>]
  fva review <DIV-ID> --port-bug|--keep-legacy|--fix-legacy [--note <text>]
  fva diff --diff <dir> [--root <dir>] [--json]
  fva supply-chain [--project <dir>] [--root <dir>] [--json]
  fva assurance matrix --bundle <dir> --profile <id>... [--out <dir>] [--root <dir>]
  fva assurance gsn --bundle <dir> [--out <dir>] [--root <dir>]
  fva assurance approve <claim-id> --bundle <dir> --by <name> [--approval <APR-ID>] [--root <dir>]
  fva plan-port --graph <trace.json> [--group dir|tu|map] [--map <file>]
                [--resolve <file>] [--build <name>] [--source-root <dir>]
                --out <plan.md> [--json]
  fva shim --header <h> --module <name> --out <dir> [--free <fn>]... [--value <fn>]...
           [--check] [--json]
  fva --version | --help

--model-stub replays a recorded model (JSON list of assistant messages);
it exists so tests and air-gapped demos never need a network model.
Approval defaults to No: an approval nobody decided refuses.`;

function parseArgs(argv: string[]): { command: string; flags: Record<string, string | boolean> } {
  const flags: Record<string, string | boolean> = {};
  let command = "";
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--help" || a === "-h") {
      console.log(USAGE);
      process.exit(0);
    }
    if (a === "--version" || a === "-V") {
      console.log("fva 0.1.0");
      process.exit(0);
    }
    if (a.startsWith("--")) {
      const key = a.slice(2);
      const next = argv[i + 1];
      if (next && !next.startsWith("--")) {
        flags[key] = next;
        i++;
      } else {
        flags[key] = true;
      }
    } else if (!command) {
      command = a;
    } else {
      flags._positional = (flags._positional ? String(flags._positional) + " " : "") + a;
    }
  }
  return { command, flags };
}

function rootOf(flags: Record<string, string | boolean>): string {
  return typeof flags.root === "string" ? flags.root : process.cwd();
}

async function main(): Promise<void> {
  const { command, flags } = parseArgs(process.argv.slice(2));
  const root = rootOf(flags);
  switch (command) {
    case "init": {
      const fvaDir = join(root, ".fva");
      mkdirSync(fvaDir, { recursive: true });
      const cfgPath = join(fvaDir, "config.json");
      if (!existsSync(cfgPath)) {
        writeFileSync(cfgPath, JSON.stringify(DEFAULT_CONFIG, null, 2) + "\n");
        console.log(`wrote ${cfgPath} (edit the model endpoint and budgets)`);
      }
      const secretPath = join(fvaDir, "secret");
      if (!existsSync(secretPath)) {
        writeFileSync(secretPath, randomBytes(32).toString("hex") + "\n", { mode: 0o600 });
        console.log(`wrote ${secretPath} (approval-token secret)`);
      }
      console.log("fva initialised");
      return;
    }
    case "prove": {
      const configDir = typeof flags.config === "string" ? flags.config : root;
      const config = loadConfig(root);
      const model = flags["model-stub"]
        ? setupFauxModel(readStub(String(flags["model-stub"])))
        : setupModel(config.model);
      // Carry the producing instance's identity on the model itself, so
      // repairs are never attributed to the configured endpoint when a
      // recorded stub produced them (and vice versa).
      (model as typeof model & IdentifiedModel).identity = flags["model-stub"]
        ? { model: "faux-stub", endpoint: "recorded stub (no endpoint)" }
        : { model: config.model.model, endpoint: config.model.baseUrl };
      // Interactive when a TTY decides approvals live; otherwise the
      // ledger records requests and defaults to No (resumable with
      // `fva approve`).
      const gate = process.stdin.isTTY ? new CliGate(new Ledger(root, configDir)) : new LedgerGate(new Ledger(root, configDir));
      const result = await proveProject({ root, configDir, config, model, gate });
      if (flags.json) {
        console.log(JSON.stringify(result, null, 2));
      } else {
        console.log(`phase: ${result.phase}`);
        for (const [id, ob] of Object.entries(result.obligations)) {
          console.log(`  ${id}: ${ob.status}${ob.triage ? ` (triage: ${ob.triage})` : ""}`);
        }
        console.log(
          `budget: ${result.budgets.calls}/${result.budgets.maxCalls} model calls, ${result.budgets.elapsedSecs}s/${result.budgets.maxTimeSecs}s`,
        );
        if (result.appliedRepairs.length) {
          console.log(`repairs applied (uncommitted, approved): ${result.appliedRepairs.join(", ")}`);
        }
        if (result.changeRequests.length) {
          console.log(`change requests raised: ${result.changeRequests.join(", ")}`);
        }
        const pending = new Ledger(root, configDir).approvals.filter((a) => !a.decidedAt);
        if (pending.length && !process.stdin.isTTY) {
          console.log(`awaiting approval (default no): ${pending.map((p) => p.id).join(", ")} — decide with 'fva approve <id> --yes|--no'`);
        }
      }
      return;
    }
    case "status": {
      const configDir = typeof flags.config === "string" ? flags.config : root;
      const ledger = new Ledger(root, configDir);
      if (flags.json) {
        console.log(JSON.stringify(ledger, null, 2));
      } else {
        console.log(`phase: ${ledger.phase}`);
        console.log(`config: ${ledger.configDir}`);
        for (const [id, ob] of Object.entries(ledger.obligations)) {
          console.log(`  ${id}: ${ob.status}${ob.triage ? ` (triage: ${ob.triage})` : ""}`);
        }
        console.log(
          `spend: ${ledger.spend.modelCalls} model calls, ${ledger.spend.elapsedSecs}s`,
        );
      }
      return;
    }
    case "approve": {
      const id = typeof flags._positional === "string" ? flags._positional.split(" ")[0] : "";
      if (!id) throw new Error("approve needs an id: fva approve APR-001 --yes");
      const configDir = typeof flags.config === "string" ? flags.config : root;
      const ledger = new Ledger(root, configDir);
      const decision = flags.yes ? "yes" : flags.no ? "no" : null;
      if (!decision) throw new Error("approve needs --yes or --no (approval defaults to no)");
      const req = ledger.decideApproval(id, decision);
      console.log(`${req.id}: ${decision}`);
      return;
    }
    case "approvals": {
      const configDir = typeof flags.config === "string" ? flags.config : root;
      const ledger = new Ledger(root, configDir);
      if (flags.json) {
        console.log(JSON.stringify(ledger.approvals, null, 2));
      } else {
        for (const a of ledger.approvals) {
          console.log(`${a.id} [${a.action}] ${a.decision ?? "PENDING"}: ${a.detail.slice(0, 120)}`);
        }
        if (!ledger.approvals.length) console.log("(no approval requests)");
      }
      return;
    }
    case "pr-check": {
      const configDir = typeof flags.config === "string" ? flags.config : root;
      const baseDir = typeof flags["base-dir"] === "string" ? flags["base-dir"] : null;
      if (!baseDir) throw new Error("pr-check needs --base-dir <dir> (the base branch's tree)");
      const config = loadConfig(root);
      const code = prCheckMain(config, baseDir, configDir);
      process.exit(code);
      return;
    }
    case "assess": {
      const target = typeof flags.target === "string" ? flags.target : null;
      if (!target) throw new Error("assess needs --target <dir>");
      const depth = (typeof flags.depth === "string" ? flags.depth : "quick") as Depth;
      if (!["quick", "standard", "deep"].includes(depth)) {
        throw new Error(`unknown depth ${depth}`);
      }
      const entries = flags._positional
        ? String(flags._positional).split(/\s+/)
        : collectEntries(flags);
      if (!entries.length) {
        throw new Error("assess needs at least one --entry <fn> (a public API function)");
      }
      const includeArgs = typeof flags.include === "string" ? flags.include : "";
      const perRun = depth === "quick" ? 240 : depth === "standard" ? 600 : 1800;
      const summaries: EvaSummary[] = [];
      for (const entry of entries) {
        // Quick depth reports each entry as it finishes: first results in
        // minutes, not after the whole library (design-spec.md §8).
        const s = runEva(
          {
            targetDir: target,
            entryPoints: entries,
            includeArgs,
            extraIncludes: extraIncludes(flags),
            perRunTimeoutSecs: perRun,
          },
          entry,
        );
        summaries.push(s);
        if (!flags.json) {
          console.log(
            `${entry}: ${s.failed || s.timedOut ? "UNVERIFIED" : s.alarms > 0 ? "runtime-error candidates" : "no alarms"} ` +
              `(${s.functionsAnalyzed}/${s.functionsTotal} functions, level: absence-of-runtime-errors)`,
          );
        }
      }
      const map = trustMapFromEva(target, depth, summaries);
      writeAssessArtifacts(root, summaries, map);

      // Standard/deep depth: Daikon candidate inference through Kvasir
      // when a driver is given and the front end is built. The failure
      // mode is honest: a missing front end is reported, never faked.
      if (depth !== "quick") {
        const driver = typeof flags.driver === "string" ? flags.driver : null;
        const daikon = locateDaikon();
        if (!driver) {
          map.notes.push("Daikon candidates skipped: no --driver <file> given for standard/deep depth");
        } else if (!daikon) {
          map.notes.push("Daikon not installed (Tier B: FVA_TOOLS_C=1 scripts/install-tools.sh)");
        } else if (!daikon.kvasir) {
          map.notes.push(cFrontendStatus(daikon));
        } else {
          const res = runDaikonC(daikon, {
            targetDir: target,
            driver,
            sources: [],
            cflags: typeof flags.include === "string" ? flags.include.split(" ").filter((x) => x.startsWith("-I")) : [],
          });
          if (res.ran && res.invariants.length) {
            updateCandidates(root, (existing) => {
              const fresh = daikonCandidates(res.invariants, res.evidence, existing.length + 1);
              existing.push(...fresh);
            });
            map.notes.push(res.evidence);
          } else {
            map.notes.push(`Daikon C pipeline: ${res.evidence}`);
          }
        }
      }
      if (typeof flags["emit-intent"] === "string") {
        const written = emitIntentDrafts(root, flags["emit-intent"], { diffRuns: readDiffRuns() });
        map.notes.push(`draft intent files (candidates only, nothing locked): ${written.length} written under ${flags["emit-intent"]}`);
      }
      if (flags.json) {
        console.log(JSON.stringify(map, null, 2));
      } else {
        console.log(`trust map: ${map.rows.length} rows written to .fva/assess/trustmap.json`);
        for (const n of map.notes) console.log(`note: ${n}`);
      }
      return;
    }
    case "supply-chain": {
      const project = typeof flags.project === "string" ? flags.project : root;
      const report = supplyChainReview(project, root);
      if (flags.json) {
        console.log(JSON.stringify(report, null, 2));
      } else {
        for (const t of report.tools) console.log(`${t.tool}: ${t.ran ? "ran" : "NOT RUN"} (${t.detail})`);
        for (const f of report.findings) {
          const ex = f.exception ? (f.exception.reviewed_by ? ` [exception reviewed by ${f.exception.reviewed_by}]` : " [exception awaiting review]") : "";
          console.log(`  ${f.tool} ${f.severity} ${f.id}${f.package ? ` ${f.package}` : ""}: ${f.message.slice(0, 160)}${ex}`);
        }
        const open = report.findings.filter((f) => f.severity !== "warning" && !f.exception?.reviewed_by).length;
        console.log(`supply chain: ${report.findings.length} finding(s), ${open} blocking (warnings listed only); written to .fva/supply-chain.json`);
      }
      return;
    }
    case "assurance": {
      const pos = typeof flags._positional === "string" ? String(flags._positional).split(/\s+/) : [];
      const sub = pos[0];
      const bundle = typeof flags.bundle === "string" ? flags.bundle : null;
      if (!bundle) throw new Error("assurance needs --bundle <evidence bundle dir> (fva-mcp export)");
      const ctx = loadContext(bundle, root);
      const out = typeof flags.out === "string" ? flags.out : join(root, ".fva", "assurance");
      mkdirSync(out, { recursive: true });
      if (sub === "matrix") {
        const ids = collectRepeated("--profile");
        if (!ids.length) throw new Error("assurance matrix needs --profile <id> (one or more)");
        const dir = typeof flags.profiles === "string" ? flags.profiles : defaultProfilesDir();
        for (const id of ids) {
          const prof = loadProfile(dir, id);
          const rows = matrix(ctx, prof);
          writeFileSync(join(out, `matrix-${id}.md`), matrixMarkdown(prof, rows));
          writeFileSync(join(out, `matrix-${id}.csv`), matrixCsv(prof, rows));
          writeFileSync(join(out, `matrix-${id}.json`), JSON.stringify({ profile: prof.id, title: prof.title, note: prof.note, rows }, null, 2) + "\n");
          const n = (st: string) => rows.filter((r) => r.status === st).length;
          console.log(`${id}: ${n("met")} met, ${n("open")} open, ${n("n/a")} n/a -> ${join(out, `matrix-${id}.md`)} (+ .csv, .json)`);
        }
        return;
      }
      if (sub === "gsn") {
        const gsn = buildGsn(ctx);
        writeFileSync(join(out, "gsn.json"), JSON.stringify(gsn, null, 2) + "\n");
        writeFileSync(join(out, "gsn.svg"), gsnSvg(gsn));
        const goals = gsn.nodes.filter((x) => x.type === "goal");
        const n = (st: string) => goals.filter((g) => g.status === st).length;
        console.log(`assurance case: ${goals.length} claims (${n("developed")} developed, ${n("stale")} stale, ${n("undeveloped")} undeveloped) -> ${join(out, "gsn.json")}, gsn.svg`);
        return;
      }
      if (sub === "approve") {
        const claim = pos[1];
        const by = typeof flags.by === "string" ? flags.by : null;
        if (!claim || !by) throw new Error("assurance approve needs <claim-id> and --by <name>");
        // Approving a claim is a human gate, default no: the first run
        // raises the request; after `fva approve APR-n --yes`, re-run with
        // --approval APR-n to record it.
        const ledger = new Ledger(root, root);
        const prior = typeof flags.approval === "string" ? flags.approval : null;
        const priorReq = prior ? ledger.approvals.find((a) => a.id === prior) : undefined;
        // Each request is bound to the evidence fingerprint it covers:
        // a decision for bundle A must not record approval on bundle B.
        // Unchanged evidence may reuse the request; changed evidence
        // requires a fresh decision.
        const currentFp = evidenceFingerprint(Object.fromEntries(claimApprovalEvidence(ctx, claim).map((e) => [e.path, e.sha256])));
        const bound = priorReq?.detail.match(/evidence-sha256:([0-9a-f]{64})/)?.[1];
        const freshRequest = (why: string) => {
          const req = ledger.requestApproval("approve_claim", `${claim}: approve on current evidence in ${bundle} (by ${by}) evidence-sha256:${currentFp}`);
          console.log(`${claim}: ${why} (default no). Decide with 'fva approve ${req.id} --yes', then re-run with --approval ${req.id}`);
        };
        if (!priorReq || priorReq.action !== "approve_claim" || !priorReq.detail.startsWith(`${claim}:`) || ledger.approvalDecision(priorReq.id) !== "yes") {
          freshRequest("not approved yet");
          return;
        }
        if (bound !== currentFp) {
          freshRequest("evidence changed since that decision; a fresh decision is required");
          return;
        }
        try {
          const a = recordClaimApproval(root, ctx, claim, by, { expectedEvidenceFingerprint: currentFp });
          console.log(`${claim}: approved by ${a.approved_by} on ${Object.keys(a.evidence).join(", ")}`);
        } catch (e) {
          if (e instanceof Error && /evidence changed/.test(e.message)) {
            freshRequest("evidence changed since that decision; a fresh decision is required");
            return;
          }
          throw e;
        }
        return;
      }
      throw new Error("assurance needs matrix, gsn or approve");
    }
    case "emit-intent": {
      const out = typeof flags.out === "string" ? flags.out : null;
      if (!out) throw new Error("emit-intent needs --out <dir>");
      const written = emitIntentDrafts(root, out, { diffRuns: readDiffRuns() });
      for (const w of written) console.log(`wrote ${w} (draft: candidates only)`);
      if (!written.length) console.log("(no candidates: run fva assess first)");
      return;
    }
    case "diff": {
      const diffDir = typeof flags.diff === "string" ? flags.diff : null;
      if (!diffDir) throw new Error("diff needs --diff <dir> (holding diff.json, the corpus and the locked normalisers)");
      const config = loadConfig(root);
      const run = runDiff(process.env.FVA_MCP_BIN ?? config.fvaMcp, diffDir);
      const queued = queueDivergences(root, run, diffDir);
      if (flags.json) {
        console.log(JSON.stringify({ run, queued }, null, 2));
      } else {
        const s = run.summary;
        console.log(`fva diff ${run.run_id ?? ""}: ${s.equal} equal, ${s.diverged} diverged, ${s.oracle_failed} oracle-failed (evidence label: tested)`);
        for (const q of queued) console.log(`  queued ${q.id}: ${q.statement}\n    replay: ${q.replay}`);
        if (run.citation) console.log(`cite as: ${run.citation}`);
      }
      // exitCode + return (not process.exit): stdout may still be flushing
      // a large diff JSON report through a pipe.
      process.exitCode = diffAllEqual(run) ? 0 : 1;
      return;
    }
    case "review": {
      const pos = typeof flags._positional === "string" ? String(flags._positional).split(/\s+/) : [];
      if (!pos.length) {
        const candidates = readCandidates(root);
        if (flags.json) {
          console.log(JSON.stringify(candidates, null, 2));
        } else {
          if (!candidates.length) console.log("(no candidates — run fva assess first)");
          for (const c of candidates) {
            console.log(
              `${c.id} [${c.origin}] ${c.decision ?? "PENDING"}${c.falsified ? " FALSIFIED" : ""}: ${c.statement.slice(0, 100)}`,
            );
          }
        }
        return;
      }
      const id = pos[0];
      const triage = flags["port-bug"] ? "port-bug" : flags["keep-legacy"] ? "keep-legacy" : flags["fix-legacy"] ? "fix-legacy" : null;
      if (triage) {
        const c = triageDivergence(root, id, triage, typeof flags.note === "string" ? flags.note : "");
        console.log(`${id}: ${triage}${c.changeRequest ? ` (change request ${c.changeRequest} raised)` : ""}`);
        return;
      }
      const decision = flags.promote ? "promoted" : flags.reject ? "rejected" : flags.suspicious ? "suspicious" : null;
      if (!decision) throw new Error(`review ${id} needs --promote, --reject or --suspicious`);
      // Promotion into a spec proposal is a human-gated action; the CLI
      // records the decision, and promoting runs through the ledger's
      // approval record (default no).
      const ledger = new Ledger(root, typeof flags.config === "string" ? flags.config : root);
      if (decision === "promoted") {
        const approval = ledger.requestApproval("promote_candidate", `${id}: promote to a spec proposal`);
        const decided = ledger.approvalDecision(approval.id);
        if (decided !== "yes") {
          console.log(`${id}: promotion refused (approval defaults to no; decide with fva approve ${approval.id} --yes)`);
          return;
        }
      }
      if (decision === "rejected" && typeof flags.reason !== "string") {
        throw new Error(`review ${id} --reject needs --reason <text>: a rejection records why`);
      }
      decideCandidate(root, id, decision, typeof flags.reason === "string" ? flags.reason : undefined);
      console.log(`${id}: ${decision}`);
      return;
    }
    case "plan-port": {
      planPortMain(flags);
      return;
    }
    case "shim": {
      // Strangler glue (issue #7): C ABI shim crate for one module.
      process.exitCode = shimCommand(process.argv.slice(2));
      return;
    }
    default:
      throw new Error(`unknown command ${command || "(none)"}\n\n${USAGE}`);
  }
}

function diffAllEqual(run: { summary: { diverged: number; oracle_failed: number } }): boolean {
  return run.summary.diverged === 0 && run.summary.oracle_failed === 0;
}

function collectRepeated(flag: string): string[] {
  const out: string[] = [];
  const argv = process.argv;
  for (let i = 0; i < argv.length - 1; i++) if (argv[i] === flag) out.push(argv[i + 1]);
  return out;
}

/** profiles/ at the repository root (packages/fva/dist -> ../../../profiles). */
function defaultProfilesDir(): string {
  return process.env.FVA_PROFILES ?? join(fileURLToPath(new URL(".", import.meta.url)), "..", "..", "..", "profiles");
}

/** Every --diff-run <file> (fva diff run records) for intent links. */
function readDiffRuns(): Array<{ run_id?: string; cases: [] }> {
  const out = [];
  const argv = process.argv;
  for (let i = 0; i < argv.length - 1; i++) {
    if (argv[i] === "--diff-run") out.push(JSON.parse(readFileSync(argv[i + 1], "utf-8")));
  }
  return out;
}

function collectEntries(flags: Record<string, string | boolean>): string[] {
  // --entry may repeat; the parser keeps the last value per key, so the
  // raw argv is scanned for every occurrence.
  const out: string[] = [];
  const argv = process.argv;
  for (let i = 0; i < argv.length - 1; i++) {
    if (argv[i] === "--entry") out.push(argv[i + 1]);
  }
  return out;
}

function extraIncludes(flags: Record<string, string | boolean>): string[] {
  const out: string[] = [];
  const argv = process.argv;
  for (let i = 0; i < argv.length - 1; i++) {
    if (argv[i] === "--extra-include") out.push(argv[i + 1]);
  }
  void flags;
  return out;
}

/** A recorded model stub: JSON list of assistant texts. */
function readStub(path: string): Parameters<typeof setupFauxModel>[0] {
  const raw = JSON.parse(readFileSync(path, "utf-8")) as unknown;
  if (!Array.isArray(raw)) throw new Error("model stub must be a JSON array of strings");
  // Imported lazily to keep the faux provider out of production paths.
  // (fauxText is re-exported here to avoid a circular import in types.)
  const { fauxAssistantMessage } = require("@earendil-works/pi-ai") as typeof import("@earendil-works/pi-ai");
  return raw.map((t) => fauxAssistantMessage(String(t)));
}

main().catch((e) => {
  console.error(`fva: ${e instanceof Error ? e.message : String(e)}`);
  process.exit(1);
});
