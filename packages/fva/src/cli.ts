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
import { proveProject } from "./loop.js";
import { prCheckMain } from "./prcheck.js";

const USAGE = `fva: the Formal Verification Agent harness

Usage:
  fva init [--root <dir>]
  fva prove [--config <dir>] [--root <dir>] [--json] [--model-stub <file>]
  fva status [--root <dir>] [--json]
  fva approve <id> --yes|--no [--root <dir>]
  fva approvals [--root <dir>] [--json]
  fva pr-check --config <dir> --base-dir <dir> [--json]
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
    default:
      throw new Error(`unknown command ${command || "(none)"}\n\n${USAGE}`);
  }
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
