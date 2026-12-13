#!/usr/bin/env node
// Validate a run plan with superswarm's own parser (swarm/run-plan.js,
// `parseRunPlan`), the check the superswarm broker runs when `superswarm
// start` reads a plan. superswarm is not vendored in FVA: point this at a
// checkout.
//
//   node scripts/validate-run-plan.mjs <superswarm-checkout> <plan.md>...
//
// Exit 0 when every plan parses; 1 with superswarm's error otherwise.
import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";

const [dir, ...plans] = process.argv.slice(2);
if (!dir || !plans.length) {
  console.error("usage: validate-run-plan.mjs <superswarm-checkout> <plan.md>...");
  process.exit(2);
}
const mod = await import(pathToFileURL(join(resolve(dir), "swarm", "run-plan.js")).href);
let failed = 0;
for (const p of plans) {
  const text = readFileSync(p, "utf-8");
  if (!mod.isRunPlan(text)) {
    console.error(`${p}: not a run plan (no "## Epics" section)`);
    failed++;
    continue;
  }
  try {
    const plan = mod.parseRunPlan(text);
    const deps = plan.epics.map((e) => `${e.slug}<-[${e.deps.join(",")}]`).join(" ");
    console.log(`${p}: accepted by superswarm parseRunPlan: ${plan.epics.length} epics, ${plan.contracts.length} contracts; ${deps}`);
  } catch (e) {
    console.error(`${p}: rejected by superswarm parseRunPlan: ${e instanceof Error ? e.message : String(e)}`);
    failed++;
  }
}
process.exit(failed ? 1 : 0);
