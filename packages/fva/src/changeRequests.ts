/**
 * Change requests (BUILD_BRIEF.md section 7): when a proof or tool
 * integration will not close, write what/why/what-was-tried/what-is-
 * suggested to docs/change-requests/, mark the obligation unknown, and
 * move on. A locked spec is never weakened to get a pass (non-negotiable 2).
 */
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";

export interface ChangeRequest {
  id: string;
  path: string;
}

export function raiseChangeRequest(
  root: string,
  req: {
    obligation: string;
    what: string;
    why: string;
    tried: string;
    suggestion: string;
  },
): ChangeRequest {
  const dir = join(root, "docs", "change-requests");
  mkdirSync(dir, { recursive: true });
  let n = 1;
  for (const id of listCrIds(dir)) {
    const m = id.match(/CR-([0-9]+)/);
    if (m) n = Math.max(n, parseInt(m[1], 10) + 1);
  }
  const slug = req.obligation.toLowerCase().replace(/[^a-z0-9]+/g, "-");
  const id = `CR-${String(n).padStart(3, "0")}-${slug}`;
  const path = join(dir, `${id}.md`);
  const body = `# ${id}

Obligation: ${req.obligation}
Raised: ${new Date().toISOString()}
Status: open

## What

${req.what}

## Why

${req.why}

## What was tried

${req.tried}

## What is suggested

${req.suggestion}
`;
  writeFileSync(path, body);
  return { id, path };
}

function listCrIds(dir: string): string[] {
  const { readdirSync } = require("node:fs") as typeof import("node:fs");
  try {
    return readdirSync(dir).filter((f) => f.startsWith("CR-") && f.endsWith(".md"));
  } catch {
    return [];
  }
}
