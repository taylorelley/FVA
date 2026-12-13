#!/usr/bin/env node
/**
 * The FVA web workbench, served locally (design-spec.md §4.3): Trust Map,
 * obligation board, review queue, assumption register — all from the
 * ledger and assessment artefacts, never from model memory. Binds to
 * 127.0.0.1 only: the workbench never exposes the system (non-negotiable 4:
 * no hosted services; nothing leaves the machine unless configured).
 */
import { createServer, IncomingMessage, ServerResponse } from "node:http";
import { existsSync, readFileSync, readdirSync } from "node:fs";
import { join, extname } from "node:path";
import { fileURLToPath } from "node:url";

const PUBLIC_DIR = join(fileURLToPath(new URL(".", import.meta.url)), "..", "public");

export interface WorkbenchData {
  trustmap: unknown;
  candidates: unknown[];
  ledger: unknown;
  receipt: unknown;
  results: Record<string, unknown>;
  /** fva assurance output (issue #8): the GSN argument and matrices. */
  assurance: { gsn: unknown; matrices: unknown[] };
  /** fva supply-chain output (issue #9). */
  supplyChain: unknown;
}

/** Read the workbench data for a project root; missing pieces are empty,
 *  never invented. */
export function readWorkbenchData(root: string): WorkbenchData {
  const fva = join(root, ".fva");
  const readJson = (p: string): unknown => {
    try {
      return existsSync(p) ? JSON.parse(readFileSync(p, "utf-8")) : null;
    } catch {
      return null;
    }
  };
  const resultsDir = join(fva, "assess");
  const results: Record<string, unknown> = {};
  try {
    for (const f of readdirSync(resultsDir)) {
      if (f.endsWith(".json")) results[f.replace(/\.json$/, "")] = readJson(join(resultsDir, f));
    }
  } catch {
    /* no assessment artefacts yet */
  }
  return {
    trustmap: readJson(join(resultsDir, "trustmap.json")),
    candidates: (readJson(join(resultsDir, "candidates.json")) as unknown[] | null) ?? [],
    ledger: readJson(join(fva, "ledger", "state.json")),
    receipt: readJson(join(root, "receipt.json")) ?? readJson(join(root, ".fva", "receipt.json")),
    results,
    assurance: {
      gsn: readJson(join(fva, "assurance", "gsn.json")),
      matrices: listJson(join(fva, "assurance"), /^matrix-.*\.json$/).map((f) => readJson(f)).filter(Boolean),
    },
    supplyChain: readJson(join(fva, "supply-chain.json")),
  };
}

function listJson(dir: string, re: RegExp): string[] {
  try {
    return readdirSync(dir)
      .filter((f) => re.test(f))
      .sort()
      .map((f) => join(dir, f));
  } catch {
    return [];
  }
}

const MIME: Record<string, string> = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
};

export function createWorkbenchServer(root: string) {
  return createServer((req: IncomingMessage, res: ServerResponse) => {
    const url = (req.url ?? "/").split("?")[0];
    const send = (code: number, type: string, body: string | Buffer) => {
      res.writeHead(code, { "content-type": type, "cache-control": "no-store" });
      res.end(body);
    };
    if (url === "/api/data") {
      send(200, "application/json; charset=utf-8", JSON.stringify(readWorkbenchData(root)));
      return;
    }
    if (url === "/api/trustmap" || url === "/api/candidates" || url === "/api/ledger") {
      const data = readWorkbenchData(root);
      const key = url.slice("/api/".length) as "trustmap" | "candidates" | "ledger";
      send(200, "application/json; charset=utf-8", JSON.stringify(data[key]));
      return;
    }
    if (url === "/api/gsn.svg") {
      // A fixed path under the project's .fva directory: never user-chosen.
      const svg = join(root, ".fva", "assurance", "gsn.svg");
      if (existsSync(svg)) send(200, MIME[".svg"], readFileSync(svg));
      else send(404, "text/plain", "no assurance case yet: run fva assurance gsn --bundle <evidence-bundle-dir>");
      return;
    }
    // Static UI.
    const rel = url === "/" ? "index.html" : url.slice(1);
    const file = join(PUBLIC_DIR, rel);
    // Path traversal guard: stay inside PUBLIC_DIR.
    if (!file.startsWith(PUBLIC_DIR)) {
      send(403, "text/plain", "forbidden");
      return;
    }
    if (!existsSync(file)) {
      send(404, "text/plain", "not found");
      return;
    }
    send(200, MIME[extname(file)] ?? "application/octet-stream", readFileSync(file));
  });
}

/** CLI entry: fva-workbench [--root <dir>] [--port <n>] */
function main(): void {
  const argv = process.argv.slice(2);
  const flag = (name: string): string | undefined => {
    const i = argv.indexOf(`--${name}`);
    return i >= 0 && argv[i + 1] ? argv[i + 1] : undefined;
  };
  const root = flag("root") ?? process.cwd();
  const port = parseInt(flag("port") ?? "8484", 10);
  const server = createWorkbenchServer(root);
  server.listen(port, "127.0.0.1", () => {
    console.log(`FVA workbench: http://127.0.0.1:${port} (root: ${root})`);
  });
}

if (import.meta.url === `file://${process.argv[1]}`) {
  main();
}
