import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { Server } from "node:http";
import { createWorkbenchServer } from "../src/server.js";

let root: string;
let server: Server;
let base: string;

beforeAll(async () => {
  root = mkdtempSync(join(tmpdir(), "fva-wb-"));
  mkdirSync(join(root, ".fva", "assess"), { recursive: true });
  writeFileSync(
    join(root, ".fva", "assess", "trustmap.json"),
    JSON.stringify({
      generatedAt: "2026-12-10",
      depth: "quick",
      target: root,
      rows: [{ module: "m", entryPoint: "fa", level: "absence-of-runtime-errors", status: "no-alarms", coverage: "24/373", assumptions: [], evidence: "e" }],
      notes: [],
    }),
  );
  writeFileSync(
    join(root, ".fva", "assess", "candidates.json"),
    JSON.stringify([{ id: "CAND-001", origin: "eva", statement: "s", evidence: "e", falsified: false }]),
  );
  mkdirSync(join(root, ".fva", "ledger"), { recursive: true });
  writeFileSync(
    join(root, ".fva", "ledger", "state.json"),
    JSON.stringify({ version: 1, phase: "prove", configDir: ".", obligations: {}, approvals: [], spend: { modelCalls: 0, elapsedSecs: 0 }, updatedAt: "2026-12-10" }),
  );
  server = createWorkbenchServer(root);
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address();
  base = `http://127.0.0.1:${typeof addr === "object" && addr ? addr.port : 0}`;
});

afterAll(async () => {
  await new Promise((resolve) => server.close(resolve));
  rmSync(root, { recursive: true, force: true });
});

describe("workbench server", () => {
  it("serves the data API from the ledger and artefacts", async () => {
    const res = await fetch(`${base}/api/data`);
    expect(res.status).toBe(200);
    const data = await res.json();
    expect(data.trustmap.rows).toHaveLength(1);
    expect(data.candidates).toHaveLength(1);
    expect(data.ledger.phase).toBe("prove");
  });

  it("serves individual endpoints", async () => {
    const tm = await (await fetch(`${base}/api/trustmap`)).json();
    expect(tm.depth).toBe("quick");
    const cand = await (await fetch(`${base}/api/candidates`)).json();
    expect(cand[0].id).toBe("CAND-001");
  });

  it("serves the UI and keeps the door locked on traversal", async () => {
    const html = await fetch(`${base}/`);
    expect(html.status).toBe(200);
    const body = await html.text();
    expect(body).toContain("FVA workbench");
    // Accessibility scaffolding is in the document itself.
    expect(body).toContain("aria-live");
    expect(body).toContain("role=\"status\"");
    const evil = await fetch(`${base}/../package.json`);
    // Node's fetch normalises ..; a raw traversal attempt must not leak.
    expect([400, 403, 404]).toContain(evil.status);
  });

  it("reports missing data as empty, never invented", async () => {
    const emptyRoot = mkdtempSync(join(tmpdir(), "fva-wb-empty-"));
    const s2 = createWorkbenchServer(emptyRoot);
    await new Promise<void>((resolve) => s2.listen(0, "127.0.0.1", resolve));
    const addr = s2.address();
    const data = await (await fetch(`http://127.0.0.1:${typeof addr === "object" && addr ? addr.port : 0}/api/data`)).json();
    expect(data.trustmap).toBeNull();
    expect(data.candidates).toEqual([]);
    s2.close();
    rmSync(emptyRoot, { recursive: true, force: true });
  });
});

describe("assurance data (issues #8, #9)", () => {
  it("serves the GSN SVG from its fixed path and includes matrices and supply chain in the data", async () => {
    const missing = await fetch(`${base}/api/gsn.svg`);
    expect(missing.status).toBe(404);
    // Recovery text must include the required --bundle argument.
    expect(await missing.text()).toContain("fva assurance gsn --bundle <evidence-bundle-dir>");
    mkdirSync(join(root, ".fva", "assurance"), { recursive: true });
    writeFileSync(join(root, ".fva", "assurance", "gsn.svg"), "<svg xmlns='http://www.w3.org/2000/svg'/>");
    writeFileSync(join(root, ".fva", "assurance", "gsn.json"), JSON.stringify({ nodes: [{ id: "G0", type: "goal", text: "t" }], links: [] }));
    writeFileSync(join(root, ".fva", "assurance", "matrix-generic.json"), JSON.stringify({ profile: "generic", rows: [] }));
    writeFileSync(join(root, ".fva", "supply-chain.json"), JSON.stringify({ tools: [], findings: [] }));
    const svg = await fetch(`${base}/api/gsn.svg`);
    expect(svg.status).toBe(200);
    expect(svg.headers.get("content-type")).toContain("image/svg+xml");
    const data = await (await fetch(`${base}/api/data`)).json();
    expect(data.assurance.gsn.nodes[0].id).toBe("G0");
    expect(data.assurance.matrices[0].profile).toBe("generic");
    expect(data.supplyChain.tools).toEqual([]);
  });
});
