/**
 * Dependency review as findings (issue #9): cargo-deny, cargo-audit and
 * cargo-vet run on a Rust project; their results become findings, and a
 * finding is cleared only by an exception a named person reviewed
 * (`supply-chain-exceptions.json`). A tool that is not installed or did
 * not run is recorded as not run: it never counts as clean.
 *
 * cargo-deny warnings (duplicate versions) are listed but do not hold the
 * review open; every other finding needs a reviewed exception.
 *
 * Output: .fva/supply-chain.json (read by the workbench and the
 * compliance views; reviewed exceptions appear in the assumption register).
 */
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import type { SupplyChainReport } from "./assurance.js";

/** Files that determine the dependency set a review ran against. */
const DEPENDENCY_FILES = ["Cargo.lock", "Cargo.toml", "deny.toml"];

/** Fingerprint of a project's dependency-defining files, so a report can
 *  be bound to the project (or bundle copy) it was produced for. Missing
 *  files contribute a fixed marker, keeping the fingerprint stable. */
export function dependencyFingerprint(projectDir: string): string {
  const h = createHash("sha256");
  for (const f of DEPENDENCY_FILES) {
    const p = join(projectDir, f);
    h.update(f);
    h.update("\0");
    h.update(existsSync(p) ? readFileSync(p) : Buffer.from("<missing>"));
    h.update("\0");
  }
  return h.digest("hex");
}

export type Finding = SupplyChainReport["findings"][number];

export interface Exception {
  tool: string;
  id: string;
  package?: string;
  reason: string;
  /** Null until a person reviews it: an unreviewed exception clears nothing. */
  reviewed_by: string | null;
}

/** cargo audit --json (format as produced by cargo-audit 0.22). */
export function parseCargoAudit(json: string): Finding[] {
  const d = JSON.parse(json) as {
    vulnerabilities?: { list?: Array<{ advisory: { id: string; title: string }; package: { name: string; version: string } }> };
    warnings?: Record<string, Array<{ kind?: string; advisory?: { id: string; title: string } | null; package: { name: string; version: string } }>>;
  };
  const out: Finding[] = [];
  for (const v of d.vulnerabilities?.list ?? []) {
    out.push({ tool: "cargo-audit", id: v.advisory.id, package: `${v.package.name}@${v.package.version}`, severity: "vulnerability", message: v.advisory.title });
  }
  for (const [kind, list] of Object.entries(d.warnings ?? {})) {
    for (const w of list) {
      out.push({
        tool: "cargo-audit",
        id: w.advisory?.id ?? `${kind}:${w.package.name}`,
        package: `${w.package.name}@${w.package.version}`,
        severity: kind,
        message: w.advisory?.title ?? kind,
      });
    }
  }
  return out;
}

/** cargo deny --format json check: JSON lines on stderr (cargo-deny 0.22). */
export function parseCargoDeny(lines: string): Finding[] {
  const out: Finding[] = [];
  for (const line of lines.split("\n")) {
    if (!line.trim().startsWith("{")) continue;
    let d: { type?: string; fields?: Record<string, unknown> };
    try {
      d = JSON.parse(line);
    } catch {
      continue;
    }
    if (d.type !== "diagnostic" || !d.fields) continue;
    const f = d.fields as {
      severity?: string;
      code?: string;
      message?: string;
      graphs?: Array<{ Krate?: { name: string; version: string } }>;
      labels?: Array<{ span: string; message: string }>;
    };
    if (f.severity !== "error" && f.severity !== "warning") continue;
    const krate = f.graphs?.[0]?.Krate;
    const detail = (f.labels ?? []).filter((l) => l.message).map((l) => `${l.span}: ${l.message}`).join("; ");
    out.push({
      tool: "cargo-deny",
      id: `${f.code ?? "diagnostic"}:${krate?.name ?? "?"}`,
      package: krate ? `${krate.name}@${krate.version}` : undefined,
      severity: f.severity,
      message: `${f.message ?? ""}${detail ? ` (${detail})` : ""}`.replace(/\s*\n\s*/g, "; "),
    });
  }
  return out;
}

/** Attach reviewed exceptions; unreviewed ones are attached but clear nothing. */
export function applyExceptions(findings: Finding[], exceptions: Exception[]): Finding[] {
  return findings.map((f) => {
    const e = exceptions.find(
      (x) => x.tool === f.tool && x.id === f.id && (!x.package || x.package === f.package),
    );
    return e ? { ...f, exception: { reason: e.reason, reviewed_by: e.reviewed_by } } : f;
  });
}

export function readExceptions(projectDir: string): Exception[] {
  const p = join(projectDir, "supply-chain-exceptions.json");
  if (!existsSync(p)) return [];
  return (JSON.parse(readFileSync(p, "utf-8")) as { exceptions?: Exception[] }).exceptions ?? [];
}

function run(cmd: string, args: string[], cwd: string): { ran: boolean; status: number | null; stdout: string; stderr: string; detail: string } {
  const r = spawnSync(cmd, args, { cwd, encoding: "utf-8", maxBuffer: 64 * 1024 * 1024 });
  if (r.error) return { ran: false, status: null, stdout: "", stderr: "", detail: `not installed (${(r.error as NodeJS.ErrnoException).code ?? r.error.message})` };
  const missing = /no such (sub)?command|is not installed|unrecognized subcommand/i.test(r.stderr ?? "");
  return { ran: !missing, status: r.status, stdout: r.stdout ?? "", stderr: r.stderr ?? "", detail: missing ? "not installed (cargo subcommand missing)" : `exit ${r.status}` };
}

/** Run the three tools in a Rust project and write the report. */
export function supplyChainReview(projectDir: string, root: string): SupplyChainReport {
  const tools: SupplyChainReport["tools"] = [];
  let findings: Finding[] = [];

  const audit = run("cargo", ["audit", "--json"], projectDir);
  if (audit.ran && audit.stdout.trim().startsWith("{")) {
    findings = findings.concat(parseCargoAudit(audit.stdout));
    tools.push({ tool: "cargo-audit", ran: true, detail: audit.detail });
  } else {
    tools.push({ tool: "cargo-audit", ran: false, detail: audit.ran ? `no JSON output (${audit.detail}): ${audit.stderr.slice(0, 200)}` : audit.detail });
  }

  const deny = run("cargo", ["deny", "--format", "json", "check"], projectDir);
  if (deny.ran && deny.stderr.includes('"type":"summary"')) {
    findings = findings.concat(parseCargoDeny(deny.stderr));
    tools.push({ tool: "cargo-deny", ran: true, detail: deny.detail });
  } else {
    tools.push({ tool: "cargo-deny", ran: false, detail: deny.ran ? `no summary (${deny.detail}): ${deny.stderr.slice(0, 200)}` : deny.detail });
  }

  // cargo-vet: its JSON report shape is not parsed here; a failing run is
  // one finding carrying the tool's own text, never a guessed breakdown.
  const vet = run("cargo", ["vet", "--locked"], projectDir);
  if (vet.ran) {
    tools.push({ tool: "cargo-vet", ran: true, detail: vet.detail });
    if (vet.status !== 0) {
      findings.push({ tool: "cargo-vet", id: "vet:unvetted", severity: "error", message: (vet.stdout + vet.stderr).trim().slice(0, 2000) });
    }
  } else {
    tools.push({ tool: "cargo-vet", ran: false, detail: vet.detail });
  }

  const report: SupplyChainReport = {
    tools,
    findings: applyExceptions(findings, readExceptions(projectDir)),
    dependencyFingerprint: dependencyFingerprint(projectDir),
  };
  const out = join(root, ".fva", "supply-chain.json");
  mkdirSync(join(out, ".."), { recursive: true });
  writeFileSync(out, JSON.stringify(report, null, 2) + "\n");
  return report;
}

/** Reviewed exceptions, as entries for the assumption register. */
export function exceptionAssumptions(report: SupplyChainReport): Array<{ text: string; source: string }> {
  return report.findings
    .filter((f) => f.exception)
    .map((f) => ({
      text: `${f.tool} ${f.id}${f.package ? ` (${f.package})` : ""} accepted: ${f.exception!.reason}`,
      source: f.exception!.reviewed_by ? `reviewed by ${f.exception!.reviewed_by}` : "exception awaiting review",
    }));
}
