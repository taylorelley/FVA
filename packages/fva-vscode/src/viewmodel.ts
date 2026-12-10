/**
 * Pure view models for the VS Code extension (design-spec.md §4.2):
 * gutter marks and hover content per obligation and per requirement
 * citation. Status is icon + text everywhere; nothing here touches the
 * VS Code API, so it is unit-testable.
 */

export type ObligationStatus =
  | "proved"
  | "failed"
  | "unknown"
  | "blocked-change-request"
  | "pending";

/** Gutter icon + label per status (icons only would fail §8). */
export const GUTTER: Record<ObligationStatus, { icon: string; label: string; severity: "info" | "warning" | "error" }> = {
  proved: { icon: "$(check)", label: "Proved", severity: "info" },
  failed: { icon: "$(close)", label: "Failed", severity: "error" },
  unknown: { icon: "$(question)", label: "Unknown", severity: "warning" },
  "blocked-change-request": { icon: "$(alert)", label: "Blocked (change request)", severity: "warning" },
  pending: { icon: "$(circle-outline)", label: "Not attempted", severity: "info" },
};

export interface LedgerObligation {
  id: string;
  status: string;
  triage?: string;
  counterexample?: string;
  changeRequest?: string;
}

export interface HoverInfo {
  title: string;
  status: string;
  prover?: string;
  assumptions: string[];
  detail?: string;
}

/** Map a ledger status onto the gutter vocabulary. */
export function gutterFor(status: string): { icon: string; label: string; severity: "info" | "warning" | "error" } {
  return GUTTER[(status as ObligationStatus)] ?? GUTTER.pending;
}

/** Hover content for a requirement citation in a source file. The verdict
 *  vocabulary is fixed and identical everywhere (§5); the hover never
 *  claims a verdict the ledger doesn't hold. */
export function hoverFor(
  reqId: string,
  obligations: Record<string, LedgerObligation>,
  ledgerFacts?: { prover?: string; assumptions?: string[] },
): HoverInfo {
  const ob = obligations[`req:${reqId}`] ?? obligations[reqId];
  const status = ob?.status ?? "pending";
  const g = gutterFor(status);
  return {
    title: `${g.icon} ${reqId} — ${g.label}`,
    status,
    prover: ledgerFacts?.prover,
    assumptions: ob?.triage ? [ob.triage] : [],
    detail: ob?.counterexample
      ? `Counterexample: ${ob.counterexample.slice(0, 400)}`
      : ob?.changeRequest
        ? `Change request: ${ob.changeRequest}`
        : undefined,
  };
}

/** Triage entries for the "Why did this fail?" command: failed or
 *  blocked obligations, worst first, with their counterexamples. */
export function triageEntries(obligations: Record<string, LedgerObligation>): Array<{
  id: string;
  label: string;
  detail: string;
}> {
  return Object.values(obligations)
    .filter((o) => o.status === "failed" || o.status === "blocked-change-request")
    .sort((a, b) => (a.status === "failed" ? -1 : 1) - (b.status === "failed" ? -1 : 1) || a.id.localeCompare(b.id))
    .map((o) => ({
      id: o.id,
      label: `${gutterFor(o.status).label}: ${o.id}${o.triage ? ` (${o.triage})` : ""}`,
      detail: o.counterexample ?? o.changeRequest ?? "no counterexample recorded",
    }));
}
