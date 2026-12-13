/**
 * Pure view models for the workbench (design-spec.md §4.3, §8).
 *
 * Accessibility rule: status is NEVER colour alone — every row carries an
 * icon character AND a text label, and the layout is keyboard-navigable
 * with screen-reader labels. The treemap is sized by code volume and
 * coloured by status, but the colour never carries meaning by itself.
 */

export type VerdictStatus =
  | "proved"
  | "failed"
  | "unknown"
  | "timeout"
  | "not-attempted"
  | "assumed";

/** The fixed verdict vocabulary (design-spec.md §5): one colour+icon each. */
export const STATUS_META: Record<VerdictStatus, { icon: string; label: string }> = {
  proved: { icon: "✓", label: "Proved" },
  failed: { icon: "✗", label: "Failed" },
  unknown: { icon: "?", label: "Unknown" },
  timeout: { icon: "⏱", label: "Timed out" },
  "not-attempted": { icon: "○", label: "Not attempted" },
  assumed: { icon: "≡", label: "Assumed" },
};

export interface TrustMapRow {
  module: string;
  entryPoint: string;
  level: string;
  status: string;
  coverage: string;
  assumptions: string[];
  evidence: string;
}

export interface Obligation {
  id: string;
  status: string;
  triage?: string;
  counterexample?: string;
  changeRequest?: string;
  /** A repair proposal awaiting a human decision, when present. */
  pendingRepair?: { id: string; diff: string } | null;
}

export interface Candidate {
  id: string;
  origin: string;
  statement: string;
  evidence: string;
  falsified: boolean;
  falsificationEvidence?: string;
  decision?: string;
  /** Divergences from fva diff (issue #2): requirement, replay command
   *  and, for fix-legacy, the change request. */
  requirement?: string;
  replay?: string;
  changeRequest?: string;
}

/** Map a trust-map row's status string onto the verdict vocabulary. */
export function rowStatus(row: TrustMapRow): VerdictStatus {
  if (row.status === "runtime-error-candidate") return "failed";
  if (row.status === "eva-timeout" || row.status === "eva-failed") return "unknown";
  if (row.level === "unverified") return "not-attempted";
  if (row.status === "no-alarms" || row.status === "partial-no-alarms") return "assumed";
  return "not-attempted";
}

/** Obligation board columns (design-spec.md §4.3). */
export function boardColumns(obligations: Record<string, Obligation>): Array<{
  column: string;
  items: Array<{ id: string; label: string }>;
}> {
  const cols: Record<string, Array<{ id: string; label: string }>> = {
    proved: [],
    "in flight": [],
    failed: [],
    unknown: [],
    "waiting for human": [],
  };
  for (const [id, ob] of Object.entries(obligations)) {
    const label = `${id}${ob.triage ? ` (${ob.triage})` : ""}`;
    if (ob.status === "proved") cols["proved"].push({ id, label });
    else if (ob.status === "failed") {
      cols["failed"].push({ id, label });
      if (ob.pendingRepair) cols["waiting for human"].push({ id, label: `${label} — repair pending` });
    } else if (ob.status === "unknown") cols["unknown"].push({ id, label });
    else if (ob.status === "blocked-change-request") cols["waiting for human"].push({ id, label: `${label} — change request ${ob.changeRequest ?? ""}` });
    else cols["in flight"].push({ id, label });
  }
  return Object.entries(cols).map(([column, items]) => ({ column, items }));
}

/** Review queue rows, sorted by impact: falsified first (potential
 *  defects), then pending decisions (design-spec.md §3.2.3). */
export function reviewQueue(candidates: Candidate[]): Array<Candidate & { impact: number; state: string }> {
  return candidates
    .map((c) => {
      let impact = 0;
      let state = "pending";
      if (c.falsified) {
        impact += 2;
        state = "falsified";
      }
      if (c.decision === "suspicious") {
        impact += 3;
        state = "suspicious";
      }
      if (c.decision === "promoted") impact -= 1;
      // An untriaged divergence from the legacy oracle is a potential
      // port bug: it ranks with falsified candidates.
      if (c.origin === "diff" && !c.decision) {
        impact += 2;
        state = "divergence";
      }
      if (c.decision) state = c.decision;
      return { ...c, impact, state };
    })
    .sort((a, b) => b.impact - a.impact || a.id.localeCompare(b.id));
}

export interface ApprovalRecord {
  id: string;
  action: string;
  detail: string;
  requestedAt?: string;
  decidedAt?: string;
  decision?: "yes" | "no";
}

/** One assumed item from a result or register entry. */
export interface Assumption {
  text: string;
  source: string;
}

/**
 * Assumption register (design-spec.md §4.3): every assumption, who
 * accepted it, and what depends on it. An assumption without an accepted
 * approval is PENDING — the UI blocks any proof that depends on it from
 * showing as Proved (design-spec.md §7), and retracting one shows what
 * becomes unproved.
 */
export function assumptionRegister(
  assumptions: Assumption[],
  approvals: ApprovalRecord[],
  depends: Array<{ assumption: string; obligation: string }> = [],
): Array<{ assumption: string; source: string; state: "accepted" | "pending" | "refused"; acceptedAt?: string; dependsOn: string[] }> {
  return assumptions.map((a) => {
    const approval = approvals.find(
      (x) => x.action === "accept_assumption" && x.detail.includes(a.text),
    );
    const state =
      approval?.decision === "yes" ? "accepted" : approval?.decision === "no" ? "refused" : "pending";
    return {
      assumption: a.text,
      source: a.source,
      state,
      acceptedAt: state === "accepted" ? approval?.decidedAt : undefined,
      dependsOn: depends.filter((d) => d.assumption === a.text).map((d) => d.obligation),
    };
  });
}

/** Slice-and-dice treemap layout: modules sized by code volume (bytes of
 *  source evidence we know about; unknown volumes share the remainder
 *  equally), coloured by status — but every tile is labelled with text. */
export interface TreemapTile {
  id: string;
  label: string;
  status: VerdictStatus;
  x: number;
  y: number;
  w: number;
  h: number;
  weight: number;
}

export function treemapLayout(
  rows: Array<{ row: TrustMapRow; weight: number }>,
  width: number,
  height: number,
): TreemapTile[] {
  const tiles: TreemapTile[] = [];
  const total = rows.reduce((a, r) => a + Math.max(r.weight, 1), 0);
  let x = 0;
  let y = 0;
  let restW = width;
  let restH = height;
  let horizontal = true;
  for (const { row, weight } of rows) {
    const frac = Math.max(weight, 1) / total;
    const w = horizontal ? restW * frac : restW;
    const h = horizontal ? restH : restH * frac;
    tiles.push({
      id: row.entryPoint,
      label: `${row.entryPoint} — ${STATUS_META[rowStatus(row)].label}`,
      status: rowStatus(row),
      x,
      y,
      w: Math.max(w, 4),
      h: Math.max(h, 4),
      weight,
    });
    if (horizontal) {
      x += w;
      restW -= w;
    } else {
      y += h;
      restH -= h;
    }
    horizontal = !horizontal;
  }
  return tiles;
}
