/**
 * Triage (design-spec.md section 3.3): classify a failed proof as
 * code_defect | spec_too_strong | missing_assumption | prover_limit.
 * The classification is ADVICE, clearly labelled; only the prover decides
 * what is proved. An unparseable answer is prover_limit — the harness
 * never invents confidence.
 */
import { HarnessModel } from "./model.js";

export const TRIAGE_LABELS = [
  "code_defect",
  "spec_too_strong",
  "missing_assumption",
  "prover_limit",
] as const;
export type TriageLabel = (typeof TRIAGE_LABELS)[number];

export interface TriageResult {
  label: TriageLabel;
  reasoning: string;
}

const SYSTEM = `You are the triage step of a formal verification harness. You are given a failed proof: gate findings, a counterexample if one exists, and the requirement involved. Classify the failure as exactly one of:
- code_defect: the implementation violates the spec
- spec_too_strong: the spec cannot be satisfied by any implementation
- missing_assumption: the proof needs an assumption nobody has registered
- prover_limit: the prover could not decide within its resources
Answer with the label alone on the first line, then a short reasoning. Never suggest weakening a locked spec: that is not an option available to you.`;

export async function triage(model: HarnessModel, context: {
  obligation: string;
  findings: string;
  counterexample?: string;
}): Promise<TriageResult> {
  const user = `Obligation: ${context.obligation}
Findings: ${context.findings}
Counterexample: ${context.counterexample ?? "(none recorded)"}`;
  const answer = await model.ask(SYSTEM, user);
  const first = answer.trim().split("\n")[0].trim().toLowerCase();
  const label = TRIAGE_LABELS.find((l) => first.includes(l)) ?? "prover_limit";
  return { label, reasoning: answer.trim() };
}
