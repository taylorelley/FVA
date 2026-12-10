/**
 * Repair proposals (design-spec.md section 3.3): the model proposes a
 * unified diff plus its rationale. The proposal is never applied here:
 * application goes through the human gate and the tool layer's approval
 * token, and a spec_too_strong classification never reaches this module —
 * that path raises a change request instead (non-negotiable 2).
 */
import { HarnessModel } from "./model.js";

export interface RepairDraft {
  diff: string;
  rationale: string;
}

const SYSTEM = `You are the repair step of a formal verification harness. You are given a failed proof classified as a code defect or a missing assumption, with the counterexample and the relevant source context. Propose the SMALLEST change to the implementation that satisfies the specification. Rules:
- You may NOT change spec files, locked files, the register or gate configuration. If the fix requires that, answer exactly: CHANGE_REQUEST_REQUIRED
- Output a unified diff (git diff format) in a fenced code block labelled diff, then a one-paragraph rationale.
- Never weaken an assertion or delete a check to make a failure go away.`;

const DIFF_BLOCK = /```diff\n([\s\S]*?)```/;

export async function proposeRepair(
  model: HarnessModel,
  context: {
    obligation: string;
    classification: string;
    counterexample?: string;
    source: string;
  },
): Promise<RepairDraft | "change_request_required"> {
  const user = `Obligation: ${context.obligation}
Classification: ${context.classification}
Counterexample: ${context.counterexample ?? "(none recorded)"}
Source context:
${context.source}`;
  const answer = await model.ask(SYSTEM, user);
  if (answer.includes("CHANGE_REQUEST_REQUIRED")) return "change_request_required";
  const m = answer.match(DIFF_BLOCK);
  if (!m) return "change_request_required"; // no usable diff: refuse, do not invent
  const rationale = answer.replace(DIFF_BLOCK, "").trim();
  return { diff: m[1], rationale };
}
