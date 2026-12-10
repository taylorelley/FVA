# M5 — Greenfield Journey: Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superagent:subagent-driven-development to implement this plan task-by-task.

**Goal:** Design-spec §3.1 end to end: Markdown requirements → agent proposes formal specs → a person approves (simulated in tests) → specs locked → code generated and proved → the PR check prints its one-line summary.

**Architecture:** Three new harness modules + one CI workflow:
- `specify.ts`: reads requirements from the intent file, asks the model (recorded stub in tests) for a formal-spec proposal per requirement (predicate, contract clauses, plain-English read-back), records proposals in the ledger, puts each through a human gate; on approval writes the spec files + contract bindings and locks via `fva-mcp lock` (approval token).
- `generate.ts`: after specs are locked, the model proposes implementation + proof harnesses per obligation; approval gate; writes files; the provers (via open-pdd gates) decide what is proved — model output never is.
- `prcheck.ts`: `fva pr-check --base <ref>` compares obligation statuses between base and head (git worktree for the base run) and prints the design-spec one-liner: "N obligations newly proved, M regressed, K new assumptions". The regression rule (an obligation proved on base that is not proved on head fails the build) is not configurable (design-spec §4.4).
- `.github/workflows/pr-check.yml`: runs the one-line PR check on pull requests.

**Tech Stack:** TypeScript harness (existing modules), fva-mcp CLI, open-pdd gates, Kani for the demo proof.

**Spec:** `docs/design-spec.md` §3.1 + §4.4; `docs/BUILD_BRIEF.md` §5 M5.

## Global Constraints

Roadmap + M4 constraints apply. Approval defaults to No. Never weaken a
locked spec. Model output is always a proposal.

## Task Order & Dependencies

| Task | Agent | Depends on | Parallel with | Shared-file note |
|---|---|---|---|---|
| 1 — specify + generate + prcheck modules | implementer | — | — | packages/fva/src |
| 2 — greenfield e2e test (recorded model, real Kani) | implementer | 1 | — | packages/fva/test |
| 3 — pr-check GitHub workflow + docs/status update | implementer | 2 | — | .github/, docs/ |

Serial (same package).

## Done when (M5 acceptance, from brief §5)

1. Starting from a Markdown requirement, the agent proposes a spec; a
   person approves it (simulated in tests); the spec is locked (hash in
   pdd.lock); code is generated and proved (open-pdd check --all passes).
2. The PR check prints its one-line summary, and a regression fails the
   build (test demonstrates both).
3. CI green.
