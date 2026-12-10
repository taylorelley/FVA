# Formal Verification Agent — UX-led design spec

Dec 4, 2026 · Taylor Elley · Draft v0.1

## 1. Purpose and UX principles

The agent takes legacy or greenfield software and produces machine-checked evidence of what is proved, under which assumptions, and what is not. Architecture: a REA-style prover MCP server, a thin stateful harness on Pi, and open-pdd as the trusted core (locked spec, gates, obligation ledger and receipt). This spec describes how it should *feel* to use.

Principles:

- **The prover is the only judge.** The UI never shows "proved" unless a prover said so. Model output is always labelled as a proposal.
- **Honest by default.** Every result shows its assumptions, coverage and limits next to the verdict, never behind a click.
- **Progress you can see.** Verification is long-running, so the user always knows what's proved, what's in flight, what's stuck and why.
- **Humans decide what matters.** The agent proposes specs and repairs. People approve what becomes a requirement, an assumption or a code change. Approval defaults to No.
- **Meet engineers where they work.** CLI, IDE, CI and a web dashboard share one ledger, so nobody has to change tools.
- **Assurance-ready from day one.** Anything shown in the UI can be exported as evidence without being recreated.

### Scope

- **Domain-agnostic.** No industry standard is built in. Evidence exports are generic (ledger, proofs, assumptions, traceability, assurance-case fragment) and can be mapped to any standard through export profiles.
- **Primary languages: Rust and C, including derivatives.** Rust: Kani, Verus, Creusot, with `unsafe` blocks flagged and verified separately. C and derivatives (embedded C dialects, MISRA-style subsets, C++ subsets where the provers support them): Frama-C/WP and EVA, CBMC, ESBMC, KLEE. Mixed Rust/C codebases are verified across the FFI boundary, with each side's contract shown together.
- **Open source and self-hostable throughout.** Every component in v1 (harness, provers, solvers, models, dashboard, ledger) is open source and runs on your own hardware, including air-gapped. Any OpenAI-compatible or local model endpoint works (e.g. vLLM, Ollama, a LiteLLM gateway). Nothing needs a hosted service.
- **Pluggable adapters.** Provers, analysers, front-ends and exporters are plugins behind one adapter contract (uniform verdicts, evidence, version pinning). v1 ships only open-source adapters; commercial tools can be added later as plugins without core changes, and installs that don't use them never need their licences.

### open-pdd as the trusted core

open-pdd (github.com/taylorelley/open-pdd) is adopted as the core rather than rebuilt. Its gates are the source of truth for every verdict the UX shows:

- **spec-lock** → the "locked" badge on approved specs; any change to a locked file opens a change request.
- **trace** → the evidence label (Proved / Tested / Assumed) on every requirement in the Trust Map and obligation board.
- **contract** and **escape-hatch** → what makes "Proposed by agent" safe: code can only bind to approved clauses, and every unchecked assumption must match a signed-off register entry.
- **mutate** → a "spec strength" indicator per requirement; surviving mutants appear in the review queue as "spec too weak".
- **receipt** → the evidence export bundle.

The gates stay deterministic, with no AI and no network access. Agents and the UI call `open-pdd check --json`; they never replace it.

Changes to open-pdd for this project: the DO-278A assurance levels become an optional profile, with a generic default; a backend trait lets the same gates drive Verus, Kani and Creusot for Rust and Frama-C/ACSL and CBMC for C; the legacy front-end writes candidate specs into open-pdd's intent and register files so legacy code passes through the same gates once approved; and the planned gates (dataflow, kani, lint, spec examples, satisfiability) form the spec-validation roadmap.

## 2. Users

| Persona | Wants | Primary surface |
| --- | --- | --- |
| Software engineer | Fast feedback on their change; clear fixes for failures | IDE, CLI, PR checks |
| Verification engineer | Drive hard proofs, tune specs, manage assumptions | Web workbench, CLI |
| Assurance / compliance lead | Coverage, open assumptions, audit-ready evidence | Dashboard, evidence export |
| Legacy system owner | "What can we trust about this code?" without rewriting it | Assessment report, dashboard |
| Reviewer / auditor | Reproduce any claim independently | Evidence bundle, replay command |

## 3. Core journeys

### 3.1 Greenfield: requirement to proved code

1. The engineer writes or imports requirements (structured English via FRET, or StrictDoc).
2. The agent proposes a formal spec for each requirement and shows the English and the formal form side by side, with a plain-language read-back ("This says: the buffer index never exceeds the allocated length").
3. The engineer accepts, edits or rejects each spec. Accepted specs are locked into the ledger with an author and a hash.
4. As code is written, proofs run on save in the background. The gutter shows a mark next to each function: proved, failed, unknown or not yet attempted.
5. On a failure, the engineer sees a concrete counterexample as a replayable test, plus a suggested fix labelled as a proposal.
6. A PR check summarises the change in one line: "3 obligations newly proved, 1 regressed, 0 new assumptions".

### 3.2 Legacy: what can we trust?

1. The owner points the agent at a repository (or a binary as a last resort) and picks a depth: *Quick scan* (minutes), *Standard* (hours) or *Deep* (days, with human checkpoints).
2. The agent first runs zero-spec analysis (Frama-C EVA, CBMC) to prove absence of runtime errors and shows early results within minutes.
3. It then infers candidate invariants (Daikon, traces, fuzzing) and shows them as a **review queue**, sorted by impact. Each candidate shows the evidence it was inferred from and whether fuzzing has falsified it.
4. The owner promotes candidates to specs, marks them as "intended behaviour" or "observed but suspicious", or rejects them. Suspicious ones are reported as potential defects, not silently proved.
5. The output is a **Trust Map**: a module-by-module view of what is proved, at which level, under which assumptions, and what remains unverified.

### 3.3 Investigating a failed proof

The triage view answers three questions in order:

1. **Is it a real bug?** A concrete counterexample, replayed as a test, with the input values and execution trace.
2. **Is the spec wrong?** The agent's classification (code defect, spec too strong, missing assumption, prover limit) with its confidence and reasoning, clearly labelled as advice.
3. **What would fix it?** One to three candidate repairs, each shown as a diff with its effect on other obligations predicted, then confirmed by actually re-running the prover before the user approves.

### 3.4 Producing certification evidence

One action, "Export evidence", produces a bundle containing the obligation ledger, prover versions (pinned with Nix), proof logs, assumption register, traceability matrix and a GSN assurance-case fragment. The bundle includes a single replay command that reproduces every verdict on a clean machine.

## 4. Surfaces

### 4.1 CLI (`fva`)

- `fva init`, `fva assess --depth standard`, `fva prove`, `fva triage <id>`, `fva export --evidence`
- Output is human-readable by default and JSON with `--json`, matching REA's CLI/MCP twin pattern.
- Long runs stream progress and can be detached and resumed.

### 4.2 IDE extension (VS Code first)

- Gutter marks per function and per obligation.
- Hover shows the spec in formal and plain English, its status, prover and assumptions.
- Inline "Why did this fail?" opens triage. Counterexamples open as a debuggable test.

### 4.3 Web workbench

- **Trust Map**: treemap of the codebase sized by code, coloured by verification status.
- **Obligation board**: proved / in flight / failed / unknown / waiting for human, with filters by module, requirement and assumption.
- **Review queue**: candidate specs and repairs awaiting a decision, with bulk actions and keyboard shortcuts.
- **Assumption register**: every assumption, who accepted it and which proofs depend on it. Retracting one instantly shows what becomes unproved.

### 4.4 CI and PR checks

Runs incrementally on changed obligations only. Fails the build on any regression: an obligation that was Proved on the base branch and is now anything other than Proved (Failed, Unknown, Timed out or Not attempted). This rule is not configurable. A *new* obligation that ends Unknown or Timed out does not fail the build unless configured to.

### 4.5 Agent chat (secondary)

A chat panel for questions like "Why is `parse_packet` only partially verified?" It answers from the ledger and links to the evidence; it never claims a verdict the ledger doesn't hold.

## 5. Key interaction patterns

- **Verdict vocabulary** is fixed and identical everywhere: Proved, Failed (with counterexample), Unknown, Timed out, Not attempted, Assumed. Each has one colour and icon.
- **Proposal labelling**: anything model-generated carries a "Proposed by agent" badge until a person accepts it. A prover confirming it is shown separately and never removes the badge.
- **Two-speed feedback**: quick checks finish in seconds and appear first; deep proofs fill in later without moving the layout.
- **Explain on demand**: every formal spec has a plain-English read-back, and every verdict has a "Show evidence" link.
- **Undo and history**: every spec change, assumption and approval is versioned in git; any decision can be reverted with its consequences previewed.
- **Budgets made visible**: compute time and model spend per run are shown up front with a cap; the agent stops and asks before exceeding it.

## 6. Human-in-the-loop gates

| Gate | Trigger | Default |
| --- | --- | --- |
| Accept spec | Any new or changed spec becomes binding | Requires approval |
| Accept assumption | Agent wants to assume something to finish a proof | Requires approval; shows dependents |
| Apply code repair | Agent proposes a change to source | Requires approval; never auto-merged |
| Escalate to deep proof | Interactive prover or long run needed | Requires approval; shows cost estimate |
| Export evidence | Bundle leaves the system | Requires assurance-lead role |

## 7. Trust and safety requirements

- The LLM is outside the trusted computing base. A verdict is valid only if a pinned prover produced it, and re-running from the ledger reproduces it.
- Assumptions are never introduced silently; the UI blocks any proof that depends on an unapproved assumption from showing as Proved.
- Legacy results always state their level (e.g. "absence of runtime errors" vs "functional correctness") so partial verification is never mistaken for full.
- Runs fully offline and air-gapped with self-hosted models; no source, prompt or result leaves the network unless explicitly configured.
- Every action is attributed to a person or to the agent, for audit.

## 8. Accessibility and quality bar

- Status never relies on colour alone: icons and text labels accompany every colour.
- Keyboard-first review queue; screen-reader labels on all verdicts.
- First useful result on a legacy repo within 10 minutes of `fva assess`.
- Incremental PR check under 5 minutes for typical changes.
- A new engineer can read a verdict and its evidence without knowing the underlying prover.

## 9. Success measures

- Time from install to first proved obligation.
- Share of agent-proposed specs accepted without edits (spec quality).
- Share of failed proofs correctly classified by triage (bug vs spec vs assumption vs prover limit).
- Evidence bundles accepted by reviewers without rework.
- Proved-obligation regressions caught in CI before merge.

## 10. Out of scope for v1

- Automatic merging of code repairs.
- Binary-only verification beyond assessment-level evidence.
- Interactive theorem proving UI beyond handing off to Lean/Isabelle editors.

## 11. Open questions

- Which C derivatives and C++ subsets are in v1, and which wait?
- Default local model for spec proposal and triage, and the minimum hardware to run it well?
- Should the web workbench ship in v1, or start with CLI, IDE and CI?
- Which export profiles (generic assurance case, SBOM-style attestation, others) come first?
