# Formal Verification Agent — hybrid architecture

Text version of the architecture whiteboard (live board: https://claude.ai/artifact/FEUzTJyyMGXo8tDMshde5c).

Generic, domain-agnostic and fully open-source / self-hostable. Primary languages: **Rust and C (incl. derivatives)**. **open-pdd is the trusted core** (locked spec, gates, receipt). Copy REA's tool layer (one MCP server + CLI wrapping the provers, evidence on every result, approval defaulting to No). Add a thin stateful harness. Feed legacy and greenfield into the shared spec core. **Only the prover decides what is proved; the LLM just proposes.**

## Overview

```mermaid
flowchart LR
  subgraph FE[Front-ends]
    G[Greenfield<br/>requirements → formal specs → code written to its contracts, proved as built]
    L[Legacy<br/>parse/model code, binaries only if no source → infer invariants → candidate specs<br/>report: verified to level X under these assumptions]
  end
  S[(Spec core = open-pdd<br/>spec-lock · trace · contract · escape-hatch · mutate · receipt<br/>deterministic, no AI, no network)]
  subgraph H[Thin harness — stateful loop]
    SP[Specify / generate obligations] --> PR[Prove]
    PR -->|fail| TR[Triage counterexample]
    TR --> RP[Repair spec or code]
    RP --> SP
    HG[Human sign-off gates · retry budgets · approval defaults to No]
  end
  subgraph T[Tool layer — REA-style MCP server + CLI twin]
    A1[Frama-C / WP] --- A2[CBMC / Kani] --- A3[ESBMC] --- A4[Dafny / Why3] --- A5[TLA+ / Apalache] --- A6[KLEE] --- A7[Verus / Creusot]
  end
  EL[Evidence ledger<br/>open-pdd lock + receipt in git]
  EX[Generic evidence export<br/>ledger, proofs, assumptions, traceability, assurance-case fragment; export profiles map to any standard]
  M[Self-hosted models<br/>vLLM, Ollama, LiteLLM; air-gap capable]
  G --> S
  L --> S
  S --> SP
  H --> T
  PR --> EL --> EX
```

Every adapter returns the same result shape: proved | failed + counterexample | unknown | timeout, with prover version, assumptions and coverage attached. v1 ships open-source adapters only; commercial ones plug in later without core changes.

## Options considered

| Option | For | Against |
| --- | --- | --- |
| REA-style MCP only | Simple, reusable from any agent, evidence on every result | Stateless: no obligation ledger or spec history, results not repeatable |
| Dedicated harness only | Full control of the workflow and certification boundary | Locked to one agent; prover integrations rebuilt inside it |
| **Hybrid (chosen)** | Reusable tool layer + stateful, gated loop; clean trust boundary around the LLM | Two components to maintain and version together |

## Base runtime for the harness

The base only runs the agent loop, the least valuable and least certifiable part. Keep the prover MCP server, spec core and ledger independent of it, so the base can be swapped later.

| Base | For | Against | Verdict |
| --- | --- | --- | --- |
| **Pi (pi-ai + pi-agent-core)** | Minimal core, multi-provider, SDK/RPC, TS extensions; least code to argue about | Thin by design, so the ledger and state machine are yours to build; package renamed to @earendil-works | **Use (chosen)** |
| DeepSeek Harness / Cordis | Everything is a plugin, reversible effects, traceable runs | v0.1 developer preview; more plugin boundaries to justify; vendor origin may face supply-chain review | Prototype, revisit |
| LangGraph / LangChain | Checkpointed state graphs fit the loop; Python tooling | Heavy abstraction and API churn in the trusted path | Avoid |
| opencode | Polished product, client/server split | More stripping than building | Use as a front-end only |

## Existing tools to adopt, by component

Most components exist already; what's new is the glue (adapters, ledger, loop). All open source and self-hostable.

| Component | Candidate tools | Start with |
| --- | --- | --- |
| Greenfield front-end | NASA FRET (structured English → temporal logic), StrictDoc / Doorstop, Kind 2 / CoCoSim for Simulink/Lustre | **FRET** |
| Legacy front-end | tree-sitter, Clang/LLVM, Joern / CodeQL, Daikon (invariant inference), Frama-C EVA, SAW (equivalence), Ghidra (binaries), AFL++ / libFuzzer (falsify first) | **Daikon + Frama-C EVA** |
| Prover adapters | C: Frama-C/WP, CBMC, ESBMC, KLEE. Rust: Kani, Verus, Creusot. Also Dafny, Why3, TLA+ (Apalache/TLC), Lean, Isabelle, Rocq; solvers Z3, cvc5, Alt-Ergo | **Frama-C, CBMC, Kani, Verus** |
| Commercial (later) | Not in v1. Plug in via the adapter contract when needed (e.g. Astrée, Polyspace) | Not in v1 |
| Spec core + ledger | Why3 sessions (multi-prover obligation management), git + content hashing, Nix / containers to pin prover versions | **StrictDoc + git + Nix** |
| Evidence + certification | GSN assurance-case tools (NASA AdvoCATE), counterexamples → regression tests via KLEE / CBMC | GSN export |
| AI proof assist | LeanDojo / Lean Copilot, retrieval over Mathlib and Isabelle AFP | Later |

## Adopting open-pdd as the core

| Area | open-pdd today | Change needed |
| --- | --- | --- |
| Gates + receipt | spec-lock, trace, escape-hatch, contract, verify, test, mutate; JSON CLI | Keep as the tool-layer contract; MCP wraps `check --json` |
| Domain | DO-278A assurance levels in config and receipt | Generic default; DO-278A becomes an optional profile |
| Prover backend | Verus only (escape patterns, contract parser, mutants) | Backend trait: Verus, Kani, Creusot, Frama-C/ACSL, CBMC |
| C support | None | Frama-C/WP + CBMC backend (largest new piece) |
| Legacy path | None; spec-first only | Legacy front-end writes candidate specs into intent + register files |
| Planned gates | dataflow, kani, lint, spec examples, satisfiability | Shared roadmap = spec-validation stage |
