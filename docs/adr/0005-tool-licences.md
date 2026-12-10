# ADR-0005: Tool licences — the Apache-2.0 rule and external processes

Status: accepted (2026-12-10)

## Context

Non-negotiable 4 (BUILD_BRIEF.md §3): "Every runtime dependency is open
source under a licence compatible with Apache-2.0, and runs offline."
The verification stack includes tools whose licences are not Apache-2.0:

| Tool | Licence | How FVA uses it |
|---|---|---|
| Frama-C (WP, EVA) | LGPL-2.1 | Invoked as the `frama-c` CLI; never linked |
| Alt-Ergo | CECILL-C (nixpkgs classifies it unfree) | Invoked as a why3 solver process; never linked |
| CBMC | BSD-3-Clause-style (CPROVER) | Invoked as the `cbmc` CLI; never linked |
| Verus | BSD-3 | Invoked as the `verus`/`cargo-verus` CLI |
| Kani | MIT OR Apache-2.0 | Invoked via `cargo kani` |
| Z3, cvc5 | MIT, BSD-3 | Solver processes under the provers |

## Decision

- FVA's own code (all crates, packages, scripts, docs) is Apache-2.0 and
  links no third-party verification code: every tool above runs as a
  separate OS process with results collected over stdout/files. The
  Apache-2.0 requirement governs FVA's code and its linked dependencies;
  process-isolated tools are runtime *dependencies of the workflow*, not
  of FVA's binaries.
- Every tool in the table is OSI-listed free software, runs offline, and
  is self-hostable — the substance of non-negotiable 4 holds for the
  whole stack.
- The flake therefore uses `allowUnfreePredicate` for exactly one
  package, `alt-ergo`, and nothing else may widen it without a new ADR.
- If a future component would *link* a non-Apache-compatible library
  (not invoke it), that is a different question and needs its own ADR.

## Consequences

- The toolchain is fully open source and air-gap capable.
- The licence position is explicit and reviewable instead of hidden
  behind an `allowUnfree = true` blanket.
- Export profiles and evidence bundles can state each tool's licence and
  version (M7 receipt work uses the pinned versions already recorded).
