# ADR-0007: safety-analysis-toolkit behind fva-mcp

Status: proposed (2026-12-13). Needs review by the project owner before it
is accepted.

## Context

Three repositories overlap: open-pdd (gates and receipts), FVA (provers,
differential testing, review, assurance views) and safety-analysis-toolkit
(the `safety` CLI: Clang and MISRA scanning, call-graph trace, ESBMC and
Frama-C proofs, coverage import, Rust evidence import). Issue #3 asks for
one agent-facing surface and a written boundary between them.

## Decision

1. **open-pdd stays the separate trusted core.** Gates and the receipt are
   the only place a verdict becomes a pass or fail. Neither FVA nor the
   toolkit writes a receipt.
2. **FVA plus the toolkit form the verification tool layer.** fva-mcp is
   the single MCP surface. Toolkit operations are exposed as read-only
   tools (`fva_toolkit_scan`, `fva_toolkit_trace`, `fva_toolkit_prove`,
   `fva_toolkit_coverage`, `fva_toolkit_rust_import`) and as the CLI twin
   `fva-mcp toolkit <op> --config <project> [-- <toolkit args>]`.
3. **Process adapter until the toolkit is a library.** fva-mcp runs the
   `safety` executable (FVA_TOOLKIT_BIN or PATH) and maps its run record.
   When safety-analysis-toolkit#11 provides a library API, the adapter in
   `crates/fva-mcp/src/toolkit.rs` is the only file that changes.
4. **Mapping is conservative.** PROVEN becomes `proved` with the unwind
   bound stated when completeness is not established; VIOLATED becomes
   `failed` with a counterexample; UNKNOWN, NOT_CHECKED and FAILED become
   `unknown`. An incomplete run adds that fact to every result's
   assumptions. The prover is named by the toolkit version and the SHA-256
   of the engine executable the toolkit recorded, never a guessed version.
   Findings stay in the toolkit's own schema and are counted by rule.
5. **Citations.** Every run returns `safety-run:<id> sha256:<hash of the run
   record>`. Receipts citing it depends on open-pdd#24.

## Not decided here

- Switching `fva assess` to the toolkit's Frama-C Eva runner. Blocked: the
  toolkit pins Frama-C 25.0-beta and FVA pins 33.0 (declared open in
  `toolchain/pin-divergences.json`), and the library API (toolkit#11) does
  not exist yet.
- Whether toolkit findings feed the review queue. They are surfaced, not
  queued, until a reviewer workflow for them is agreed.

## Consequences

- One MCP server for agents; the toolkit's CLI remains usable on its own.
- The adapter is tested against a stand-in script
  (`crates/fva-mcp/tests/fixtures/fake-safety.sh`) that mirrors the run
  record fields read from the toolkit at revision SAT_REV. Against a real
  toolkit build at SAT_REV, `doctor` on the toolkit's embedded-c example
  returned a record that mapped and cited correctly, and exit-2 errors
  (missing compile_commands.json) were surfaced as errors. `scan`,
  `trace`, `prove` and `coverage` have not been run end to end: they need a
  compile database, Clang tooling and ESBMC or Frama-C, none of which were
  available. CI does not run the real toolkit.
