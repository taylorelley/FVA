# FVA status

What works, what doesn't, known limitations, open change requests. Updated
at each milestone (BUILD_BRIEF.md §6). Last updated: M3 in progress.

## Works (with evidence)

- **Trusted core (open-pdd, pinned rev in toolchain/versions.env):**
  spec-lock, trace, escape-hatch, contract, verify, test, mutate gates;
  Verus, Kani, Frama-C/WP and CBMC backends behind the Backend trait;
  generic default profile, DO-278A optional profile.
  Evidence: open-pdd CI (PRs #8-#12), examples/flight-plan-validator,
  examples/sector-handover, examples/ring-buffer-kani,
  examples/c-ring-buffer all pass `check --all` (see open-pdd runs).
- **FVA examples:**
  - `examples/rust-generic` (ring buffer, Kani): 7 gates, 4/4 mutants —
    CI job "rust-generic proved end to end with Kani".
  - C example lives in open-pdd (`examples/c-ring-buffer`) and is run by
    FVA CI at the pinned rev; FVA does not duplicate it (see ADR-0002).
- **Tool layer (M3, in progress):**
  - `schema/result.schema.json` — the one result shape; Rust types generate
    at build time (typify macro, drift impossible); TS types via json2ts
    with a CI drift check; goldens in both languages.
  - `fva-mcp`: MCP server (rmcp) + CLI twin; open-pdd wrapper; verdict
    mapping; approval tokens (HMAC, per action+target, 10-minute lifetime);
    writing tools refuse without a token.
- **Reproducibility:** pinned toolchains (flake + versions.env), locked
  file hashes, receipts; replay command lands with M7.

- **Harness (M4, complete):** Pi-based state machine (pi-ai +
  pi-agent-core), git-backed ledger with resume, budgets (model calls +
  time), human gates defaulting to No, change requests, `fva` CLI
  (init/prove/status/approve/approvals/pr-check). E2E with a recorded
  model stub and real Kani: broken example → counterexample → triage →
  refused repair lands nothing → approved repair lands → re-proved;
  kill/restart resumes from the ledger. CI runs it (generic-example job).
- **Greenfield journey (M5, complete):** Markdown requirement → proposed
  spec → approved → locked → generated code → proved, e2e-tested with a
  recorded model and real Kani; `fva pr-check` prints the one-line
  summary and fails the build on any regression (non-configurable rule,
  design-spec §4.4); PR-check GitHub workflow included.
- **Tool layer (M3, complete):** result schema generated in both
  languages; fva-mcp MCP server + CLI twin; approval tokens; the M3
  acceptance test (generic MCP client runs gates + Kani prove, schema-
  valid results) passes.

## Not yet (staged by milestone)

- M6 legacy journey — not started (target library: ADR-0006, uriparser).
- M7 surfaces (export replay command, VS Code, workbench) — the export
  bundle exists but the one-command replay is M7.
- Nix: the flake is CI-evaluated; verdict-bearing Nix runs need a machine
  with nix (sandbox fallback: scripts/install-tools.sh, ADR-0004).

## Known limitations

- fva-mcp `prove` maps a failed verify gate to a result whose
  counterexample is the gate's finding text; real counterexample
  extraction (replayable tests) lands with M4's triage.
- Frama-C RTE (runtime-error) goals are left to CBMC in the C example:
  Alt-Ergo cannot decide modular-indexing bounds goals (recorded during
  M2; the second checker covers the class).
- open-pdd's contract/escape/trace gates read source text, not the
  prover's internal view (upstream open-pdd limitation, documented in its
  cli.md section 6).
- Integration tests that need provers are feature-gated
  (`integration`, `integration-provers`) and run on CI jobs that declare
  the prerequisite; nothing is skipped silently (see crates/fva-mcp/tests).

## Open change requests

- CR-001: the Daikon distribution download truncates in this sandbox;
  the standard-depth Daikon integration is *unknown/blocked* (never
  reported as working). EVA candidates feed the review queue meanwhile.
  See docs/change-requests/CR-001-daikon-distribution-download.md.
