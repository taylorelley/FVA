# FVA status

What works, what doesn't, known limitations, open change requests. Updated
at each milestone (BUILD_BRIEF.md §6). Last updated: 2026-12-13 (issues
#2 to #9 of the AIX-to-Rust port plan).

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
  file hashes, receipts, and the bundle replay command (M7):
  `fva-mcp replay <bundle>` re-runs every gate on the bundled project and
  compares all verdicts (integration-tested: "all 5 verdicts reproduced").
- **Non-negotiable test sweep (BUILD_BRIEF.md §6):** packages/fva/test/
  nonnegotiables.test.ts pins approval-defaults-No, change-requests-never-
  edit-locked-specs, licence/self-hostable posture, verdicts-only-from-
  gates, and the absence of domain standards in the harness; open-pdd's
  gate tests cover escape hatches and spec locks; fva-mcp's golden tests
  cover the result schema (proved requires prover identity).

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

- **Daikon (M6 standard depth, integrated):** the pinned distribution
  (5.9.2, hash-verified) + the Kvasir C front end; `fva assess --depth
  standard --driver <file>` traces the driver and queues Daikon's
  invariants as candidates (e2e-verified with real inferred invariants).
  Library targets without drivers fall back to EVA-observed candidates,
  honestly reported (CR-001, resolved in part).
- **Legacy assessment (M6, quick depth complete):** `fva assess --depth
  quick` runs Frama-C EVA per entry point and writes a Trust Map whose
  rows state their LEVEL (absence-of-runtime-errors; never functional
  correctness). Real-library demonstration: uriparser (ADR-0006, pinned
  rev) — quick scan in CI (legacy-assess job) with a <10-minute budget;
  locally: "no alarms (24/373 functions, level: absence-of-runtime-
  errors)". Review queue + fuzz falsification (libFuzzer/ASAN, AFL++
  path kept) are implemented and e2e-tested. Standard-depth Daikon is
  blocked by CR-001 (download truncates in this sandbox) and is reported
  unknown, never as working.
- **Surfaces (M7, complete):** evidence export bundles carry the project
  as verified, the receipt with results, and the one-command replay
  (`fva-mcp replay <bundle>` reproduces every verdict; integration-
  tested). PR check (`fva pr-check` + pr-check.yml) prints the one-line
  summary and fails on any regression (non-configurable). VS Code
  extension: gutter marks, hover (status/prover/assumptions), triage —
  view models unit-tested; extension-host tests need a VS Code download
  (staged). Web workbench: Trust Map (labelled tiles + accessible table),
  obligation board, keyboard-first review queue, assumption register —
  served on 127.0.0.1 only; 10 tests including the accessibility
  scaffolding.

- **Packaging (BUILD_BRIEF.md §4):** the Nix flake is the pinned
  toolchain of record (CI-evaluated); `Dockerfile` builds the same pins
  into an OCI image (Tier A default; the slow opam C stack behind
  `--build-arg FVA_TOOLS_C=1`). `scripts/install-tools.sh` is the
  documented non-Nix fallback.
- Known dev-dependency note: `npm audit` reports advisories in the
  vitest chain (dev-only, never shipped or run at verification time);
  a later milestone bumps vitest.

- **Greenfield front-end:** requirements in Markdown (open-pdd's intent
  format) drive the M5 journey. FRET import was specified as optional and
  behind a plugin (BUILD_BRIEF.md §4); it is not shipped in v1 — the
  adapter/plugin contract (Backend trait, uniform result schema) is the
  extension point a FRET plugin would use.

- **Port planner (`fva plan-port`, #6):** reads safety-analysis-toolkit's
  `trace.json` (call edges and unresolved-call counts per symbol, at
  toolkit rev 4c31489), groups functions by directory, translation unit or
  a map file, orders modules leaf-first (Tarjan SCCs, ties by name) and
  writes a superswarm run plan: one epic per module with a C ABI contract
  and the open-pdd task flow. Cycles, indirect calls and unknown edges are
  listed as gaps whose epics block the affected modules until a person
  records a decision (`--resolve`). Evidence: packages/fva/test/
  planport.test.ts (28 tests on a hand-written fixture modelled on a
  uriparser slice, with a planted cycle and unknown edge); the generated
  plans, with and without open gaps, are accepted by superswarm's own
  `parseRunPlan` (rev 54c8fc7) via scripts/validate-run-plan.mjs, run
  locally with SUPERSWARM_DIR set (2 more tests, skipped without it).

- **Strangler glue (issue #7):** `fva shim` generates a C ABI shim crate
  for one module (lib.rs with all `unsafe`, each block tagged and listed
  in `trusted.md`; `safe.rs` stubs written once; Make and CMake switches;
  `cbindgen.toml`), and `fva shim --check` fails on drift from the
  header. Verified locally by packages/fva/test/shim.test.ts (54 tests):
  parser subset and rejections; `--check` drift detection;
  `examples/strangler-c` built with the tokenizer in C and in Rust (make
  with gcc and clang, and CMake), C tests pass with identical output in
  both; generated crates build warning-free and are rustfmt-clean. The
  Kani harnesses were only type-checked locally against a stub (Kani is
  not installed here); `cargo kani` on the example shim runs in CI
  (generic-example job). cbindgen was not run. The tests compare the
  example's C test output directly; `examples/strangler-c/diff` also runs
  it through `fva diff` (crates/fva-mcp/tests/diff_e2e.rs: equal in both
  configurations).

- **One toolchain of record (#4):** `scripts/check-pins.py` (CI job
  `pins`) compares toolchain/versions.env with open-pdd's toolchain/*.env
  and the toolkit's docs/tool-versions.json. Undeclared drift fails;
  declared divergences live in toolchain/pin-divergences.json and stay
  OPEN until a reviewer is named (two open: Rust 1.100.1 vs 1.99.1,
  Frama-C 33.0 vs 25.0-beta). `fva-mcp --version` and bundle manifests
  carry the open-pdd rev and a toolchain revision hash. Evidence:
  scripts/tests/test_check_pins.py (8 tests); run at the pinned revs.
  Flake additions (ESBMC, LLVM 19, cargo-llvm-cov, cargo-mutants) are
  syntax-checked only here; CI evaluates them.
- **Differential oracle runner (#2):** `fva diff --diff <dir>` /
  `fva-mcp diff` runs each corpus case against the legacy oracle and the
  port, applies normalisers (each with a stated reason, locked by hash;
  changing them needs an approval token) and records equal / diverged /
  oracle-failed as `tested` evidence, never `proved`. Divergences enter
  the review queue (port-bug, keep-legacy, fix-legacy, the last raising a
  change request) with a replay command; bundles carry diff/ and replay
  re-runs it. Evidence: crates/fva-mcp/tests/diff_e2e.rs
  (examples/diff-port: 5 equal, 1 planted divergence; missing oracle;
  refused normaliser change), packages/fva/test/diff.test.ts.
- **Intent drafts (#5):** `fva assess --emit-intent DIR` writes one
  open-pdd intent draft per entry point, labelled `Evidence: assumed`,
  with candidate source, confidence, review state and linked diff cases;
  rejected candidates are listed with their reason; IDs are stable
  across runs. A generated draft passed the pinned open-pdd trace gate's
  parser (only the expected "assumed with no register entry" errors).
  Evidence: packages/fva/test/intent.test.ts.
- **Assurance case and compliance matrix (#8):** `fva assurance matrix
  --profile <p>` (md/csv/json) and `fva assurance gsn` (JSON and SVG)
  build from receipts, the register, bundles and diff runs. Profiles:
  generic, ED-153, NIST SSDF, IEC 62443-4-1. These are our own summaries
  of the standards, every clause marked [verify]; they are not
  certification evidence. GSN claims stay undeveloped until a person
  approves them (`fva assurance approve`, via the approval ledger) and go
  stale when their evidence changes. Workbench has an Assurance view.
  Evidence: packages/fva/test/assurance.test.ts against a real exported
  rust-generic bundle.
- **Supply-chain evidence (#9):** bundles carry a CycloneDX 1.5 SBOM
  (Cargo.lock, package-lock.json, declared extras; C/C++ reported as
  uncovered unless declared) and an unsigned in-toto SLSA v1 provenance
  statement (SLSA Build L1 at most). Replay verifies file hashes,
  provenance subjects and SBOM regeneration before re-running gates
  (tampering detected in tests). `fva supply-chain` runs cargo-audit,
  cargo-deny and cargo-vet and records exceptions; repair proposals now
  record the proposing model and endpoint. Current findings on this
  repo: RUSTSEC-2026-0543 (chrono unmaintained, via rmcp, warning) and
  the MPL-2.0 `version-ranges` build dependency, recorded as an
  exception awaiting review.
- **Toolkit behind fva-mcp (#3, ADR-0007 proposed):** `fva-mcp toolkit
  <op>` and MCP tools fva_toolkit_scan/trace/prove/coverage/rust_import
  run the toolkit's `safety` CLI as a process and map its run record
  (properties to results, findings counted by rule, a `safety-run:`
  citation). Evidence: unit tests, crates/fva-mcp/tests/toolkit_cli.rs
  against a stand-in script, and `doctor` against a real toolkit build
  at SAT_REV.

## Not yet (staged by milestone)

- M6 standard-depth Daikon integration (CR-001) and deep-depth
  checkpoints beyond the review queue.
- VS Code extension-host integration tests (require a VS Code download).
- Nix: the flake is CI-evaluated; verdict-bearing Nix runs need a machine
  with nix (sandbox fallback: scripts/install-tools.sh, ADR-0004).
- `fva plan-port` on real uriparser: the toolkit's native indexer
  (`safety-source-index`, Clang/LLVM) is not available in this
  environment, so no real
  uriparser trace graph exists yet and the acceptance run ("a plan
  superswarm accepts, on uriparser") is open. superswarm has no
  `start --dry-run`; its parser check runs only where a checkout is given
  (SUPERSWARM_DIR), not in CI. Contracts carry no prototypes (the graph
  records no types; `fva shim` (#7) reads prototypes from the header
  instead). The epics' task commands (`fva diff --diff <dir>`,
  `fva assess --emit-intent`) exist but have not been run from a
  generated plan.

- Cross-repository parts of issues #2 to #9 (outside this repository):
  aixemu record mode for oracles (aix-emulator#11); receipts citing diff
  runs and toolkit runs (open-pdd#24); compliance profiles inside
  open-pdd (open-pdd#25); the toolkit as a library (toolkit#11) and its
  platform hazard analysis (toolkit#12).
- `fva assess` on the toolkit's Eva runner: blocked by the Frama-C pin
  divergence and toolkit#11 (ADR-0007).
- Toolkit `scan`, `trace`, `prove` and `coverage` not yet run end to end
  through fva-mcp (need a compile database, Clang tooling, ESBMC or
  Frama-C); CI does not run the real toolkit.
- Further assurance profiles (DO-178C, IEC 61508, EN 50716, ISO 26262,
  ISO/SAE 21434, ED-205A), OMG SACM export, signed provenance, cargo-vet
  result parsing (not installed here) and a guard-hook log for agent
  controls.
- `cargo kani` on the strangler shim and cbindgen were not run locally.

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
