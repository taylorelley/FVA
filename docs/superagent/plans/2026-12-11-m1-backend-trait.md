# M1 — Generic open-pdd with a Backend Trait: Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superagent:subagent-driven-development to implement this plan task-by-task.

**Goal:** Make open-pdd domain-generic (generic default profile, DO-278A optional), introduce a `Backend` trait covering escape-hatch patterns, contract extraction, verify command, mutant application and result parsing; refactor Verus onto it; add a Kani backend; and add a generic Rust example in FVA that passes `open-pdd check --all` with Kani.

**Architecture:** open-pdd gains `[backend]` config (`language`, `prover`), a `Backend` trait in `crates/open-pdd/src/backend/`, and `backend::verus` / `backend::kani` modules. Existing Verus behaviour must be byte-identical for the two existing examples (regression rule). FVA depends on the merged open-pdd rev via a pinned git dependency.

**Tech Stack:** Rust (open-pdd workspace), Kani 0.68.0 (`/opt/kani/kani-0.68.0`, needs nightly-2026-08-21 + `cargo-kani`), Verus 0.2026.11.02.8bf68ee (`/opt/verus/verus-x86-linux`, rustup toolchain 1.99.1).

**Spec:** `docs/BUILD_BRIEF.md` §4 (Backend trait decision), §5 M1; `docs/architecture.md` ("Adopting open-pdd as the core" table); open-pdd `docs/cli.md` (stable CLI contract — commands, flags, exit codes, JSON fields must not break).

## Global Constraints

- All roadmap global constraints apply.
- **Regression rule (brief + open-pdd CI):** all existing open-pdd tests and BOTH existing examples (`flight-plan-validator`, `sector-handover`) must pass UNCHANGED — same gate outcomes, same JSON shape. `cli.md` says its contract "is kept stable".
- Upstream changes go to github.com/taylorelley/open-pdd as separate focused PRs with tests. FVA depends on a pinned open-pdd rev. Do not fork open-pdd into FVA; do not vendor patched copies.
- gh CLI is authenticated as taylorelley (can push branches + PRs to open-pdd).
- write/edit tools are permission-denied: use shell heredocs/python/sed for ALL file changes; verify each write with `cat`.
- Never weaken a gate or test to get green.

## Environment

- open-pdd reference clone: `/tmp/opencode/open-pdd` (main branch). Create a fresh working clone for PR work: `git clone https://github.com/taylorelley/open-pdd /tmp/opencode/open-pdd-work` (push rights via gh).
- PATH: `/root/.cargo/bin`, `/opt/verus/verus-x86-linux` (Verus), `/opt/kani/kani-0.68.0/bin` (kani-driver etc.).
- Verus runs need `RUSTUP_TOOLCHAIN=1.99.1-x86_64-unknown-linux-gnu`; Kani needs nightly-2026-08-21 (`cargo kani` via cargo-kani if installed, else `kani-driver`/`kani` from the tarball — check `which cargo-kani`; if missing, build from `/tmp/opencode/kani-src` with `cargo install --path .` after `git submodule update --init --depth 1`, or fall back to a small wrapper script that calls kani-driver; record what you used in the PR).
- The FVA repo is at `/root/FVA` (branch main). Examples live in `/root/FVA/examples/rust-generic`.

## Design (fixed decisions; implement within these)

1. **Config:** new optional `[backend]` section in `open-pdd.toml`:
   ```toml
   [backend]
   language = "rust"      # "rust" | "c" (c arrives in M2)
   prover = "verus"       # "verus" | "kani"
   ```
   Defaults: `language = "rust"`, `prover = "verus"` — so every existing config behaves exactly as before. Unknown values → exit code 2 config error.
2. **Profile:** new optional `[project] profile = "generic"` (default) or `"do-278a"`. Generic changes nothing about gates today but is recorded in the receipt and validates DO-278A-only extras when set (e.g. `do-278a` requires `assurance_level` present and warns if `require_signoff = false`). Keep it minimal — no new hard requirements on existing examples.
3. **Backend trait** (`crates/open-pdd/src/backend/mod.rs`), minimum surface:
   ```rust
   pub trait Backend {
       fn name(&self) -> &'static str;                       // "verus" | "kani"
       fn verify_command(&self, l: &Loaded) -> Vec<String>;  // default: [verify] command from config
       fn verify_summary(&self, run: &Run) -> VerifyOutcome;// parsed verdict: errors count, verified count, version lines
       fn escape_patterns(&self) -> Vec<EscapePattern>;      // regex + tag rule for this prover's hatches
       fn contract_fn_kinds(&self) -> FnKindsOfInterest;     // which fn keywords carry contracts (Verus: spec/proof/exec; Kani: plain fn + harness attrs)
       fn mutant_reject_rule(&self, run: &Run) -> MutantVerdict; // caught/survived/invalid from prover output
       fn tool_version(&self, cwd: &Path) -> Option<String>;
   }
   ```
   Exact signatures may shift during implementation, but these five responsibilities (escape patterns, contract extraction support, verify command, mutant application/verdict, result parsing + version) are the required coverage per brief §4. Keep `rust.rs` text readers shared where language-level (they parse Rust syntax, not Verus semantics).
4. **Kani backend specifics:** verify command default `cargo kani` (or configured `[verify] command`); parse Kani output (`VERIFICATION SUCCESSFUL` / `VERIFICATION FAILED`, `SUMMARY:` lines, failure descriptions as counterexamples); escape hatches for Kani/Rust: `kani::assume`, `#[kani::unwind]`, `#[kani::sky]`, unchecked `unsafe`, `core::hint::unreachable_unchecked` etc. — each must carry `TRUSTED: <ID>` like Verus ones. Mutant verdict: Kani exit code + `VERIFICATION FAILED` presence = caught.
5. **Generic Rust example** `/root/FVA/examples/rust-generic`: neutral domain — a fixed-capacity ring buffer (write/read/peek, full/empty invariants, no overflow/underwrap). Files mirror open-pdd example layout: `open-pdd.toml` (backend kani), `intent.md` (generic requirement IDs `RB-nnn`, evidence labels), `trusted.md` register (if any escape hatch), `src/lib.rs` + `src/spec.rs` (spec functions as plain Rust predicates), Kani proof harnesses (`#[kani::proof]` or harness module), `mutants.json` with ≥3 mutants (each must be REJECTED by Kani), tests. `check --all` must pass with Kani on PATH. Also make it pass with Verus where feasible is NOT required for M1 (Kani is the M1 prover; brief says "with Kani").
6. **FVA dependency:** FVA `Cargo.toml` gains nothing yet for M1 beyond the example being open-pdd-compatible; the pinned open-pdd git dependency lands with M3 (`fva-mcp`). Record the merged open-pdd rev in `docs/adr/0002-open-pdd-integration.md` (append a "Pinned revs" section).

## Task Order & Dependencies

| Task | Agent | Depends on | Parallel with | Shared-file note |
|---|---|---|---|---|
| 1 — PR: backend config + profile parsing | implementer | — | — | open-pdd-work clone only |
| 2 — PR: Backend trait + Verus refactor | implementer | 1 (merged) | — | same clone |
| 3 — PR: Kani backend | implementer | 2 (merged) | — | same clone |
| 4 — FVA generic example + pinned rev + ADR update | implementer | 3 (merged) | — | `/root/FVA/examples/**`, docs |

Serial: each PR builds on the previous merged state; one writer at a time on the open-pdd clone.

---

### Task 1 — Backend config + profile (open-pdd PR 1)

- [ ] Clone open-pdd fresh into `/tmp/opencode/open-pdd-work`; branch `backend-config`.
- [ ] Implement `[backend]` + `[project] profile` parsing in `config.rs` with defaults (rust/verus/generic); unknown values = config error (exit 2). Unit tests for parsing + defaults + errors.
- [ ] `cargo test` all green; run both examples' static `check` (no Verus needed) to prove no regression: `cargo run -q -p open-pdd -- --config examples/flight-plan-validator check` and same for sector-handover — outcomes identical to pre-change.
- [ ] Commit, push branch, `gh pr create` against taylorelley/open-pdd main with test evidence in the PR body; merge it (`gh pr merge --squash` or merge commit — match repo history style).

### Task 2 — Backend trait + Verus refactor (open-pdd PR 2)

- [ ] Branch `backend-trait` from merged main.
- [ ] Add `backend/` module with the trait (design point 3). Move Verus-specific logic out of `gates/tools.rs` + `gates/escape.rs` + `gates/contract.rs` into `backend/verus.rs`: `verus_results` parsing, `verus_version`, escape pattern list, contract fn-kind rules, mutant verdict rule. Gates call through the backend selected from config.
- [ ] Behaviour must not change: full test suite green; BOTH examples pass `check --all` with Verus on PATH (`RUSTUP_TOOLCHAIN=1.99.1...`, `/opt/verus/verus-x86-linux` on PATH). Capture `check --json` output before/after and diff — must be identical except timestamps/paths.
- [ ] PR + merge as in Task 1.

### Task 3 — Kani backend (open-pdd PR 3)

- [ ] Branch `kani-backend`. Implement `backend/kani.rs`: verify command default, Kani output parser (successful/failed/summary/counterexample text), escape patterns (`kani::assume`, `#[kani::unwind]`, `#[kani::sky]`, unsafe), mutant verdict rule, `kani --version`.
- [ ] Unit tests for the parser with recorded Kani output fixtures (write the fixtures from real runs on small test crates — do not fabricate).
- [ ] Integration test: a tiny test crate under `crates/open-pdd/tests/fixtures/kani-smoke/` (or tests/ dir) with one harness proving a trivial property + one mutant; `open-pdd check --gate verify --gate mutate --gate escape-hatch` passes with Kani. Keep it under 2 minutes.
- [ ] Full suite + both Verus examples still green (no regression). PR + merge.

### Task 4 — FVA generic example (FVA repo)

- [ ] Record merged open-pdd rev: append to `docs/adr/0002-open-pdd-integration.md`.
- [ ] Create `/root/FVA/examples/rust-generic/` per design point 5. Requirement IDs `RB-001..`; intent evidence labels; spec.rs plain-Rust predicates; Kani harnesses; ≥3 mutants all rejected; ring-buffer tests.
- [ ] Verify locally: static gates pass; `check --all` with Kani passes (record the exact command + env in the commit message). If Kani proves too slow in CI, keep harness bounds small (Kani's strength is small bounded proofs).
- [ ] Commit + push to FVA main; FVA CI must stay green.

## Done when (M1 acceptance, from brief §5)

1. All existing open-pdd tests pass on open-pdd main after the three PRs.
2. Both existing examples pass `check --all` unchanged (Verus).
3. `/root/FVA/examples/rust-generic` passes `open-pdd check --all` with Kani — show the JSON output.
4. Generic default profile + DO-278A optional profile implemented and tested.
5. Backend trait covers: escape-hatch patterns, contract extraction, verify command, mutant application, result parsing.
6. ADR-0002 updated with the pinned rev.
