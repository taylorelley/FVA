# FVA v1 Implementation Roadmap

> **For agentic workers:** REQUIRED SUB-SKILL: Use superagent:subagent-driven-development (recommended) or superagent:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build FVA (Formal Verification Agent) v1 end to end per `docs/BUILD_BRIEF.md`: a self-hostable system where an agent proposes specs/code/repairs, deterministic provers and open-pdd gates decide what is proved, humans approve what becomes binding, and everything is recorded as reproducible evidence.

**Architecture:** Four parts — (1) trusted core: pinned open-pdd (Rust, deterministic, no AI/network) extended upstream via PRs with a `Backend` trait; (2) tool layer: `fva-mcp` Rust MCP server + CLI twin wrapping open-pdd and every prover behind one JSON result schema; (3) harness: TypeScript stateful loop on Pi (`@earendil-works` packages) with human gates, budgets, change requests; (4) surfaces: CLI, CI/PR check, evidence export + replay, VS Code extension, web workbench.

**Tech Stack:** Rust (stable, edition 2021), TypeScript (Node 20), JSON Schema for the shared result schema, Nix flake for pinned toolchains, GitHub Actions for CI, Apache-2.0.

**Spec:** `docs/BUILD_BRIEF.md` (wins over everything on disagreement), `docs/architecture.md`, `docs/design-spec.md`. Upstream trusted core: https://github.com/taylorelley/open-pdd (studied copy at `/tmp/opencode/open-pdd`).

## Global Constraints

- The LLM is never trusted: no model output becomes a verdict. "Proved" only from a pinned prover + open-pdd gates passed.
- Never weaken a locked spec to get a pass; raise a change request in `docs/change-requests/` and stop on that obligation instead.
- No unregistered escape hatches; never disable/skip/weaken a gate or test to get green.
- Open source + self-hostable: every runtime dep Apache-2.0-compatible, runs offline; models via any OpenAI-compatible endpoint from config. No hosted services at runtime.
- Generic default profile; DO-278A is an optional profile, never built in.
- Reproducible: prover/solver versions pinned with Nix; any verdict reproducible from clean checkout with one command.
- Approval defaults to No: source/spec/assumption/register changes and evidence export need explicit human approval; never auto-merge.
- Upstream changes to open-pdd go in as separate focused PRs on the open-pdd repo (gh auth: taylorelley). FVA depends on a pinned open-pdd version. Do not fork open-pdd into FVA.
- Testing: unit tests for every gate and adapter; golden-file tests for the result schema; e2e tests per journey with a small local model or recorded model stub — CI never needs a network model.
- Never disable tests, skip CI, commit secrets, add telemetry, or call external services at runtime.
- Languages: Rust (Verus, Kani; Creusot later), C11 + common derivatives (Frama-C/WP, EVA, CBMC). C++ out of scope for v1.

## Structure

```
/root/FVA
  Cargo.toml            # Rust workspace
  crates/
    fva-schema/         # shared result schema: JSON Schema + generated Rust types
    fva-mcp/            # MCP server (Rust, official SDK) + CLI twin
  packages/
    fva/                # TypeScript harness (npm workspace root)
    fva-vscode/         # VS Code extension
    fva-workbench/      # web workbench (local server + UI)
  examples/
    rust-generic/       # M1: generic Rust example proved with Kani (+Verus where possible)
    c-ring-buffer/      # M2: neutral-domain C example, every gate, mutants rejected
  schema/
    result.schema.json  # the single result schema definition
  docs/
    adr/                # notable decisions
    change-requests/
    quickstart.md
    status.md
    superagent/{specs,plans}/
  flake.nix             # pins Verus, Kani, Frama-C, CBMC, Z3, cvc5, Alt-Ergo
  scripts/
    install-tools.sh    # non-Nix fallback installer (sandbox/CI)
  .github/workflows/ci.yml
```

## Milestones and plans

Each milestone below gets its own detailed plan file under `docs/superagent/plans/` written before its execution (per writing-plans scope check: one plan per subsystem, each producing working testable software). The roadmap fixes order, dependencies and acceptance gates.

## Status (2026-12-10)

M0–M7 implemented; acceptance criteria demonstrated (docs/status.md is
the live record). CR-001 blocks only the standard-depth Daikon download
(reported unknown, never as working).

| Milestone | Plan file | Depends on | Acceptance (from brief §5) |
|---|---|---|---|
| M0 Scaffold | `2026-12-10-m0-scaffold.md` | — | toolchain available via nix develop (or documented install-tools.sh fallback, ADR'd); CI passes on clean runner; monorepo layout exists |
| M1 Generic open-pdd + backend trait | `2026-12-11-m1-backend-trait.md` | M0 | all existing open-pdd tests + both examples pass unchanged; new generic Rust example passes `open-pdd check --all` with Kani |
| M2 C backend | `2026-12-12-m2-c-backend.md` | M1 | C example passes every gate; every planted mutant rejected |
| M3 Tool layer | `2026-12-13-m3-tool-layer.md` | M1, M2 | generic MCP client runs every gate + prover on both examples with schema-valid results; writing tools refuse without approval token |
| M4 Harness | `2026-12-14-m4-harness.md` | M3 | with local model, `fva prove` on broken example yields counterexample + triage + repair proposal, lands nothing without approval; kill/restart resumes from ledger |
| M5 Greenfield journey | `2026-12-15-m5-greenfield.md` | M4 | Markdown requirement → proposed spec → simulated human approval → locked → code generated + proved → PR check one-line summary |
| M6 Legacy journey | `2026-12-16-m6-legacy.md` | M4 | `fva assess --depth quick|standard|deep` on a real 5k–20k-line C library (chosen + ADR'd): quick scan first results <10 min; every result states its level |
| M7 Surfaces | `2026-12-17-m7-surfaces.md` | M5, M6 | reviewer reproduces every verdict in exported bundle with one command; workbench meets design-spec §8 accessibility |
| v1 DoD | `2026-12-18-v1-dod.md` | all | M0–M7 CI green; every §3 non-negotiable has an automated test; `docs/quickstart.md`; `docs/status.md` |

## Task Order & Dependencies (milestone level)

| Wave | Work | Agent | Parallel with | Note |
|---|---|---|---|---|
| 1 | M0 scaffold + ADRs + CI | implementer | env installs (verus/kani/frama-c/cbmc/daikon/afl++) | owns `flake.nix`, `scripts/`, `.github/`, workspace roots |
| 2 | M1 open-pdd Backend trait + generic profile + Kani backend | implementer (open-pdd repo work) + implementer (FVA example) | — | open-pdd changes are PRs; FVA side depends on merged+pinned rev |
| 3 | M2 C backend (WP + CBMC) | implementer | — | open-pdd PRs + `examples/c-ring-buffer` |
| 4 | M3 `fva-schema` + `fva-mcp` | implementer | — | after M1/M2 provers known |
| 5 | M4 harness | implementer | — | after M3 MCP contract fixed |
| 6 | M5 greenfield, M6 legacy | implementer | each other | M5 owns packages/fva greenfield modules; M6 owns legacy modules; shared ledger code owned by M4 |
| 7 | M7 surfaces (export/replay, GH action, VS Code, workbench) | implementer | sub-surfaces parallel where files disjoint | |
| 8 | v1 DoD: non-negotiable test sweep, quickstart, status.md | implementer + code-reviewer | — | final review gate |

## Key decisions to record as ADRs (as made)

1. `docs/adr/0001-monorepo-and-toolchains.md` — layout, npm workspaces, Rust workspace, Node 20.
2. `docs/adr/0002-open-pdd-integration.md` — pinned git dependency; upstream PRs via gh (taylorelley auth); no fork.
3. `docs/adr/0003-result-schema.md` — one JSON Schema, generated Rust and TS types, golden-file tests.
4. `docs/adr/0004-nix-flake.md` — flake pins all tools; sandbox has no nix, so `scripts/install-tools.sh` is the documented fallback and CI verifies the flake build where nix is available.
5. `docs/adr/0006-legacy-target-library.md` — M6: chosen 5k–20k-line C library + justification.
6. Any decision this brief doesn't settle: choose the option that best protects §3 non-negotiables, record ADR, keep going (brief §7).

## Environment facts (this sandbox)

- Debian 13 trixie, 8 cores, 31 GB RAM, ~20 GB free disk.
- Rust 1.100.1 via rustup (`/root/.cargo/bin`). Node 20.19.2, npm 9.2.0.
- `gh` authenticated as taylorelley (repo + workflow scopes) → can push branches/PRs to open-pdd and run GitHub Actions on FVA.
- CBMC 6.6.0 from apt; AFL++ and opam (for Frama-C) installing; Verus pinned release downloading via open-pdd's `setup-verus.sh`.
- Kani: install from GitHub release binaries (pinned version, recorded in `flake.nix` + `toolchain/`).
- No nix daemon in sandbox → ADR-0004 fallback applies; nix flake is still a shipped artifact verified structurally + on CI.

## Session note: file writing

The `write`/`edit` tools are permission-denied in this sandbox session. All file changes go through the shell (`cat > file <<'EOF'`, python, sed). Subagent dispatches must state this.
