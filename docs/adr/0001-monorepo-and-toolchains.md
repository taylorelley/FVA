# ADR-0001: Monorepo layout and toolchains

Status: accepted (2026-12-10)

## Context

FVA is four coupled parts (trusted core extension, tool layer, harness,
surfaces) that must version together (docs/architecture.md, "hybrid"
option). BUILD_BRIEF.md §5 M0 fixes the monorepo layout: `crates/`,
`packages/`, `examples/`, `docs/`.

## Decision

- One repository containing:
  - `crates/` — Rust workspace (`fva-schema`, `fva-mcp`). Workspace lints
    deny `unsafe_code` at the workspace level.
  - `packages/` — npm workspaces: `@fva/harness` (the Pi-based loop),
    `@fva/vscode`, `@fva/workbench`. TypeScript strict mode.
  - `examples/` — verification examples that double as end-to-end tests
    (`rust-generic` from M1, `c-ring-buffer` from M2).
  - `schema/` — the single result schema (`result.schema.json`, M3).
  - `docs/` — brief, architecture, design spec, ADRs, change requests,
    quickstart, status.
- Rust edition 2021, stable toolchain (1.100.1 validated in CI).
- Node.js >= 20 (Node 20.19 validated).
- Licence Apache-2.0 throughout, matching open-pdd. The repository
  initially shipped an MIT placeholder LICENSE (predating the brief);
  M0 replaced it with the Apache-2.0 text per BUILD_BRIEF §4 ("Licence:
  Apache-2.0, matching open-pdd"). Recorded here for the audit trail.

## Consequences

- One CI pipeline covers every part; version skew between harness and tool
  layer is visible in a single commit.
- npm workspaces keep the harness, extension and workbench on one lockfile;
  no separate package publishing in v1.
- Rust workspace lint config is the enforcement point for the "no unsafe"
  rule in FVA's own code (prover-facing examples are separate crates).
