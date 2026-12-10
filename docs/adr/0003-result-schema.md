# ADR-0003: One result schema, generated types, golden-file tests

Status: accepted (2026-12-10)

## Context

BUILD_BRIEF.md §4: every adapter returns `proved`, `failed` (with
counterexample), `unknown` or `timeout`, plus prover name and version,
assumptions, coverage and log path. "Define it once as a JSON Schema and
generate Rust and TypeScript types from it." §6 requires golden-file tests
for the result schema. Non-negotiable 1: no model output becomes a verdict;
the schema is the only shape a verdict may travel in.

## Decision

- `schema/result.schema.json` is the single definition (draft 2020-12).
  Verdict enum: `proved | failed | unknown | timeout`. Required fields:
  `verdict`, `prover` {`name`, `version`}, `assumptions` (array),
  `coverage`, `log_path`; `counterexample` required when verdict is
  `failed`.
- Rust types are generated at build time (typify or equivalent) into
  `crates/fva-schema`; TypeScript types via json-schema-to-typescript into
  `packages/fva/src/schema.ts`. Generated files are checked in for review
  but never hand-edited; CI fails if regenerating produces a diff (drift
  check).
- Every adapter test validates its output against the schema with a
  validator (Rust: jsonschema crate; TS: ajv), and golden files record
  one canonical example per verdict.

## Consequences

- A verdict cannot be malformed on any surface (MCP, CLI, ledger, workbench)
  because there is exactly one schema.
- Adding a field is a schema change: reviewed, regenerated, goldens updated
  deliberately.
- Codegen tooling (typify, json-schema-to-typescript, ajv) is open source
  and Apache-2.0/MIT-compatible, satisfying non-negotiable 4.
