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
- Rust types are generated at build time by typify's import macro
  (`typify::import_types!` in `crates/fva-schema/src/lib.rs`): the schema
  file is read at compile time, so generated types CANNOT drift from the
  schema — a schema change forces regeneration at build time. (This
  supersedes the checked-in-generated-file plan: drift checks become
  structurally unnecessary. The conditional rule "failed requires a
  counterexample" is not expressible in a form typify supports, so
  `fva_schema::validate` enforces it and the tests cover it.)
- TypeScript types via json-schema-to-typescript (`npm run
  gen-schema` in `packages/fva`) into `src/schema.ts`; the file is checked
  in (it is reviewable source) and CI fails if regenerating produces a
  diff (drift check). `src/validate.ts` mirrors the Rust validator
  (ajv + the same conditional rule); both languages are tested against
  the same goldens (`packages/fva/test/goldens/`).
- Every adapter test validates its output against the schema with a
  validator (Rust: jsonschema crate via `fva_schema::validate`; TS: ajv
  via `validateResult`), and golden files record one canonical example
  per verdict (proved, failed+counterexample, unknown, timeout) plus the
  rejection cases (no prover identity, unknown verdict, failed without
  counterexample).

## Consequences

- A verdict cannot be malformed on any surface (MCP, CLI, ledger, workbench)
  because there is exactly one schema.
- Adding a field is a schema change: reviewed, regenerated, goldens updated
  deliberately.
- Codegen tooling (typify, json-schema-to-typescript, ajv) is open source
  and Apache-2.0/MIT-compatible, satisfying non-negotiable 4.
