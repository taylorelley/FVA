# FVA build brief for an autonomous coding agent

You are building **FVA (Formal Verification Agent)**: an open-source, self-hostable system that formally verifies Rust and C software, both new (greenfield) and existing (legacy). You will work autonomously from an empty repository to a working v1. Read this whole brief before writing code.

## 1. Read first

- `docs/architecture.md`: the architecture, the options already rejected, and the tools to adopt.
- `docs/design-spec.md`: the user experience you are building towards. Where this brief and the spec disagree, this brief wins.
- open-pdd (https://github.com/taylorelley/open-pdd), especially `docs/architecture.md`, `docs/cli.md` and `crates/open-pdd/src/gates/`. open-pdd is the trusted core of FVA. Study it closely before you change it.

## 2. What you are building

One sentence: an agent proposes specs, code and repairs; deterministic provers and gates decide what is proved; people approve what becomes binding; everything is recorded as reproducible evidence.

Four parts:

1. **Trusted core (open-pdd, extended).** Locked specs, the gates (`spec-lock`, `trace`, `escape-hatch`, `contract`, `verify`, `test`, `mutate`) and the receipt. Rust. Deterministic, no AI, no network.
2. **Tool layer (`fva-mcp`).** One MCP server, with a CLI twin, that wraps open-pdd and every prover behind a uniform result schema. Rust.
3. **Harness (`fva`).** A thin, stateful loop on Pi (`pi-ai` + `pi-agent-core`, packages under `@earendil-works`): specify → prove → triage → repair, with human gates, budgets and change requests. TypeScript.
4. **Surfaces.** CLI, CI/PR check, evidence export with replay, VS Code extension, web workbench. TypeScript.

## 3. Non-negotiables

Breaking any of these is a failed build, whatever else works.

1. **The LLM is never trusted.** No model output becomes a verdict. "Proved" appears only when a pinned prover produced it and the open-pdd gates passed.
2. **Never weaken a locked spec to get a pass.** If a proof cannot be closed, raise a change request (section 7) and stop work on that obligation.
3. **No unregistered escape hatches.** No `assume`, `admit`, `external_body`, unchecked `unsafe`, ACSL `admit` or `assumes` that open-pdd's register does not cover. Never disable, skip or weaken a gate or a test to get green.
4. **Open source and self-hostable.** Every runtime dependency is open source under a licence compatible with Apache-2.0, and runs offline. No hosted services at runtime. Models are reached through any OpenAI-compatible endpoint set in config (vLLM, Ollama, LiteLLM). No commercial tools in v1, but the adapter contract must allow them later as plugins.
5. **Generic, not domain-specific.** No industry standard is built in. DO-278A support from open-pdd becomes an optional profile; the default profile is generic.
6. **Reproducible.** Prover and solver versions are pinned with Nix. Any verdict can be reproduced from a clean checkout with one command.
7. **Approval defaults to No.** Anything that changes source, specs, assumptions or the register, or exports evidence, needs explicit human approval. Never auto-merge.

## 4. Technical decisions already made

| Area | Decision |
| --- | --- |
| Languages verified | Rust (Verus, Kani; Creusot later) and C11 plus common derivatives: GNU C extensions and MISRA-style subsets (Frama-C/WP and EVA, CBMC). C++ is out of scope for v1. |
| Trusted core | Extend open-pdd. Changes go to open-pdd as pull requests on its own repository; FVA depends on a pinned open-pdd version. Do not fork it into FVA. |
| Backend abstraction | Add a `Backend` trait to open-pdd covering: escape-hatch patterns, contract extraction, verify command, mutant application and result parsing. Verus is the first implementation and must keep every existing open-pdd test and example passing. |
| Result schema | Every adapter returns: `proved`, `failed` (with counterexample), `unknown` or `timeout`, plus prover name and version, assumptions, coverage and log path. Define it once as a JSON Schema and generate Rust and TypeScript types from it. |
| MCP server | Rust, using the official Rust MCP SDK. Read-only tools by default; anything that writes needs an approval token from the harness. |
| Harness | TypeScript on Pi as a library, not its CLI. The loop is an explicit state machine whose state lives in open-pdd's files plus an FVA ledger in git, never only in memory. |
| Legacy front-end | Frama-C EVA for zero-spec runtime-error analysis first, then Daikon for candidate invariants, with AFL++ or libFuzzer to falsify candidates before anyone reviews them. Candidates are written into open-pdd's intent and register files as *proposed*, never *approved*. |
| Greenfield front-end | Requirements in Markdown (open-pdd's intent format). FRET import is optional, behind a plugin. |
| Packaging | One Nix flake for the full toolchain, plus an OCI image built from it. |
| Licence | Apache-2.0, matching open-pdd. |

## 5. Milestones

Work through these in order. Each ends with CI green and every acceptance criterion demonstrably met. Commit in small steps; record notable decisions as short ADRs in `docs/adr/`.

**M0: Scaffold.** Monorepo layout (`crates/`, `packages/`, `examples/`, `docs/`), Nix flake pinning Verus, Kani, Frama-C, CBMC, Z3, cvc5 and Alt-Ergo, and CI running lint, unit tests and the examples.
*Done when:* `nix develop` gives every tool, and CI passes on a clean runner.

**M1: Generic open-pdd with a backend trait.** Generic default profile with DO-278A as an option; the `Backend` trait; Verus refactored onto it; a Kani backend added.
*Done when:* all existing open-pdd tests and both examples pass unchanged, and a new generic Rust example passes `open-pdd check --all` with Kani.

**M2: C backend.** Frama-C/WP backend (ACSL contract binding, escape-hatch detection, mutants) plus CBMC as a second checker. A C example comparable to `flight-plan-validator`, but in a neutral domain such as a packet parser or a ring buffer.
*Done when:* the C example passes every gate, and every planted mutant is rejected.

**M3: Tool layer.** `fva-mcp` exposing open-pdd checks and each prover through the shared result schema, plus the CLI twin.
*Done when:* a generic MCP client can run every gate and prover on both examples and gets schema-valid results; writing tools refuse to run without an approval token.

**M4: Harness.** Pi-based state machine, ledger, budgets (time and model spend), human gates, change requests and a configurable model endpoint.
*Done when:* with a local model, `fva prove` on a deliberately broken example produces a counterexample, a triage classification and a repair proposal, and lands nothing without approval. Killing and restarting it mid-run resumes from the ledger.

**M5: Greenfield journey.** Section 3.1 of the design spec, end to end.
*Done when:* starting from a Markdown requirement, the agent proposes a spec, a person approves it (simulated in tests), the spec is locked, code is generated and proved, and the PR check prints its one-line summary.

**M6: Legacy journey.** Section 3.2 of the design spec: `fva assess --depth quick|standard|deep`, EVA pass, Daikon candidates, fuzz falsification, review queue and Trust Map data (JSON).
*Done when:* on a real open-source C library of about 5k to 20k lines that you choose and justify in an ADR, a quick scan gives first results in under 10 minutes, and every reported result states its level (runtime-error freedom or functional correctness).

**M7: Surfaces.** Evidence export with a single replay command, a GitHub Actions check, a VS Code extension (gutter status, hover, triage), and a web workbench (Trust Map, obligation board, review queue, assumption register) served locally.
*Done when:* a reviewer on a clean machine reproduces every verdict in an exported bundle with one command, and the workbench meets the accessibility rules in section 8 of the design spec.

## 6. Definition of done for v1

- M0 to M7 are complete with CI green.
- Every non-negotiable in section 3 is covered by an automated test: for example, a test that the harness cannot mark something proved without a gate pass, and one that a spec edit after lock fails `spec-lock`.
- A `docs/quickstart.md` takes a new user from install to a first proved obligation on each example.
- A `docs/status.md` lists what works, what doesn't, known limitations and every open change request.

## 7. How to work autonomously

- **When blocked on a decision this brief doesn't settle,** choose the option that best protects the non-negotiables, record it as an ADR, and keep going. Don't stop to ask unless the choice can't be undone.
- **When a proof or tool integration won't close,** write a change request in `docs/change-requests/` (what, why, what you tried, what you suggest), mark the obligation *unknown* (never *proved*), and move on to other work.
- **Upstream changes** to open-pdd and other dependencies go in as separate, focused pull requests with tests. Don't vendor patched copies.
- **Testing:** unit tests for every gate and adapter, golden-file tests for the result schema, and end-to-end tests for each journey that use a small local model or a recorded model stub, so CI never needs a network model.
- **Never** disable tests, skip CI, commit secrets, add telemetry, or call external services at runtime.

## 8. Out of scope for v1

- C++ beyond what the C tools handle incidentally.
- Commercial tool adapters (the plugin interface must still allow them).
- Binary-only verification beyond assessment-level results.
- Automatic merging of any change.
- Hosted or multi-tenant deployment.
