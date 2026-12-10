# FVA — Formal Verification Agent

Open-source, self-hostable formal verification for Rust and C. An agent
proposes specs, code and repairs; **deterministic provers and gates decide
what is proved**; people approve what becomes binding; everything is
recorded as reproducible evidence.

The LLM is never trusted: a verdict appears only when a pinned prover
produced it and the [open-pdd](https://github.com/taylorelley/open-pdd)
gates passed. Approval defaults to No.

## Parts

| Part | What it is | Where |
| --- | --- | --- |
| Trusted core | open-pdd at a pinned revision: locked specs, the gates (`spec-lock`, `trace`, `escape-hatch`, `contract`, `verify`, `test`, `mutate`), the receipt. Deterministic, no AI, no network. | pinned in `toolchain/versions.env` |
| Tool layer | `fva-mcp`: one MCP server (Rust, official SDK) with a CLI twin, wrapping open-pdd and every prover (Verus, Kani, Frama-C/WP, CBMC) behind one JSON result schema. Read-only by default; writes need an approval token. | `crates/fva-mcp`, `schema/result.schema.json` |
| Harness | `fva`: the thin stateful loop on Pi (pi-ai + pi-agent-core) — specify → prove → triage → repair, with human gates, budgets and change requests. State lives in a git-backed ledger, never only in memory. | `packages/fva` |
| Surfaces | CLI, PR check, evidence export with one-command replay, VS Code extension, local web workbench. | `packages/fva-vscode`, `packages/fva-workbench`, `.github/workflows/` |

## Quickstart

See [docs/quickstart.md](docs/quickstart.md) — from install to your first
proved obligation on each example.

## Design docs

- [Architecture](docs/architecture.md): hybrid design, options considered, base runtime, tools to adopt, open-pdd as the core
- [UX-led design spec](docs/design-spec.md)
- [Build brief](docs/BUILD_BRIEF.md)
- [ADRs](docs/adr/): toolchain pins, open-pdd integration, result schema, nix fallback, tool licences, legacy target
- [Status](docs/status.md): what works, what doesn't, known limitations, open change requests

## Licence

Apache-2.0, matching open-pdd. Every runtime tool is open source and runs
offline; models are reached through any OpenAI-compatible endpoint you
configure (vLLM, Ollama, LiteLLM). Nothing phones home.
