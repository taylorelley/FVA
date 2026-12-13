# FVA quickstart

From install to your first proved obligation, on each example.

FVA verifies Rust and C software with deterministic provers behind the
open-pdd gates. The model is never trusted: a verdict appears only when a
pinned prover produced it and the open-pdd gates passed.

## 1. Install the toolchain

**With Nix (recommended — pinned, reproducible):**

```sh
nix develop          # every tool at the pinned versions (flake.nix)
```

**Without Nix** (documented fallback, ADR-0004):

```sh
bash scripts/install-tools.sh    # ends with FVA_TOOLS_OK
export PATH="${FVA_TOOLS:-/opt/fva-tools}/bin:$HOME/.cargo/bin:$PATH"
```

The pinned versions live in `toolchain/versions.env` (Verus, Kani,
Frama-C, CBMC, Z3, cvc5, Alt-Ergo, AFL++, the open-pdd revision).

## 2. Install the tools

```sh
# The trusted core at the pinned revision:
. ./toolchain/versions.env
git clone https://github.com/taylorelley/open-pdd /tmp/open-pdd
git -C /tmp/open-pdd checkout "$OPEN_PDD_REV"
cargo install --locked --path /tmp/open-pdd/crates/open-pdd

# The tool layer (MCP server + CLI twin) and the harness:
cargo build --release -p fva-mcp
npm ci && npm run build --workspaces --if-present
```

## 3. First proved obligation — the Rust example

`examples/rust-generic` is a fixed-capacity ring buffer (neutral domain)
proved with Kani. Three requirements, four proof harnesses, four planted
mutants:

```sh
export OPEN_PDD_BIN="$(command -v open-pdd)"
open-pdd --config examples/rust-generic check --all
```

Expected (abridged):

```
  PASS  spec-lock     5 of 5 locked files match pdd.lock
  PASS  trace         3 requirements: 3 proved, 0 tested, 0 assumed
  PASS  escape-hatch  0 escape hatches, ...
  PASS  contract      4 public core functions bound to 4 locked spec functions
  PASS  verify        verification successful (N checks) (ring-buffer-kani)
  PASS  test          3 passed, 0 failed
  PASS  mutate        4 of 4 mutants caught by the specification
Result: PASS (7 gates)
```

"Proved" here means: Kani (pinned version) accepted every proof AND every
gate passed. If any gate fails, nothing is proved.

## 4. First proved obligation — the C example

The C example lives in open-pdd at the pinned revision (`c-ring-buffer`):
Frama-C/WP proves the ACSL contracts; CBMC is the second checker.

```sh
open-pdd --config /tmp/open-pdd/examples/c-ring-buffer check --all
```

Expected: `Result: PASS (7 gates)` — verify (WP + CBMC), test (24
requirements-based tests) and mutate (4/4 mutants caught).

## 5. The harness

```sh
# The harness CLI is a workspace bin; from a source checkout run it via
# node (or `npm link` in packages/fva to get `fva` on PATH):
node packages/fva/dist/cli.js init                                   # .fva/config.json + secret
node packages/fva/dist/cli.js prove --config examples/rust-generic   # gates + triage + repair loop
node packages/fva/dist/cli.js status                                 # ledger state, budgets
node packages/fva/dist/cli.js approvals                              # pending human decisions
```

The model endpoint is any OpenAI-compatible server (vLLM, Ollama,
LiteLLM) set in `.fva/config.json`. Tests and air-gapped demos run on
recorded model stubs (`--model-stub`); CI never needs a network model.
Approval defaults to No: nothing lands — spec, assumption, repair or
evidence export — without an explicit decision.

## 6. Surfaces

- **MCP**: `fva-mcp serve` (stdio). Tools: `fva_check`, `fva_prove`
  (read-only); `fva_lock`, `fva_apply_repair`, `fva_export_evidence`
  (approval token required).
- **Workbench**: `node packages/fva-workbench/dist/server.js --root <project> --port 8484`
  → Trust Map, obligation board, review queue, assumption register
  (keyboard-first; status is icon + text, never colour alone).
- **VS Code**: open `packages/fva-vscode` and Run Extension; gutter
  marks, hover (status, prover, assumptions) and "Why did this fail?"
  triage.
- **PR check**: `fva pr-check --config <dir> --base-dir <dir>` prints the
  one-line summary; any regression fails the build (not configurable).

## 7. Reproduce any verdict

```sh
# Export an evidence bundle (needs an approval token):
TOKEN=$(fva-mcp issue-token --action export --target <bundle-dir>)
fva-mcp export --config examples/rust-generic --token "$TOKEN" --out <bundle-dir>

# A reviewer reproduces every verdict with one command:
fva-mcp replay <bundle-dir>
# -> replay: all N verdicts reproduced
```

The bundle carries the project as verified, the receipt with results, and
`replay.sh` + `compare.py`. Reproduction requires the pinned toolchain
(`nix develop`, or `scripts/install-tools.sh` at the same pins) and the
pinned open-pdd revision.

## 8. Plan a legacy port (`fva plan-port`)

`fva plan-port` turns the call graph from
[safety-analysis-toolkit](https://github.com/taylorelley/safety-analysis-toolkit)
into a superswarm run plan: one epic per module, leaves first, each with
a C ABI contract and the open-pdd task flow (intent draft, spec lock,
translation, differential tests with `fva diff --diff port/<slug>/diff`,
90% coverage, proofs).

```sh
# 1. In the legacy project, with the toolkit installed: index the build.
safety trace --format json        # writes .safety/runs/<RUN>/trace.json

# 2. Plan the port (group by translation unit, directory or a map file):
node packages/fva/dist/cli.js plan-port \
  --graph .safety/runs/<RUN>/trace.json --group tu \
  --out docs/superagent/plans/port.md

# 3. A person resolves the gaps it lists, then regenerates:
node packages/fva/dist/cli.js plan-port --graph <trace.json> --group tu \
  --resolve port-decisions.json --out docs/superagent/plans/port.md
```

Input: the toolkit's `trace.json` (`{ manifest, variant_graphs, symbols }`).
Each symbol carries its USR, name, location, direct callee USRs (`calls`)
and a count of call sites the toolkit could not resolve
(`unresolved_calls`). The graph is per build; pass `--build <name>` when it
holds more than one. Paths are taken relative to the common directory of
the build's symbols (override with `--source-root`).

Grouping: `--group tu` (default) makes one module per source file,
`--group dir` one per directory, and `--group map --map <file>` reads
`{"version": 1, "modules": [{"name", "files": [globs], "functions": [names]}]}`.
A function the map leaves out, or puts in two modules, is an error.

Nothing is resolved for you. These become **gaps**, each its own epic that
the affected module epics depend on:

- a **cycle** between modules (found with Tarjan's SCC algorithm);
- an **indirect** call: a function the toolkit reports with unresolved
  (indirect, virtual or lambda) call sites;
- an **unknown** edge: a call to a function declared in the sources but
  defined nowhere in this build.

Calls to functions the toolkit never saw declared (it skips system
headers, so the C library) are listed per epic as C imports, not gaps.

The resolve file records one decision per gap id, each with a rationale:

```json
{"version": 1, "decisions": [
  {"gap": "cycle:src/UriCommon,src/UriNormalize", "action": "merge", "name": "src/UriCore", "rationale": "..."},
  {"gap": "indirect:c:@F@uriEmulateCalloc", "targets": [], "rationale": "..."},
  {"gap": "unknown:c:@F@uriParseIpFourAddressA", "external": true, "rationale": "..."}
]}
```

A cycle can also be broken (`"action": "break", "drop": [{"from", "to"}]`:
the caller keeps calling the C side through the ABI). A decision for a gap
that is not in the graph is an error, never ignored.

The contracts name each exported function, where it is declared and the
shape of its Rust `extern "C"` signature. The trace graph records no
types, so prototypes are not invented: `fva shim` (taylorelley/FVA#7)
generates the header and Rust signatures from the declarations.

To check a plan with superswarm's own parser (the one its broker runs at
`superswarm start`; superswarm has no `--dry-run` flag at the revision
checked):

```sh
node scripts/validate-run-plan.mjs <superswarm-checkout> docs/superagent/plans/port.md
```

## 9. Strangler glue: move one C module to Rust

`fva shim` generates a Rust crate that exports one C module's original
symbols behind its original header, so the module can be switched
between the legacy C objects and Rust at link time while everything else
(including the tests) stays as it is. `examples/strangler-c` is a small
library with two modules; its tokenizer has a generated shim and a
hand-written `safe.rs`.

```sh
node packages/fva/dist/cli.js shim --header examples/strangler-c/include/tokenizer.h \
  --module tokenizer --out examples/strangler-c/tokenizer-shim --free tok_free
make -C examples/strangler-c test                        # legacy C tokenizer
make -C examples/strangler-c test IMPL_TOKENIZER=rust    # Rust tokenizer, same output
# Fails if the generated files drifted from the header:
node packages/fva/dist/cli.js shim --header examples/strangler-c/include/tokenizer.h \
  --module tokenizer --out examples/strangler-c/tokenizer-shim --free tok_free --check
```

What it writes in `--out`:

- `src/lib.rs`: one `#[no_mangle] extern "C"` function per prototype.
  It checks every argument (null, ptr/len mismatch, length beyond
  `isize::MAX` bytes, alignment) before any dereference, returns
  `-EINVAL` on a failed check, and maps the safe API's `Errno` into a
  documented set of negated Linux errno values. All `unsafe` is here,
  each block tagged `// fva-unsafe: <module>.<function>.<parameter>`.
  `#[cfg(kani)]` harnesses check the shim itself.
- `src/safe.rs`: the safe API, generated once as `todo!()` stubs and
  never overwritten. This is the part you (or an agent) implement and
  the provers check; `unsafe` is forbidden in it.
- `trusted.md`: every unsafe block's id, location, justification, the
  caller contract it assumes, and the Kani harnesses covering its checks.
- `fva-shim.mk` (`IMPL_<MODULE> ?= c`, or `rust`) and `fva-shim.cmake`
  (`option(FVA_<MODULE>_RUST ...)`): the link-time switch.
- `cbindgen.toml`, for users who have cbindgen; FVA does not run it.

`--check` regenerates in memory and fails when `Cargo.toml`, `lib.rs`,
`trusted.md`, `cbindgen.toml` or either fragment differs from what the
header produces, or when `safe.rs` is missing. This keeps header and
shim in step without cbindgen.

The header subset is deliberately small, and anything outside it is
rejected with an error naming the declaration:

- integer types (including `size_t` and the `stdint.h` types);
  `const char *` (a NUL-terminated string); `[const] T *p, size_t n`
  (a buffer); a lone `T *` (an out-parameter, written only on success);
  a lone `const T *` (one input value); opaque struct pointers;
- `int` returns are a status, 0 or a negated errno (`--value <fn>` marks
  an `int` that is a plain value); other integer returns and `void` need
  scalar parameters only; `struct T *` returns are constructors (NULL on
  error); `--free <fn>` names a destructor (`NULL` is a no-op).

The legacy module has to follow the same conventions (negated errno
values, out-parameters untouched on error) for both builds to behave
the same; the example's C tests check that. What Kani proves is limited
to the shim's checks: that a non-null pointer from C is valid is a
caller contract, recorded as assumed in `trusted.md`.

## What a verdict does NOT mean

- A legacy assessment (`fva assess`) reports **absence of runtime errors
  within its coverage** — never functional correctness. Every row states
  its level.
- Timeouts and undecided goals are recorded as unknown/unverified, never
  as proved.
- Model output is always a proposal ("Proposed by agent") until a person
  accepts it and a prover confirms it.
