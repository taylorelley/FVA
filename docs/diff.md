# Differential oracle runner (`fva diff`)

Issue #2. Proofs show the new code meets its spec; `fva diff` shows the
spec and the code match what the legacy system actually did. The legacy
binary is the test oracle.

## Layout

A diff directory holds:

| File | What |
| --- | --- |
| `diff.json` | The two targets (`oracle`, `candidate`), the corpus directory, the normalisers file and the per-run timeout. |
| `corpus/*.json` | One case per file: `id`, `requirement`, `source` (test, record, fuzz, scenario), `args`, `stdin`, `exercises` (functions the case covers). |
| `normalisers.json` | Declared rules per channel (`stdout`, `stderr`, `exit_code`). |
| `normalisers.lock` | The approved hash of `normalisers.json`. Written only with an approval token. |
| `results/diff-run.json` | The latest full run: one schema result per case. Not committed. |

A target's `command` is an argv prefix; the case's `args` are appended
and its `stdin` is fed in. `kind` records where it runs (`local`,
`aixemu`, `vm`, `ssh`); the command carries the mechanism, for example
`["aixemu", "run", "./legacy-app"]` or `["ssh", "aix-host", "/opt/app/bin/legacy"]`.

## Normalisers are assumptions

Rules: `regex`, `sort-lines`, `float-digits`, `trim-trailing-whitespace`,
`path-prefix`, `byte-order` (reverse each word of raw output, for
big-endian AIX output) and `ignore`. Every rule must state a `reason`.
Each rule applied appears in every result's `assumptions`.

Text rules (`regex`, `sort-lines`, `float-digits`,
`trim-trailing-whitespace`, `path-prefix`) require valid UTF-8 and fail
the run on invalid bytes rather than collapsing distinct bytes into the
replacement character; declare no text rule (or only `byte-order` /
`ignore`) for binary channels. `float-digits` rounds the decimal text
itself, so digits past f64 precision stay distinct.

`byte-order` converts only the side that uses the noncanonical order
when it names one: `"target": "oracle"` converts the oracle's output
only (the documented AIX case, where the oracle is big-endian and the
candidate little-endian), `"target": "candidate"` conversely, and
absent or `"both"` keeps the symmetric behaviour of reversing both
outputs. For example: `{"kind": "byte-order", "width": 4, "target":
"oracle", "reason": "AIX oracle is big-endian"}`.

Each target stream is collected under a per-stream output budget
(16 MiB); exceeding it, a timeout, or output that cannot be collected
fails that side instead of being compared as if complete. On timeout
the target's whole process group is stopped where the platform
supports it.

The file is reviewed like a spec:

- `fva-mcp diff` refuses to run until the normalisers are locked, and
  refuses again as soon as the file differs from the lock;
- `fva-mcp diff-lock --config <dir> --token <t>` writes the lock; the
  token is for action `lock-normalisers` on that directory and is minted
  bound to the reviewed normalisers digest
  (`fva-mcp issue-token --action lock-normalisers --target <dir>
  --digest-of <normalisers.json>`, or `--digest <sha256>`). `diff-lock`
  recomputes the digest and refuses a token minted for a different one,
  so normalisers edited between review and locking cannot be locked
  unreviewed under an old approval. Legacy directory-only tokens are
  refused for `diff-lock`;
- `fva pr-check` fails while a project's `diff/normalisers.json` is
  unlocked or differs from its lock.

## Results

One result per case, in `schema/result.schema.json`, with a
`differential` block:

| Outcome | Verdict | Meaning |
| --- | --- | --- |
| `equal` | `proved` | Normalised outputs match on this one case. |
| `diverged` | `failed` | The counterexample holds the minimal line diff and the replay command. |
| `oracle-failed` | `unknown` | The oracle did not start, timed out or was killed. Never counted as equal. |

The verdict covers only the narrow obligation "equal on this case". The
requirement-level evidence label is always `tested`, never `proved`.

A full run writes `results/diff-run.json` with a content-derived run id
and prints a citation, `fva-diff:<run-id> sha256:<hash of the record>`,
for a receipt to cite. Citing it from an open-pdd receipt needs
open-pdd#24 (not in this repository). The record also carries binding
fields — `normalisers_sha256`, `config_sha256`, `corpus_sha256`,
`case_ids`, and a per-case `case_sha256` — so an exporter can verify
the record describes the snapshot it is sealing.

## Triage

`fva diff --diff <dir>` runs the tool layer and queues every divergence
and oracle failure in the review queue (`DIV-nnn`, shown in the
workbench with its replay command). A person decides:

- `fva review DIV-001 --port-bug`: fix the new code;
- `fva review DIV-001 --keep-legacy`: the legacy behaviour is the requirement;
- `fva review DIV-001 --fix-legacy --note "..."`: a legacy bug to fix.
  This raises a change request; the corpus and normalisers are never
  edited to make a divergence disappear.

## Evidence bundles

When the project has `diff/results/diff-run.json`, `fva-mcp export`
copies it into the bundle and `replay.sh` re-runs the corpus
(`FVA_MCP_BIN` or `fva-mcp` on PATH) and checks every case reproduces
the same outcome under the same normalisers. The oracle must be
reachable from the replaying machine.

Export first verifies the record binds to the snapshot being sealed —
normaliser digest, config and corpus digests, case ids and per-case
digests. A record from an older snapshot (for example a run made under
previous normalisers, copied after new ones were approved and locked)
fails the export with an instruction to rerun `fva-mcp diff`; it is
never sealed on stale counts. Exporting again into the same directory
is supported: the bundled `project/` tree is replaced fresh from the
source on every export (files deleted from the source cannot linger),
the generated `project/diff/results/diff-run.json` is pruned (configured
inputs under `diff/results/` are preserved), a previous bundle's
`diff/diff-run.json` is removed when the current export has none, and a
removal failure aborts the export instead of sealing a stale tree. The
record is validated against the bundled snapshot it will be sealed
beside, and its summary must recompute from its case outcomes. Replay outputs (`replay-report.json`,
`replay-diff.json`) are never part of the sealed hashes.

`replay.sh` always runs both comparisons — every gate verdict, then
the differential cases — and exits nonzero if either fails; a gate
mismatch never skips the differential check. A case that appears only
in replay (never recorded in the bundle) is a mismatch. If the
differential runner cannot produce a valid report (missing
`FVA_MCP_BIN`, unlocked normalisers), replay reports "differential
replay could not run" and fails; a status-1 exit carrying a valid run
record (diverged or oracle-failed cases) is still compared normally.

## Legacy format-2 bundles (trusted replay only)

Bundles with `format_version` 2 predate the sealed `hashes` map, so
`fva-mcp replay` cannot verify their integrity and refuses before
re-running anything. Format-3 bundles are always verified strictly;
there is no unverified mode for them. For a format-2 bundle from a
source you already trust, the explicit legacy procedure is: copy or
extract the bundle to a scratch directory, run `sh replay.sh` inside
it, and inspect the printed `MISMATCH` lines and exit status yourself.
Nothing about its contents is integrity-checked — only do this for
bundles whose provenance you trust independently, and re-export under
format 3 if you need a verifiable record.

## Example

`examples/diff-port`: a C program as the oracle and a Rust port with one
planted divergence (tabs are not word separators in the port). Six cases,
five equal, `tabs` diverges. `crates/fva-mcp/tests/diff_e2e.rs` runs it
in CI. There the oracle is the C build run locally; under aixemu only the
oracle's command changes.

```
make -C examples/diff-port
export FVA_APPROVAL_SECRET=...   # or .fva/secret from fva init
cd examples/diff-port
fva-mcp diff-lock --config diff --token "$(fva-mcp issue-token --action lock-normalisers --target diff --digest-of diff/normalisers.json)"
fva-mcp diff --config diff
```
