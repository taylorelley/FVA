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

The file is reviewed like a spec:

- `fva-mcp diff` refuses to run until the normalisers are locked, and
  refuses again as soon as the file differs from the lock;
- `fva-mcp diff-lock --config <dir> --token <t>` writes the lock; the
  token is for action `lock-normalisers` on that directory;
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
open-pdd#24 (not in this repository).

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
fva-mcp diff-lock --config diff --token "$(fva-mcp issue-token --action lock-normalisers --target diff)"
fva-mcp diff --config diff
```
