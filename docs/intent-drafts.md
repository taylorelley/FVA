# Draft intent files from a legacy assessment

Issue #5. When porting, the requirements are mostly implicit in the
legacy code. `fva assess` already infers candidates (EVA value sets, and
Daikon invariants at standard depth); `--emit-intent` turns them into
draft open-pdd intent files, the starting point for locked specs.

```
fva assess --target <src> --depth standard --driver <driver.c> \
  --entry uriEscapeA --emit-intent port/intent [--diff-run diff/results/diff-run.json]
# after review decisions, regenerate without re-running the analysis:
fva emit-intent --out port/intent [--diff-run diff/results/diff-run.json]
```

One `intent.md` per entry point, in open-pdd's format:

- each candidate is a `### <PREFIX>-NN` requirement labelled
  `Evidence: assumed`, with its kind (precondition, postcondition,
  invariant, observed value set), its source (the EVA log or the Daikon
  run), a stated confidence and its review state;
- differential cases whose `exercises` list names the entry point are
  linked with their outcome and run id (`fva diff`, docs/diff.md);
- the "what the user asked for" section says plainly that nothing was
  asked yet: every item is inferred, never presented as intent;
- requirement IDs are stable across regenerations
  (`.fva/assess/intent-ids.json`).

Review stays with people. `fva review CAND-… --promote` goes through the
approval record (default no) and marks the item ready to become a spec
proposal; it still needs the R1/R2 spec reviews before anything is
locked. `fva review CAND-… --reject --reason "…"` requires a reason; the
item leaves the requirements and is listed under "Rejected candidates"
with that reason.

## What was checked

- Unit tests (`packages/fva/test/intent.test.ts`) cover grouping,
  provenance on every item, diff links, rejection with reasons, stable
  IDs and a format check that mirrors open-pdd's requirement parser.
- A generated draft was run through the real trace gate of open-pdd at
  the pinned rev: it read every requirement and label; the only errors
  were the expected link rules ("labelled assumed but no register entry
  covers it"), which a draft cannot meet before review.
- Not checked here: a draft from a real uriparser Daikon run (the
  Kvasir pipeline runs only in the `legacy-daikon` CI job).
