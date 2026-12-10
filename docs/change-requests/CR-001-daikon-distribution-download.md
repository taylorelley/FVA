# CR-001-daikon-distribution-download

Obligation: M6 standard-depth Daikon candidate inference
Raised: 2026-12-10
Status: open

## What

The Daikon 5.9.2 distribution download (96 MB from
plse.cs.washington.edu) repeatedly truncates in the build sandbox
(observed at 9 MB, 24 MB, 27 MB, 43 MB and 53 MB across attempts, each
verified truncated by gzip integrity checks). The Daikon integration for
`fva assess --depth standard` cannot be validated end to end here.

## Why

M6's standard depth infers candidate invariants with Daikon before fuzz
falsification and review. Without a verified distribution, the
integration cannot be tested, and per BUILD_BRIEF.md §3 an untested
integration must not be presented as working.

## What was tried

- Direct download with retries (curl --retry, multiple attempts).
- Resumable downloads (curl -C -).
- The truncation appears host/path-specific: GitHub release downloads
  (Verus, Kani) and the nixpkgs tarball behaved differently (the nixpkgs
  tarball truncated at ~9 MB; GitHub releases completed), so this is not
  a blanket network failure.

## What is suggested

1. Keep the retry loop running; integrate Daikon when an integrity-
   verified distribution lands (scripts/install-tools.sh will re-verify
   the SHA-256 recorded in toolchain/versions.env).
2. On any Nix-capable machine or a runner without the truncation, the
   integration should be validated there first.
3. Until then, `fva assess --depth standard` reports the Daikon step as
   *unknown/blocked* (never as working), and the review queue is fed by
   EVA-observed candidates only — which is what the shipped tests cover.

## Update 2026-12-10 (later the same day): RESOLVED in part

- The download completed intact on a resume loop (96,306,388 bytes,
  sha256 2aa3e03a58ccd6277daa2558cd95d856f5517a1c012e04090f6cb33c683d5673,
  verified) and is now pinned in toolchain/versions.env; install-tools.sh
  (Tier B) installs it with the hash check.
- The Kvasir C/C++ front end was built in the sandbox (`make kvasir`,
  a valgrind build) and the full C pipeline is integrated and e2e-tested:
  compile (Kvasir flags) → kvasir-dtrace → daikon.Daikon → candidates in
  the review queue (packages/fva/src/daikon.ts, test/e2e.daikon.test.ts
  verifies real inferred invariants, e.g. `return == 360` on the demo).
- Remaining gap (renamed scope): CI runners do not build Kvasir (the
  ~25-minute valgrind build); the legacy-daikon job builds it once with
  caching. Library targets without a driver (e.g. uriparser itself) still
  need per-API drivers for Daikon; EVA-observed candidates cover them
  meanwhile, honestly reported.

## Current state

- Quick depth (EVA), standard-depth Daikon candidates (with Kvasir), the
  review queue and fuzz falsification are implemented and tested.
- toolchain/versions.env pins DAIKON_VERSION/URL/SHA256 (verified).
