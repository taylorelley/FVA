# ADR-0006: M6 legacy target library — uriparser

Status: accepted (2026-12-10)

## Context

BUILD_BRIEF.md §5 M6 requires the legacy journey to be demonstrated on "a
real open-source C library of about 5k to 20k lines that you choose and
justify in an ADR". The journey runs Frama-C EVA (zero-spec runtime-error
analysis), Daikon candidate invariants, fuzz falsification (AFL++ or
libFuzzer), a review queue and a Trust Map.

## Decision

Target: **uriparser** (https://github.com/uriparser/uriparser), pinned at
the revision cloned and assessed at the time of the M6 run (record the
exact rev in docs/status.md when M6 lands).

Justification:

- **Size**: 10,681 lines in `src/` (.c/.h at the assessed revision) —
  mid-range for the 5k–20k requirement, big enough for a non-trivial
  Trust Map, small enough for a standard-depth assessment.
- **Domain shape**: URI parsing and formatting per RFC 3986 — pure logic
  over bounded, structured inputs. No I/O, no allocation-heavy paths, no
  platform dependence: exactly the shape where abstract interpretation
  (EVA) and invariant inference (Daikon) produce meaningful candidates.
- **Contracts exist in the wild**: the syntax rules are a public standard,
  so review-queue candidates can be checked against an external reference
  instead of being trusted on their own evidence.
- **Fuzzability**: the library is already fuzz-tested upstream (its CI
  includes fuzzing), so AFL++/libFuzzer harnesses are straightforward and
  the falsification step has a known-good starting point.
- **Licence**: offered under Apache-2.0, BSD-3-Clause or LGPL-2.1 by the
  upstream project. M6 analyses its source read-only; the licence does not
  enter FVA's runtime (non-negotiable 4 is about FVA's own dependencies).
- **Buildability**: CMake, portable C, no external dependencies — a clean
  runner can build it without system libraries.

Alternatives considered:

- **cJSON** (~4k lines in src): below the size range.
- **parson**: below the size range; single-file, less structure for a
  Trust Map.
- **miniz**: in range but zlib-derived with bit-level code; EVA/WP handle
  it poorly and the domain is less contract-rich.
- **yyjson**: above the range at ~20k+ and heavily macro-driven.

## Consequences

- M6's `fva assess` demo, timing claims and Trust Map output are all
  stated against this library and revision.
- Daikon candidate invariants and fuzz harnesses written for M6 target
  uriparser's parsing entry points; they are examples, not shipped
  analysis rules.
- If uriparser becomes unbuildable or its licence posture changes, the
  fallback is the next candidate in the list (cJSON is out on size; a new
  ADR would be required).
