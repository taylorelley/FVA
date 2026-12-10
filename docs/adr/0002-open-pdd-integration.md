# ADR-0002: open-pdd integration — pinned dependency, upstream PRs, no fork

Status: accepted (2026-12-10)

## Context

open-pdd (github.com/taylorelley/open-pdd) is FVA's trusted core: locked
specs, the gates, the receipt. BUILD_BRIEF.md §4 requires: changes go to
open-pdd as pull requests on its own repository; FVA depends on a pinned
open-pdd version; open-pdd is not forked into FVA. Section 7 adds: upstream
changes are separate, focused pull requests with tests; no vendored patched
copies.

## Decision

- FVA consumes open-pdd as a pinned git dependency:
  `open-pdd = { git = "https://github.com/taylorelley/open-pdd", rev = "<full-sha>" }`
  (lands with M3's `fva-mcp`; until then open-pdd runs from its own clone in
  examples/CI).
- All open-pdd changes (Backend trait, generic profile, Kani backend, C
  backend) are implemented in the open-pdd repository as separate PRs, each
  with tests, each merged before FVA pins the resulting rev.
- The trusted core stays deterministic, offline and AI-free; FVA never
  patches it locally.
- `gh` authentication in the build environment is used for branch/PR
  operations only; no secrets are committed.

## Pinned revs

(append-only; newest first)

- `5794117dfa843405d673e514e4e04f1d870615a8` — open-pdd PRs #8-#13: everything above plus the library target
  (#12, for pinned-rev embedding) and the Kani summary label fix (#13).
- superseded: `3dfc81c` (PRs #8-#11).
  `[backend]` config + generic/do-278a profiles (#8), Backend trait with
  Verus moved behind it (#9), Kani backend with the generic ring-buffer
  example proved end to end in CI (#10), C backends (Frama-C/WP + CBMC)
  with the c-ring-buffer example proved in CI (#11).


## Consequences

- FVA can always reproduce a verdict set against an exact trusted-core
  revision; upgrades are deliberate, reviewed commits.
- Upstream PRs keep open-pdd reusable by others and keep the trust story
  honest: the core FVA relies on is the core anyone can audit.
- Cost: every core change needs an upstream round-trip before FVA can use
  it; milestones sequence around this.
