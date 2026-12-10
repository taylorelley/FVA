# ADR-0004: Nix flake pins the toolchain; install-tools.sh is the fallback

Status: accepted (2026-12-10)

## Context

Non-negotiable 6: "Prover and solver versions are pinned with Nix. Any
verdict can be reproduced from a clean checkout with one command." M0
requires a Nix flake pinning Verus, Kani, Frama-C, CBMC, Z3, cvc5 and
Alt-Ergo, and `nix develop` giving every tool. The build sandbox for this
project has no Nix daemon and cannot install one within its disk budget, so
the flake cannot be executed here; it can only be authored and validated
structurally.

## Decision

- `flake.nix` pins every tool: nixpkgs (nixos-25.11) for Frama-C, CBMC, Z3,
  cvc5, Alt-Ergo, AFL++; rust-overlay for the Rust toolchains (workspace
  1.100.1, Verus's 1.99.1, Kani's nightly-2026-08-21); pinned
  fetchzip/fetchurl derivations for the Verus and Kani release binaries
  (x86_64-linux; the release binaries are x86_64-only). The M0 plan named
  flake-utils; rust-overlay is used instead because rust-bin is what
  actually pins per-version Rust toolchains.
- `toolchain/versions.env` is the single source of truth and the flake
  PARSES it at eval time (plain KEY=VALUE, comments dropped), so flake and
  installer cannot drift; no grep-style drift check is needed. Hashes are
  stored twice: hex for `sha256sum -c` in the installer, SRI (`sha256-…`,
  base64) for Nix hash attributes — Nix accepts base32 or SRI, not hex.
- No `flake.lock` is committed yet: this sandbox has no nix binary, so no
  lock file can be generated here. CI evaluates the flake with inputs
  resolved from the pinned branch above. The first machine with nix should
  run `nix flake lock` and commit the result (follow-up, not M0).
- `scripts/install-tools.sh` is the documented fallback installer for
  non-Nix environments (this sandbox, some CI runners): idempotent, pins the
  same versions, prints `FVA_TOOLS_OK`. It is tiered: Tier A (rust, Verus,
  Kani + toolchains, CBMC, AFL++, gcc, clang, z3) is installed or located
  by default; Tier B (Frama-C, Alt-Ergo via opam; cvc5 via apt — needed
  from M2) is detected and reported by default and installed only with
  `FVA_TOOLS_C=1`, because the opam build is long and nothing before M2
  needs it; the `cargo-kani` source build happens only with
  `FVA_TOOLS_FULL=1`; `FVA_TOOLS_QUICK=1` skips Tier B and cargo-kani for
  CI smoke jobs. Pre-installed tools (e.g. under /opt in this sandbox) are
  located and linked, never re-downloaded.
- CI runs a `nix-flake` job on a runner that has Nix: `nix flake check
  --no-build` (evaluation) plus `nix develop -c true`. Verdict-bearing runs
  in any Nix-capable environment MUST use `nix develop`; the fallback
  installer is for development convenience only and is labelled as such in
  docs/quickstart.md.
- Reproducibility of verdicts additionally rests on: locked file hashes
  (open-pdd spec-lock), the receipt, and the replay command from M7.

## Consequences

- The flake is a shipped, CI-checked artifact even though this sandbox cannot
  execute it; that limitation is recorded here rather than hidden.
- Two installers must agree on versions; because the flake parses
  versions.env directly, drift between them is impossible by construction.
- A future milestone may add a `replay.sh` that refuses to run outside
  `nix develop` when verdict reproduction is claimed (M7).
