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
  stable, Verus's 1.99.1, Kani's nightly-2026-08-21); pinned fetchzip/fetchurl
  derivations for the Verus and Kani release binaries with SHA-256 from
  `toolchain/versions.env`.
- `toolchain/versions.env` is the single source of truth; the flake and
  `scripts/install-tools.sh` both read/mirror it, and CI greps for drift.
- `scripts/install-tools.sh` is the documented fallback installer for
  non-Nix environments (this sandbox, some CI runners): idempotent, pins the
  same versions, prints `FVA_TOOLS_OK`.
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
- Two installers must agree on versions; the drift check keeps them honest.
- A future milestone may add a `replay.sh` that refuses to run outside
  `nix develop` when verdict reproduction is claimed (M7).
