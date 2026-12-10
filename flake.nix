# FVA verification toolchain flake.
#
# Pins every prover, solver and analyser FVA uses (BUILD_BRIEF.md
# non-negotiable 6: reproducible). toolchain/versions.env is the single
# source of truth; the pins below MUST match it (the CI nix-flake job
# greps both files to catch drift).
#
# Environments without Nix use scripts/install-tools.sh instead, which
# installs the same pinned versions (docs/adr/0004-nix-flake.md).
{
  description = "FVA (Formal Verification Agent) toolchain: Verus, Kani, Frama-C, CBMC, Z3, cvc5, Alt-Ergo";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-25.11";
    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs = { nixpkgs, rust-overlay, ... }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f system);
      # Pins — keep in sync with toolchain/versions.env.
      verusRelease = "0.2026.11.02.8bf68ee";
      verusSha256 = "f3a0119292df8855e4435da8130bee1873b0e6a60c306accf81a08ea687bba3c";
      verusToolchain = "1.99.1";
      kaniRelease = "0.68.0";
      kaniSha256 = "32e2b484d73ede0bbf64a2cf0879c4259422497d8aec4ee67d448de9ae7843d3";
      kaniNightly = "nightly-2026-08-21";
      rustWorkspaceVersion = "1.100.1";
    in
    {
      devShells = forAllSystems (system:
        let
          pkgs = import nixpkgs {
            inherit system;
            overlays = [ rust-overlay.overlays.default ];
          };
          rustForVerus = pkgs.rust-bin.stable.${verusToolchain}.default;
          rustForKani = pkgs.rust-bin.nightly.${kaniNightly#nightly-}.default;
          rustWorkspace = pkgs.rust-bin.stable.${rustWorkspaceVersion}.default;
          # Verus: pinned GitHub release, self-contained directory (x86_64
          # only — Verus publishes no other platform binary).
          verus = pkgs.stdenvNoCC.mkDerivation {
            pname = "verus";
            version = verusRelease;
            src = pkgs.fetchzip {
              url = "https://github.com/verus-lang/verus/releases/download/release/${verusRelease}/verus-${verusRelease}-x86-linux.zip";
              sha256 = verusSha256;
            };
            dontUnpack = false;
            buildPhase = "true";
            installPhase = ''
              runHook preInstall
              mkdir -p "$out"
              cp -r . "$out/verus"
              mkdir -p "$out/bin"
              for b in verus cargo-verus rust_verify; do
                [ -x "$out/verus/$b" ] && ln -s "$out/verus/$b" "$out/bin/$b"
              done
              runHook postInstall
            '';
          };
          # Kani distribution: kani-driver and the goto/cbmc tools. The
          # `cargo kani` wrapper is built from the pinned source tag by
          # scripts/install-tools.sh (the release tarball does not ship it).
          kani = pkgs.stdenvNoCC.mkDerivation {
            pname = "kani";
            version = kaniRelease;
            src = pkgs.fetchurl {
              url = "https://github.com/model-checking/kani/releases/download/kani-${kaniRelease}/kani-${kaniRelease}-x86_64-unknown-linux-gnu.tar.gz";
              sha256 = kaniSha256;
            };
            sourceRoot = "kani-${kaniRelease}";
            buildPhase = "true";
            installPhase = ''
              runHook preInstall
              mkdir -p "$out"
              cp -r . "$out/kani"
              mkdir -p "$out/bin"
              for b in kani-driver kani-compiler kani-cov cbmc goto-cc goto-analyzer goto-instrument; do
                [ -x "$out/kani/bin/$b" ] && ln -s "$out/kani/bin/$b" "$out/bin/$b"
              done
              runHook postInstall
            '';
          };
        in
        {
          default = pkgs.mkShell {
            packages = [
              rustWorkspace
              rustForVerus
              rustForKani
              pkgs.nodejs_20
              verus
              kani
              pkgs.frama-c
              pkgs.cbmc
              pkgs.z3
              pkgs.cvc5
              pkgs.alt-ergo
              pkgs.aflplusplus
              pkgs.gcc
              pkgs.clang
              pkgs.git
            ];
            shellHook = ''
              export VERUS_HOME="${verus}/verus"
              export KANI_HOME="${kani}/kani"
              # Verus requires its pinned toolchain; Kani requires its nightly.
              export RUSTUP_TOOLCHAIN=""
            '';
          };
        });
    };
}
