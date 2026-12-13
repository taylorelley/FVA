# FVA verification toolchain flake.
#
# Pins every prover, solver and analyser FVA uses (BUILD_BRIEF.md
# non-negotiable 6: reproducible). toolchain/versions.env is the single
# source of truth: it is parsed at eval time below, so the flake cannot
# drift from the pins scripts/install-tools.sh sources.
#
# Environments without Nix use scripts/install-tools.sh instead
# (docs/adr/0004-nix-flake.md). Verdict-bearing runs in a Nix-capable
# environment MUST use this flake.
{
  description = "FVA (Formal Verification Agent) toolchain: Verus, Kani, Frama-C, CBMC, ESBMC, LLVM, Z3, cvc5, Alt-Ergo, coverage and mutation tools";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-25.11";
    # rust-overlay provides rust-bin: the exact Rust toolchains Verus
    # (1.99.1) and Kani (nightly-2026-08-21) require, plus the stable one
    # for the FVA workspace. The M0 plan named flake-utils; rust-overlay
    # is what actually pins per-version toolchains (ADR-0004).
    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs = { self, nixpkgs, rust-overlay, ... }:
    let
      # x86_64-linux only for M0: the Verus and Kani release binaries are
      # x86_64. Other systems can be added when a need appears.
      systems = [ "x86_64-linux" ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f system);

      # --- toolchain/versions.env, parsed (single source of truth) ---
      # Plain KEY=VALUE lines; comments and blank lines are dropped.
      # Values are taken verbatim (versions, hex/SRI hashes, toolchain
      # specs). Keys must match ^[A-Za-z_][A-Za-z0-9_]*=.
      # builtins.match anchors the WHOLE string, so the filter pattern
      # needs the =.*$ tail: a line is kept iff it is KEY=VALUE.
      # builtins.split also yields the separator itself as an empty list,
      # so non-string elements are dropped before matching.
      envLines =
        builtins.filter
        (line: builtins.isString line && builtins.match "^([A-Za-z_][A-Za-z0-9_]*)=.*$" line != null)
        (builtins.split "\n" (builtins.readFile ./toolchain/versions.env));
      envPair = line:
        let m = builtins.match "^([A-Za-z_][A-Za-z0-9_]*)=(.*)$" line;
        in
        {
          name = builtins.elemAt m 0;
          value = builtins.elemAt m 1;
        };
      env = builtins.listToAttrs (map envPair envLines);

      verusRelease = env.VERUS_RELEASE;
      verusSha256 = env.VERUS_SHA256_X86_LINUX_SRI;
      framaCVersion = env.FRAMA_C_VERSION;
      framaCSha = env.FRAMA_C_SHA256_SRI;
      verusRustVersion = builtins.elemAt (builtins.match "([0-9]+\\.[0-9]+\\.[0-9]+)-.*" env.VERUS_RUST_TOOLCHAIN) 0;
      kaniRelease = env.KANI_RELEASE;
      kaniSha256 = env.KANI_SHA256_X86_LINUX_SRI;
      kaniNightlyDate = builtins.elemAt (builtins.match "nightly-([0-9]+-[0-9]+-[0-9]+)" env.KANI_NIGHTLY) 0;
    in
    {
      devShells = forAllSystems (system:
        let
          pkgs = import nixpkgs {
            inherit system;
            overlays = [ rust-overlay.overlays.default ];
            # Alt-Ergo is classified unfree in nixpkgs (CECILL-family
            # licence). FVA invokes it as a separate solver process under
            # Frama-C/WP and never links it; the licence analysis and the
            # decision are recorded in docs/adr/0005-tool-licences.md.
            config.allowUnfreePredicate = pkg: (pkgs.lib.getName pkg) == "alt-ergo";
          };
          rustWorkspace = pkgs.rust-bin.stable.${env.RUST_WORKSPACE_VERSION}.default;
          rustForVerus = pkgs.rust-bin.stable.${verusRustVersion}.default;
          rustForKani = pkgs.rust-bin.nightly.${kaniNightlyDate}.default;

          # Verus: pinned GitHub release, self-contained directory
          # (x86_64 only — Verus publishes no other platform binary).
          # The zip unpacks to verus-x86-linux/; its contents become
          # $out/verus and the main binaries are linked into $out/bin.
          verus = pkgs.stdenvNoCC.mkDerivation {
            pname = "verus";
            version = verusRelease;
            src = pkgs.fetchzip {
              url = "https://github.com/verus-lang/verus/releases/download/release/${verusRelease}/verus-${verusRelease}-x86-linux.zip";
              # SRI form; `hash` is fetchurl's documented SRI attribute.
              hash = verusSha256;
            };
            # fetchzip already unpacked the zip; $src is the store dir
            # holding verus-x86-linux/. Reference it directly so nothing
            # depends on unpackPhase semantics.
            dontUnpack = true;
            buildPhase = "true";
            installPhase = ''
              runHook preInstall
              mkdir -p "$out/verus" "$out/bin"
              cp -r "$src/verus-x86-linux/." "$out/verus/"
              for b in verus cargo-verus rust_verify z3; do
                if [ -x "$out/verus/$b" ]; then
                  ln -s "$out/verus/$b" "$out/bin/$b"
                fi
              done
              runHook postInstall
            '';
            meta = with pkgs.lib; {
              description = "Verus verifier (pinned release binary, x86_64-linux)";
              platforms = [ "x86_64-linux" ];
            };
          };

          # Kani distribution: kani-driver and friends. The `cargo kani`
          # wrapper is built from the pinned source tag by
          # scripts/install-tools.sh (the release tarball does not ship
          # it). cbmc/goto-* are NOT linked into $out/bin on purpose: the
          # distribution CBMC is authoritative for M2 and kani-driver
          # finds its bundled copies relative to its own install dir.
          kani = pkgs.stdenvNoCC.mkDerivation {
            pname = "kani";
            version = kaniRelease;
            src = pkgs.fetchurl {
              url = "https://github.com/model-checking/kani/releases/download/kani-${kaniRelease}/kani-${kaniRelease}-x86_64-unknown-linux-gnu.tar.gz";
              hash = kaniSha256;
            };
            sourceRoot = "kani-${kaniRelease}";
            buildPhase = "true";
            installPhase = ''
              runHook preInstall
              mkdir -p "$out/kani" "$out/bin"
              cp -r . "$out/kani/"
              for b in kani-driver kani-compiler kani-cov; do
                if [ -x "$out/kani/bin/$b" ]; then
                  ln -s "$out/kani/bin/$b" "$out/bin/$b"
                fi
              done
              runHook postInstall
            '';
            meta = with pkgs.lib; {
              description = "Kani Rust model checker (pinned release binaries, x86_64-linux)";
              platforms = [ "x86_64-linux" ];
            };
          };

          # Frama-C is not in nixpkgs: build the pinned source tarball
          # (the archive opam publishes) with an opam-based switch. The
          # build resolves OCaml dependencies from opam.ocaml.org, so it
          # is not fully hermetic; versions are pinned by
          # toolchain/versions.env and the tarball hash is checked.
          # Verdict-bearing runs in a Nix environment use this derivation
          # (docs/adr/0004-nix-flake.md).
          frama-c = pkgs.stdenv.mkDerivation {
            pname = "frama-c";
            version = framaCVersion;
            src = pkgs.fetchurl {
              url = "https://www.frama-c.com/download/frama-c-${framaCVersion}-Arsenic.tar.gz";
              hash = framaCSha;
            };
            nativeBuildInputs = [
              pkgs.ocaml
              pkgs.dune_3
              pkgs.opam
              pkgs.gmp
              pkgs.zlib
              pkgs.pkg-config
            ];
            # OPAMROOT lives under the build dir so installPhase (a later
            # phase of the same derivation) can find the installed tools.
            buildPhase = ""
              + "export OPAMROOT=$PWD/opam-root OPAMYES=1 OPAMCLI=2.0\n"
              + "opam init --bare --disable-sandboxing --no-write-config -q\n"
              + "opam switch create frama ocaml-system -y\n"
              + "eval $(opam env --switch=frama)\n"
              + "opam install -y --confirm-level=unsafe-yes frama-c.${framaCVersion}\n";
            installPhase = ""
              + "mkdir -p $out/bin\n"
              + "cp -r $PWD/opam-root/frama/bin/* $out/bin/\n"
              + "test -x $out/bin/frama-c\n";
            meta = with pkgs.lib; {
              description = "Frama-C: analytic framework for C (WP, EVA) (pinned source build)";
              homepage = "https://frama-c.com/";
              license = licenses.lgpl21Only;
              platforms = [ "x86_64-linux" ];
            };
          };

          # Tools the toolkit, coverage and mutation gates use (issue #4).
          # Taken from nixpkgs when the attribute exists; a missing one is
          # reported by the shellHook, never silently replaced. Versions
          # nixpkgs provides are compared with toolchain/versions.env at
          # shell start, so a drift is visible to whoever runs a gate.
          optionalPkg = name: path:
            let v = pkgs.lib.attrByPath path null pkgs;
            in { inherit name; pkg = v; };
          extraCandidates = [
            (optionalPkg "esbmc" [ "esbmc" ])
            (optionalPkg "llvm" [ "llvmPackages_19" "llvm" ])
            (optionalPkg "clang-tools" [ "llvmPackages_19" "clang-tools" ])
            (optionalPkg "cargo-llvm-cov" [ "cargo-llvm-cov" ])
            (optionalPkg "cargo-mutants" [ "cargo-mutants" ])
          ];
          extraTools = map (c: c.pkg) (builtins.filter (c: c.pkg != null) extraCandidates);
          missingTools = map (c: c.name) (builtins.filter (c: c.pkg == null) extraCandidates);
          pinReport = builtins.concatStringsSep "\n" (map
            (c: "  ${c.name}: nixpkgs ${c.pkg.version or "?"}")
            (builtins.filter (c: c.pkg != null) extraCandidates));

          devShell = pkgs.mkShell {
            packages = [
              rustWorkspace
              rustForVerus
              rustForKani
              pkgs.nodejs_20
              frama-c
              pkgs.cbmc
              pkgs.z3
              pkgs.cvc5
              pkgs.alt-ergo
              pkgs.aflplusplus
              pkgs.gcc
              pkgs.clang
              pkgs.git
            ] ++ pkgs.lib.optionals (system == "x86_64-linux") [ verus kani ]
              ++ extraTools;
            shellHook = ''
              export VERUS_HOME="${verus}/verus"
              export KANI_HOME="${kani}/kani"
              echo "FVA toolchain (nix develop): verus ${verusRelease}, kani ${kaniRelease},"
              echo "frama-c/cbmc/z3/cvc5/alt-ergo/afl++ from nixos-25.11."
              echo "Verus wants Rust ${verusRustVersion}; Kani wants nightly ${kaniNightlyDate}."
              echo "rustc/cargo on PATH come from rust-bin (workspace ${env.RUST_WORKSPACE_VERSION})."
              echo "toolkit/coverage tools (pins: esbmc ${env.ESBMC_VERSION}, llvm ${env.LLVM_VERSION}, cargo-llvm-cov ${env.CARGO_LLVM_COV_VERSION}, cargo-mutants ${env.CARGO_MUTANTS_VERSION}):"
              printf '%b\n' "${pinReport}"
              ${pkgs.lib.optionalString (missingTools != [ ]) ''echo "NOT in pinned nixpkgs nixos-25.11 (scripts/install-tools.sh does not install these; install manually or from a newer nixpkgs — nixpkgs attributes: esbmc, llvmPackages_19.llvm, llvmPackages_19.clang-tools, cargo-llvm-cov, cargo-mutants): ${builtins.concatStringsSep ", " missingTools}"''}
            '';
          };
        in
        {
          default = devShell;
        }
      );

      # `nix flake check --no-build` evaluates this without building the
      # (heavy) toolchain; the CI nix-flake job also runs `nix develop -c true`.
      checks = forAllSystems (system: {
        toolchain-env = self.devShells.${system}.default;
      });
    };
}
