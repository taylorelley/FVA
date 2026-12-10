#!/usr/bin/env bash
# Install (or locate) every verification tool FVA needs, at the pinned
# versions in toolchain/versions.env. Idempotent: anything already present
# at the right version is skipped. This is the documented fallback for
# environments without Nix (docs/adr/0004-nix-flake.md); on Nix-capable
# machines `nix develop` is the required way to get the tools.
#
# Usage: bash scripts/install-tools.sh
# Ends with FVA_TOOLS_OK on success.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=toolchain/versions.env
source "$repo_root/toolchain/versions.env"

TOOLS_DIR="${FVA_TOOLS:-/opt/fva-tools}"
mkdir -p "$TOOLS_DIR"
log() { printf 'install-tools: %s\n' "$*"; }

export PATH="$HOME/.cargo/bin:$PATH"
export RUSTUP_HOME="${RUSTUP_HOME:-$HOME/.rustup}"
export CARGO_HOME="${CARGO_HOME:-$HOME/.cargo}"

have() { command -v "$1" >/dev/null 2>&1; }

install_rust() {
  if have cargo && have rustup; then
    log "rust: present ($(rustc --version 2>/dev/null || echo unknown))"
  else
    log "rust: installing via rustup"
    curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs |
      sh -s -- -y --default-toolchain stable --profile minimal
  fi
}

install_rust_toolchain() { # $1 = toolchain spec
  if rustup toolchain list 2>/dev/null | grep -q "^$1"; then
    log "rust toolchain $1: present"
  else
    log "rust toolchain $1: installing"
    rustup toolchain install "$1" --profile minimal -q
  fi
}

install_verus() {
  local vhome="$TOOLS_DIR/verus-x86-linux"
  if [ -x "$vhome/verus" ] || have verus; then
    log "verus: present"
  else
    log "verus: downloading $VERUS_RELEASE"
    local zip="$TOOLS_DIR/verus-$VERUS_RELEASE-x86-linux.zip"
    curl -sSL -o "$zip" \
      "https://github.com/verus-lang/verus/releases/download/release/$VERUS_RELEASE/verus-$VERUS_RELEASE-x86-linux.zip"
    if [ -n "$VERUS_SHA256_X86_LINUX" ]; then
      echo "$VERUS_SHA256_X86_LINUX  $zip" | sha256sum -c -
    fi
    mkdir -p "$TOOLS_DIR"
    unzip -qo "$zip" -d "$TOOLS_DIR"
    rm -f "$zip"
  fi
  mkdir -p "$TOOLS_DIR/bin"
  for b in verus cargo-verus rust_verify z3; do
    [ -x "$vhome/$b" ] && ln -sf "$vhome/$b" "$TOOLS_DIR/bin/$b"
  done
  export PATH="$TOOLS_DIR/bin:$PATH"
  install_rust_toolchain "$VERUS_RUST_TOOLCHAIN"
}

install_kani() {
  local khome="$TOOLS_DIR/kani-$KANI_RELEASE"
  if [ -x "$khome/bin/kani-driver" ]; then
    log "kani: present"
  else
    log "kani: downloading $KANI_RELEASE"
    local tgz="$TOOLS_DIR/kani-$KANI_RELEASE.tar.gz"
    curl -sSL -o "$tgz" \
      "https://github.com/model-checking/kani/releases/download/kani-$KANI_RELEASE/kani-$KANI_RELEASE-x86_64-unknown-linux-gnu.tar.gz"
    if [ -n "$KANI_SHA256_X86_LINUX" ]; then
      echo "$KANI_SHA256_X86_LINUX  $tgz" | sha256sum -c -
    fi
    mkdir -p "$TOOLS_DIR"
    tar -xzf "$tgz" -C "$TOOLS_DIR"
    rm -f "$tgz"
  fi
  mkdir -p "$TOOLS_DIR/bin"
  # Only Kani's own drivers go on the shared bin dir. Kani's bundled cbmc
  # and goto-* tools stay inside the Kani tree: they must not shadow the
  # pinned distribution CBMC that the C backend (M2) uses.
  for b in kani-driver kani-compiler kani-cov; do
    [ -x "$khome/bin/$b" ] && ln -sf "$khome/bin/$b" "$TOOLS_DIR/bin/$b"
  done
  export PATH="$TOOLS_DIR/bin:$PATH"
  install_rust_toolchain "$KANI_NIGHTLY"
  if [ "${FVA_TOOLS_QUICK:-0}" = "1" ] && have cargo-kani; then
    log "cargo-kani: present"
    return
  fi
  if [ "${FVA_TOOLS_QUICK:-0}" = "1" ]; then
    log "cargo-kani: skipped in quick mode (kani-driver is on PATH from the tarball)"
    return
  fi
  if ! have cargo-kani; then
    log "cargo-kani: building from source at tag kani-$KANI_RELEASE"
    local src="$TOOLS_DIR/kani-src"
    if [ ! -d "$src/.git" ]; then
      git clone -q --depth 1 --branch "kani-$KANI_RELEASE" \
        https://github.com/model-checking/kani.git "$src"
    fi
    git -C "$src" submodule update --init --depth 1 -q
    (cd "$src" && cargo install --path . --locked -q)
  else
    log "cargo-kani: present"
  fi
}

install_c_tools() {
  local missing=()
  have cbmc || missing+=(cbmc)
  have afl-fuzz || missing+=(afl++)
  have gcc || missing+=(gcc)
  have clang || missing+=(clang)
  if [ ${#missing[@]} -gt 0 ]; then
    log "c tools: apt-get install ${missing[*]}"
    DEBIAN_FRONTEND=noninteractive apt-get update -qq
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "${missing[@]}"
  else
    log "c tools: present (cbmc $(cbmc --version 2>/dev/null | head -1))"
  fi
}

install_frama_c() {
  export OPAMROOT="${OPAMROOT:-$HOME/.opam}" OPAMYES=1
  local fc_bin="$OPAMROOT/frama/bin/frama-c"
  if [ -x "$fc_bin" ] && "$fc_bin" --version >/dev/null 2>&1; then
    log "frama-c: present ($("$fc_bin" --version 2>/dev/null | head -1))"
    return
  fi
  if ! have opam; then
    log "frama-c: installing opam first"
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq opam
  fi
  log "frama-c: opam switch + install (long; first run only)"
  opam init --disable-sandboxing --bare -q || true
  opam switch create frama "$FRAMA_C_OCAML_SWITCH" -y -q ||
    opam switch create frama ocaml-system -y
  OPAMSWITCH=frama opam install -y --confirm-level=unsafe-yes "frama-c.$FRAMA_C_OPAM_VERSION"
}

install_solvers_fast() {
  local missing=()
  have z3 || missing+=(z3)
  have cvc5 || missing+=(cvc5)
  if [ ${#missing[@]} -gt 0 ]; then
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "${missing[@]}" || true
  fi
  log "solvers (quick): z3/cvc5 checked; alt-ergo deferred to full install"
}

install_solvers() {
  local missing=()
  have z3 || missing+=(z3)
  have cvc5 || missing+=(cvc5)
  if [ ${#missing[@]} -gt 0 ]; then
    log "solvers: apt-get install ${missing[*]}"
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "${missing[@]}" ||
      log "solvers: apt install failed; flake/Nix path recommended"
  else
    log "solvers: present (z3 $(z3 --version 2>/dev/null | head -1), cvc5 $(cvc5 --version 2>/dev/null | head -1))"
  fi
  export OPAMROOT="${OPAMROOT:-$HOME/.opam}"
  if [ -x "$OPAMROOT/frama/bin/alt-ergo" ]; then
    log "alt-ergo: present (opam)"
  elif have alt-ergo; then
    log "alt-ergo: present"
  else
    log "alt-ergo: installing via opam (comes with the frama switch ecosystem)"
    OPAMSWITCH=frama opam install -y --confirm-level=unsafe-yes alt-ergo ||
      log "alt-ergo: opam install failed; not fatal for M0-M5 (WP users need it from M2 on)"
  fi
}

# FVA_TOOLS_QUICK=1 skips the two slowest steps (Frama-C via opam, the
# cargo-kani source build) for fast CI smoke jobs; full installs never skip.
if [ "${FVA_TOOLS_QUICK:-0}" = "1" ]; then
  install_rust
  install_verus
  install_kani
  install_c_tools
  install_solvers_fast
else
  install_rust
  install_verus
  install_kani
  install_c_tools
  install_frama_c
  install_solvers
fi

# Report resolved locations.
for t in cargo verus kani-driver frama-c cbmc z3 cvc5 afl-fuzz; do
  p="$(command -v "$t" 2>/dev/null || true)"
  [ -z "$p" ] && p="(not on PATH; see $TOOLS_DIR)"
  printf '  %-12s %s\n' "$t" "$p"
done
[ -x "$TOOLS_DIR/bin/kani-driver" ] &&
  printf '  %-12s %s\n' "kani-driver" "$TOOLS_DIR/bin/kani-driver"
[ -x "$TOOLS_DIR/bin/verus" ] &&
  printf '  %-12s %s\n' "verus" "$TOOLS_DIR/bin/verus"

echo FVA_TOOLS_OK
