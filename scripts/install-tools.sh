#!/usr/bin/env bash
# Install (or locate) every verification tool FVA needs, at the pinned
# versions in toolchain/versions.env. Idempotent: anything already present
# at the right version/location is skipped and nothing is re-downloaded.
#
# This is the documented fallback for environments without Nix
# (docs/adr/0004-nix-flake.md); on Nix-capable machines `nix develop` is
# the required way to get the tools, and verdict-bearing runs MUST use it.
#
# Tiers:
#   Tier A (default): rust, Verus, Kani + their Rust toolchains, CBMC,
#     AFL++, gcc, clang, z3 (from the Verus bundle when available, else
#     apt). Hard failure if a Tier A tool is missing and cannot be
#     installed.
#   Tier B (opt-in, FVA_TOOLS_C=1): the C analysis stack needed from M2 on
#     and the Daikon distribution (hash-verified) for M6 standard depth.
#     — Frama-C and Alt-Ergo via opam, cvc5 via apt. Detected and reported
#     by default; installed only when explicitly requested, because the
#     opam build takes a long time and nothing before M2 needs it.
#   cargo-kani: built from the pinned source tag only with FVA_TOOLS_FULL=1
#     (the release tarball's kani-driver is enough until M1's kani runs).
#   FVA_TOOLS_QUICK=1: skip the cargo-kani build and all Tier B work —
#     used by CI smoke jobs.
#
# Usage: bash scripts/install-tools.sh
# Env:   FVA_TOOLS (install dir, default /opt/fva-tools),
#        FVA_TOOLS_C=1, FVA_TOOLS_FULL=1, FVA_TOOLS_QUICK=1
# Ends with FVA_TOOLS_OK on success.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=toolchain/versions.env
source "$repo_root/toolchain/versions.env"

TOOLS_DIR="${FVA_TOOLS:-/opt/fva-tools}"
mkdir -p "$TOOLS_DIR/bin"
log() { printf 'install-tools: %s\n' "$*"; }
deferred=()

export PATH="$HOME/.cargo/bin:$PATH"
export RUSTUP_HOME="${RUSTUP_HOME:-$HOME/.rustup}"
export CARGO_HOME="${CARGO_HOME:-$HOME/.cargo}"

have() { command -v "$1" >/dev/null 2>&1; }

# apt needs root; GitHub runners and some containers run as a non-root
# user with passwordless sudo.
apt() {
  if [ "$(id -u)" = "0" ]; then
    apt-get "$@"
  else
    sudo apt-get "$@"
  fi
}

link_bin() { # $1 = source binary path, $2 = name under $TOOLS_DIR/bin
  if [ -x "$1" ]; then
    ln -sf "$1" "$TOOLS_DIR/bin/$2"
  fi
}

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
    rustup toolchain install "$1" --profile minimal
  fi
}

# Verus locations searched in order: $TOOLS_DIR, the sandbox's /opt/verus,
# then PATH. VERUS_HOME ends up pointing at the directory holding verus.
# The bundle's z3 is symlinked too: the installer prefers it over the
# older apt z3 (see the Z3 note in toolchain/versions.env).
install_verus() {
  local vhome="" cand
  for cand in "$TOOLS_DIR/verus-x86-linux" /opt/verus/verus-x86-linux; do
    if [ -x "$cand/verus" ]; then
      vhome="$cand"
      break
    fi
  done
  if [ -z "$vhome" ] && have verus; then
    vhome="$(dirname "$(command -v verus)")"
  fi
  if [ -n "$vhome" ]; then
    log "verus: present ($vhome)"
  else
    log "verus: downloading $VERUS_RELEASE"
    local zip="$TOOLS_DIR/verus-$VERUS_RELEASE-x86-linux.zip"
    curl -sSL -o "$zip" \
      "https://github.com/verus-lang/verus/releases/download/release/$VERUS_RELEASE/verus-$VERUS_RELEASE-x86-linux.zip"
    if [ -n "$VERUS_SHA256_X86_LINUX" ]; then
      echo "$VERUS_SHA256_X86_LINUX  $zip" | sha256sum -c -
    fi
    unzip -qo "$zip" -d "$TOOLS_DIR"
    rm -f "$zip"
    vhome="$TOOLS_DIR/verus-x86-linux"
  fi
  VERUS_HOME="$vhome"
  for b in verus cargo-verus rust_verify z3; do
    link_bin "$vhome/$b" "$b"
  done
  export PATH="$TOOLS_DIR/bin:$PATH"
  install_rust_toolchain "$VERUS_RUST_TOOLCHAIN"
}

# Kani locations searched in order: $TOOLS_DIR, the sandbox's /opt/kani,
# then PATH. Only kani's own tools are symlinked into $TOOLS_DIR/bin —
# cbmc/goto-* are deliberately NOT shadowed there, because M2 uses the
# distribution CBMC (CBMC_VERSION pin) and kani-driver finds its bundled
# copies relative to its own install directory.
install_kani() {
  local khome="" cand
  for cand in "$TOOLS_DIR/kani-$KANI_RELEASE" "/opt/kani/kani-$KANI_RELEASE"; do
    if [ -x "$cand/bin/kani-driver" ]; then
      khome="$cand"
      break
    fi
  done
  if [ -z "$khome" ] && have kani-driver; then
    khome="$(dirname "$(dirname "$(command -v kani-driver)")")"
  fi
  if [ -n "$khome" ]; then
    log "kani: present ($khome)"
  else
    log "kani: downloading $KANI_RELEASE"
    local tgz="$TOOLS_DIR/kani-$KANI_RELEASE.tar.gz"
    curl -sSL -o "$tgz" \
      "https://github.com/model-checking/kani/releases/download/kani-$KANI_RELEASE/kani-$KANI_RELEASE-x86_64-unknown-linux-gnu.tar.gz"
    if [ -n "$KANI_SHA256_X86_LINUX" ]; then
      echo "$KANI_SHA256_X86_LINUX  $tgz" | sha256sum -c -
    fi
    tar -xzf "$tgz" -C "$TOOLS_DIR"
    rm -f "$tgz"
    khome="$TOOLS_DIR/kani-$KANI_RELEASE"
  fi
  KANI_HOME="$khome"
  for b in kani-driver kani-compiler kani-cov; do
    link_bin "$khome/bin/$b" "$b"
  done
  export PATH="$TOOLS_DIR/bin:$PATH"
  install_rust_toolchain "$KANI_NIGHTLY"
  if have cargo-kani; then
    log "cargo-kani: present"
  elif [ "${FVA_TOOLS_FULL:-0}" = "1" ]; then
    log "cargo-kani: building from source at tag kani-$KANI_RELEASE"
    local src="$TOOLS_DIR/kani-src"
    if [ ! -d "$src/.git" ]; then
      git clone -q --depth 1 --branch "kani-$KANI_RELEASE" \
        https://github.com/model-checking/kani.git "$src"
    fi
    git -C "$src" submodule update --init --depth 1 -q
    (cd "$src" && cargo install --path . --locked -q)
  else
    log "cargo-kani: deferred (kani-driver from the release tarball is enough until M1's kani runs; FVA_TOOLS_FULL=1 builds the cargo wrapper)"
  fi
}

install_c_tools() {
  local missing=()
  have cbmc || missing+=(cbmc)
  have afl-fuzz || missing+=(afl++)
  have gcc || missing+=(gcc)
  have clang || missing+=(clang)
  if [ "${#missing[@]}" -gt 0 ]; then
    log "c tools: apt-get install ${missing[*]}"
    DEBIAN_FRONTEND=noninteractive apt update -qq
    DEBIAN_FRONTEND=noninteractive apt install -y -qq "${missing[@]}"
  else
    log "c tools: present (cbmc $(cbmc --version 2>/dev/null | head -1))"
  fi
  # The distribution's CBMC/AFL++ version depends on the platform; the
  # pins in versions.env were validated on Debian trixie. Report the
  # actual version honestly; verdict-bearing runs use the flake's pins.
  if have cbmc && [ -n "$CBMC_VERSION" ]; then
    local actual
    actual="$(cbmc --version 2>/dev/null | head -1 | grep -oE '[0-9]+\.[0-9]+(\.[0-9]+)?' | head -1)"
    if [ "$actual" != "$CBMC_VERSION" ]; then
      log "cbmc: platform provides ${actual:-unknown}, pin was validated at $CBMC_VERSION (Debian trixie); the flake pins the toolchain for verdict-bearing runs"
    fi
  fi
  if have afl-fuzz && [ -n "$AFL_VERSION" ]; then
    local afl_actual
    afl_actual="$(afl-fuzz --version 2>/dev/null | head -1 | grep -oE '[0-9]+\.[0-9]+[a-z]?' | head -1)"
    if [ "$afl_actual" != "$AFL_VERSION" ]; then
      log "afl++: platform provides ${afl_actual:-unknown}, pin was validated at $AFL_VERSION"
    fi
  fi
}

# z3 fallback: only reached when no Verus bundle was found (install_verus
# symlinks the bundled z3 onto PATH otherwise).
install_z3_fallback() {
  if have z3; then
    log "z3: present ($(z3 --version --version 2>/dev/null | head -1))"
  else
    log "z3: apt-get install (no Verus bundle found)"
    DEBIAN_FRONTEND=noninteractive apt install -y -qq z3 ||
      log "z3: apt install failed; use the flake (nix develop) instead"
  fi
}

# Tier B: Frama-C + Alt-Ergo via opam, cvc5 via apt. Opt-in (FVA_TOOLS_C=1):
# the opam build is long and nothing before M2 needs these.
install_c_stack() {
  export OPAMROOT="${OPAMROOT:-$HOME/.opam}" OPAMYES=1
  if have cvc5; then
    log "cvc5: present ($(cvc5 --version 2>/dev/null | head -1))"
  else
    log "cvc5: apt-get install (needed from M2)"
    DEBIAN_FRONTEND=noninteractive apt install -y -qq cvc5 ||
      log "cvc5: apt install failed; use the flake (nix develop) instead"
  fi
  local fc_bin="$OPAMROOT/frama/bin/frama-c"
  if [ -x "$fc_bin" ] && "$fc_bin" --version >/dev/null 2>&1; then
    log "frama-c: present ($("$fc_bin" --version 2>/dev/null | head -1))"
    return
  fi
  if pgrep -x opam >/dev/null 2>&1; then
    log "frama-c: another opam process is running (environment provisioning); skipping — re-run later"
    deferred+=("frama-c (opam busy)")
    return
  fi
  if ! have opam; then
    log "frama-c: installing opam first"
    DEBIAN_FRONTEND=noninteractive apt install -y -qq opam
  fi
  if ! opam switch list --short 2>/dev/null | grep -qx frama; then
    opam init --disable-sandboxing --bare -q || true
    opam switch create frama "$FRAMA_C_OCAML_SWITCH" -y -q ||
      opam switch create frama ocaml-system -y
  fi
  OPAMSWITCH=frama timeout 1800 opam install -y --confirm-level=unsafe-yes "frama-c.$FRAMA_C_VERSION" || {
    log "frama-c: opam install failed or timed out; needed from M2 — use the flake or retry"
    deferred+=("frama-c (opam install failed)")
  }
  OPAMSWITCH=frama timeout 900 opam install -y --confirm-level=unsafe-yes "alt-ergo-free.$ALTERGO_VERSION" ||
    log "alt-ergo: opam install failed; needed from M2 (WP) — use the flake"
}

# Daikon (M6 standard-depth candidate inference): the pinned distribution
# from toolchain/versions.env, hash-verified. The C/C++ front end (Kvasir)
# is built separately by the distribution's own `make kvasir` (a valgrind
# build); without it Daikon runs on front-end traces only — recorded in
# docs/change-requests/CR-001.
install_daikon() {
  local dhome="$TOOLS_DIR/daikon"
  if [ -f "$dhome/daikon.jar" ] && have java; then
    log "daikon: present ($dhome)"
    return
  fi
  log "daikon: downloading $DAIKON_VERSION"
  local tgz="$TOOLS_DIR/daikon-$DAIKON_VERSION.tar.gz"
  curl -sSL --retry 3 -o "$tgz" "$DAIKON_URL" || {
    log "daikon: download failed (the distribution has truncated in some networks); retry or use a mirror"
    deferred+=("daikon (download)")
    return
  }
  if [ -n "$DAIKON_SHA256" ]; then
    echo "$DAIKON_SHA256  $tgz" | sha256sum -c - || {
      log "daikon: SHA-256 mismatch — refusing to use it"
      rm -f "$tgz"
      deferred+=("daikon (hash)")
      return
    }
  fi
  if ! have java; then
    log "daikon: installing a headless JRE (needed to run daikon.jar)"
    DEBIAN_FRONTEND=noninteractive apt install -y -qq default-jre-headless ||
      log "daikon: JRE install failed"
  fi
  rm -rf "$dhome"
  mkdir -p "$dhome"
  tar -xzf "$tgz" -C "$dhome" --strip-components=1
  rm -f "$tgz"
  log "daikon: installed at $dhome (C front end Kvasir: run 'make -C $dhome kvasir' separately)"
}

# Tier B status report (default mode): detect and report, install nothing.
report_c_stack() {
  export OPAMROOT="${OPAMROOT:-$HOME/.opam}"
  local fc_bin="$OPAMROOT/frama/bin/frama-c"
  if [ -x "$fc_bin" ]; then
    log "frama-c: present ($fc_bin)"
  else
    log "frama-c: not installed (needed from M2; FVA_TOOLS_C=1 installs it, or use nix develop)"
    deferred+=("frama-c")
  fi
  if [ -x "$OPAMROOT/frama/bin/alt-ergo" ] || have alt-ergo; then
    log "alt-ergo: present"
  else
    log "alt-ergo: not installed (needed from M2; comes with Frama-C's opam switch, or use nix develop)"
    deferred+=("alt-ergo")
  fi
  if have cvc5; then
    log "cvc5: present"
  else
    log "cvc5: not installed (needed from M2; FVA_TOOLS_C=1 installs it, or use nix develop)"
    deferred+=("cvc5")
  fi
}

QUICK="${FVA_TOOLS_QUICK:-0}"
install_rust
install_verus
install_kani
install_c_tools
install_z3_fallback
if [ "$QUICK" = "1" ]; then
  log "quick mode: Tier B (frama-c/alt-ergo/cvc5) and the cargo-kani build skipped"
elif [ "${FVA_TOOLS_C:-0}" = "1" ]; then
  install_c_stack
  install_daikon
else
  report_c_stack
fi

# Report resolved locations.
log "resolved tools:"
for t in cargo rustc verus cargo-verus kani-driver cbmc z3 afl-fuzz gcc clang; do
  p="$(command -v "$t" 2>/dev/null || true)"
  [ -z "$p" ] && p="(not on PATH)"
  printf '  %-14s %s\n' "$t" "$p"
done
for t in frama-c alt-ergo cvc5 cargo-kani; do
  p="$(command -v "$t" 2>/dev/null || true)"
  [ -z "$p" ] && p="(deferred / not installed)"
  printf '  %-14s %s\n' "$t" "$p"
done
if [ "${#deferred[@]}" -gt 0 ]; then
  log "deferred: ${deferred[*]} (needed from M2/M6; not required for M0-M1)"
fi

echo FVA_TOOLS_OK
