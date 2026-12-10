# FVA toolchain image: the full pinned verification stack plus the FVA
# binaries, built from the same pins as the flake and the installer
# (BUILD_BRIEF.md §4: "One Nix flake for the full toolchain, plus an OCI
# image built from it"; docs/adr/0004-nix-flake.md).
#
# Build:   docker build -t fva:latest .
# Tier B (the C stack: Frama-C via opam) is opt-in because it is slow:
#        docker build --build-arg FVA_TOOLS_C=1 -t fva:c .
FROM ubuntu:24.04

ARG DEBIAN_FRONTEND=noninteractive
ARG FVA_TOOLS_C=0

RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates curl git unzip xz-utils python3 \
      build-essential pkg-config \
    && rm -rf /var/lib/apt/lists/*

# Node.js 20 (the harness floor), from the official tarball (the
# NodeSource apt repo proved flaky in image builds).
RUN curl -fsSL https://nodejs.org/dist/v20.19.2/node-v20.19.2-linux-x64.tar.xz \
      | tar -xJ -C /usr/local --strip-components=1 \
    && node --version && npm --version

# Rust (stable) for the workspace and the pinned open-pdd.
ENV RUSTUP_HOME=/opt/rustup CARGO_HOME=/opt/cargo
RUN curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs \
      | sh -s -- -y --default-toolchain stable --profile minimal
ENV PATH="/opt/cargo/bin:${PATH}"

WORKDIR /src
COPY . /src

# The pinned verification tools (Tier A; Tier B with the build arg).
RUN FVA_TOOLS_C=${FVA_TOOLS_C} bash scripts/install-tools.sh

# The tool layer + the harness + the pinned trusted core.
RUN cargo build --release -p fva-mcp \
    && . ./toolchain/versions.env \
    && git clone -q https://github.com/taylorelley/open-pdd /tmp/open-pdd \
    && git -C /tmp/open-pdd checkout -q "$OPEN_PDD_REV" \
    && cargo install -q --locked --path /tmp/open-pdd/crates/open-pdd \
    && npm ci --no-audit --no-fund \
    && npm run build --workspaces --if-present

ENV PATH="/opt/fva-tools/bin:/src/target/release:${PATH}" \
    FVA_TOOLS=/opt/fva-tools

# Verdict-bearing runs belong in `nix develop` or at these pins; the
# image itself is the reproducible fallback (docs/adr/0004-nix-flake.md).
CMD ["/bin/bash"]
