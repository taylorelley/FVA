#!/usr/bin/env bash
# Build the FVA OCI image (Dockerfile).
#
# Some build networks terminate TLS with a private CA (observed in the
# FVA build sandbox). The image build needs to trust it for downloads;
# this script stages the host's CA bundle into the build context as
# certs/host-ca.crt (gitignored), which the Dockerfile installs into the
# image. On networks without TLS interception the staged bundle is the
# stock one and nothing changes.
set -euo pipefail
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"
mkdir -p certs
if [ -f /etc/ssl/certs/ca-certificates.crt ]; then
  cp /etc/ssl/certs/ca-certificates.crt certs/host-ca.crt
else
  : > certs/host-ca.crt
fi
docker build "$@" .
