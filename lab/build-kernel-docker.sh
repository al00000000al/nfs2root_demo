#!/bin/bash
# Host-side wrapper: builds the vulnerable KASAN kernel in an arm64 container.
set -euo pipefail

DIR="$(cd "$(dirname "$0")" && pwd)"
mkdir -p "$DIR/out"

docker run --rm --platform linux/arm64 \
    -v "$DIR/out:/out" \
    -v "$DIR/build-kernel.sh:/build-kernel.sh:ro" \
    debian:12 bash /build-kernel.sh
