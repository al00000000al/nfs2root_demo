#!/bin/bash
# Host wrapper: build the instrumented lab kernel (address prints + /pwn
# payload) inside an arm64 Debian container.
#
# /build is a persistent Docker volume, so the second and later builds only
# recompile the patched nfsd files and relink the kernel.
#
# LAB ONLY.
set -euo pipefail

DIR="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$DIR/lab/out"
mkdir -p "$OUT"

docker run --rm --platform linux/arm64 \
    -v nfs2root-build:/build \
    -v "$OUT:/out" \
    -v "$DIR/lab/build-instrumented-kernel.sh:/build-kernel.sh:ro" \
    debian:12 bash /build-kernel.sh
