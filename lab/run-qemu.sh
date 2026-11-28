#!/bin/bash
# Manual QEMU launcher: boots the lab kernel and forwards 127.0.0.1:12049
# to guest TCP/2049. The serial console is written to lab/out/qemu-serial.log.
set -euo pipefail

DIR="$(cd "$(dirname "$0")" && pwd)"
OUT="$DIR/out"
SERIAL="$OUT/qemu-serial.log"
HOST_PORT="${HOST_PORT:-12049}"

[ -f "$OUT/Image" ] || { echo "missing $OUT/Image" >&2; exit 1; }
[ -f "$OUT/initramfs.cpio.gz" ] || { echo "missing initramfs" >&2; exit 1; }

: > "$SERIAL"
exec qemu-system-aarch64 \
    -M virt -cpu max -m 2048 -smp 2 \
    -kernel "$OUT/Image" \
    -initrd "$OUT/initramfs.cpio.gz" \
    -append "console=ttyAMA0 rdinit=/init" \
    -netdev "user,id=n0,hostfwd=tcp:127.0.0.1:${HOST_PORT}-:2049" \
    -device virtio-net-device,netdev=n0 \
    -display none -monitor none \
    -serial "file:$SERIAL"
