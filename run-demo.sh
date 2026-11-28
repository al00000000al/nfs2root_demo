#!/bin/bash
# Boots the vulnerable KASAN kernel in QEMU, waits for nfsd, runs the PoC,
# and prints the KASAN report from the serial console.
#
# IMPORTANT: local lab only. No external hosts are contacted.
set -uo pipefail

DIR="$(cd "$(dirname "$0")" && pwd)"
OUT="$DIR/lab/out"
SERIAL="$OUT/qemu-serial.log"
HOST_PORT="${HOST_PORT:-12049}"
BOOT_TIMEOUT="${BOOT_TIMEOUT:-120}"

if [ ! -f "$OUT/Image" ]; then
    echo "[!] $OUT/Image missing -- run lab/build-kernel.sh in Docker first" >&2
    exit 1
fi
if [ ! -f "$OUT/initramfs.cpio.gz" ]; then
    echo "[!] $OUT/initramfs.cpio.gz missing -- run lab/make-initramfs.sh" >&2
    exit 1
fi

: > "$SERIAL"

echo "[*] starting QEMU (hostfwd 127.0.0.1:${HOST_PORT} -> guest:2049)"
qemu-system-aarch64 \
    -M virt -cpu max -m 2048 -smp 2 \
    -kernel "$OUT/Image" \
    -initrd "$OUT/initramfs.cpio.gz" \
    -append "console=ttyAMA0 rdinit=/init" \
    -netdev "user,id=n0,hostfwd=tcp:127.0.0.1:${HOST_PORT}-:2049" \
    -device virtio-net-device,netdev=n0 \
    -display none -monitor none -serial "file:$SERIAL" &
QPID=$!

cleanup() {
    kill "$QPID" 2>/dev/null
    wait "$QPID" 2>/dev/null
}
trap cleanup EXIT

echo "[*] waiting for guest nfsd (up to ${BOOT_TIMEOUT}s)..."
ready=0
for _ in $(seq 1 "$BOOT_TIMEOUT"); do
    if grep -q "NFSD READY" "$SERIAL" 2>/dev/null; then
        ready=1
        break
    fi
    if ! kill -0 "$QPID" 2>/dev/null; then
        break
    fi
    sleep 1
done
if [ "$ready" -ne 1 ]; then
    echo "[!] guest did not reach NFSD READY; last serial lines:" >&2
    tail -80 "$SERIAL" >&2
    exit 2
fi

sed -n '/NFSD READY/,/======================/p' "$SERIAL"

echo
echo "[*] running trigger PoC"
python3 "$DIR/poc/nfs2root_poc.py" 127.0.0.1 "$HOST_PORT" "$@"
poc_rc=$?
sleep 2

echo
echo "================= SERIAL LOG (KASAN) ================="
if grep -q "KASAN" "$SERIAL"; then
    grep -n -B2 -A30 -m1 "KASAN" "$SERIAL"
else
    echo "(no KASAN line found)"
fi
echo "====================================================="
echo "[*] full serial log: $SERIAL"
echo "[*] PoC exit code: $poc_rc"

exit "$poc_rc"
