#!/bin/bash
# Builds a tiny Alpine-based initramfs that only starts Linux kernel nfsd
# (NFSv4, all minor versions enabled) on TCP/2049 with a static guest IP.
# The whole build happens inside an arm64 Alpine container so file
# ownership/symlinks in the cpio archive are correct.
set -euo pipefail

OUT_DIR="$(cd "$(dirname "$0")" && pwd)/out"
mkdir -p "$OUT_DIR"

docker run --rm --platform linux/arm64 -v "$OUT_DIR":/out alpine:3.20 sh -c '
set -eu
apk add --no-cache cpio >/dev/null
mkdir -p /rootfs
# Copy a minimal root filesystem (busybox + musl + terminfo-free bits).
for d in bin sbin lib usr etc; do
    [ -e "/$d" ] && cp -a "/$d" /rootfs/
done
mkdir -p /rootfs/proc /rootfs/sys /rootfs/dev /rootfs/tmp /rootfs/root
mknod /rootfs/dev/console c 5 1 2>/dev/null || true
mknod /rootfs/dev/null    c 1 3 2>/dev/null || true

cat > /rootfs/init <<"EOS"
#!/bin/sh
# PID 1 in the lab VM: mount pseudo-fs, bring up virtio-net, start nfsd.
export PATH=/sbin:/bin:/usr/sbin:/usr/bin
mount -t proc     proc     /proc
mount -t sysfs    sysfs    /sys
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
mkdir -p /proc/fs/nfsd
mount -t nfsd nfsd /proc/fs/nfsd || echo "INIT: nfsd filesystem mount failed"

# QEMU user-mode networking default: guest 10.0.2.15/24, gw 10.0.2.2
ip link set lo up 2>/dev/null || true
i=0
while [ ! -e /sys/class/net/eth0 ] && [ "$i" -lt 30 ]; do
    i=$((i + 1))
    sleep 1
done
ip addr add 10.0.2.15/24 dev eth0 2>/dev/null || true
ip link set eth0 up 2>/dev/null || true
ip route add default via 10.0.2.2 2>/dev/null || true

# We only need NFSv4.1/4.2: disable v2/v3 (skips lockd/rpcbind), enable v4.1.
echo "-2 -3" > /proc/fs/nfsd/versions 2>/dev/null || true
echo "+4.1"   > /proc/fs/nfsd/versions 2>/dev/null || true

# svcauth_unix_set_client() rejects every non-NULL RPC unless the peer IP is
# in the auth.unix.ip cache, even before any export lookup.  QEMU user-mode
# networking presents our host as 10.0.2.2.  The channel format is:
#     <class> <ip> <absolute-expiry> <domain>
NOW=$(date +%s)
echo "nfsd 10.0.2.2 $((NOW + 86400)) lab" > /proc/net/rpc/auth.unix.ip/channel 2>/dev/null \
    || echo "INIT: auth.unix.ip channel write failed"

# Starting threads also creates the default TCP/UDP listeners on port 2049.
# One thread keeps the free/reclaim pair of requests on the same nfsd task.
echo 1 > /proc/fs/nfsd/threads

THREADS=$(cat /proc/fs/nfsd/threads 2>/dev/null)
if [ -n "$THREADS" ] && [ "$THREADS" -gt 0 ] 2>/dev/null; then
    echo "===== NFSD READY ====="
else
    echo "===== NFSD FAILED ====="
fi
echo -n "versions: "; cat /proc/fs/nfsd/versions 2>/dev/null
echo -n "threads:  $THREADS"
echo
echo -n "authmap:  "; grep "10.0.2.2" /proc/net/rpc/auth.unix.ip/content 2>/dev/null || echo "(none)"
echo "net:"
ip -4 addr show 2>/dev/null | sed "s/^/  /"
echo "listeners:"
cat /proc/net/tcp 2>/dev/null | awk "NR==1 || \$2 ~ /:0801\$/" | sed "s/^/  /"
echo "======================"

# Keep PID 1 alive.
while true; do sleep 3600; done
EOS
chmod 755 /rootfs/init

# Lab RCE payload: executed by the kernel usermodehelper.  In a real attack
# this would be an arbitrary binary; here it prints the proof to the console.
cat > /rootfs/pwn <<"EOS"
#!/bin/sh
/bin/busybox id > /dev/console 2>&1
/bin/busybox hostname >> /dev/console 2>&1
echo "NFS2ROOT-RCE-OK" > /dev/console
EOS
chmod 755 /rootfs/pwn

cd /rootfs
find . -print0 | cpio --null -o --format=newc 2>/dev/null | gzip -9 > /out/initramfs.cpio.gz
echo "initramfs: $(ls -l /out/initramfs.cpio.gz)"
'
