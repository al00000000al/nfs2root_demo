#!/bin/bash
# Runs INSIDE a linux/arm64 Debian container.
# Builds Linux 6.6.60 (vulnerable to CVE-2026-99362 / NFS2ROOT) with KASAN.
set -euxo pipefail

export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y --no-install-recommends \
    build-essential bc bison flex libssl-dev libelf-dev \
    wget xz-utils cpio ca-certificates

mkdir -p /build && cd /build
if [ -f /out/linux-6.6.60.tar.xz ]; then
    # preferred: tarball was downloaded on the host (much faster than
    # downloading through the Docker VM's network namespace)
    cp /out/linux-6.6.60.tar.xz .
elif [ ! -f linux-6.6.60.tar.xz ]; then
    wget -q https://cdn.kernel.org/pub/linux/kernel/v6.x/linux-6.6.60.tar.xz
fi
tar -xf linux-6.6.60.tar.xz
cd linux-6.6.60

make defconfig

# Minimal lab config: built-in NFSD v4 (includes 4.1/4.2), KASAN, no modules.
scripts/config --disable MODULES
scripts/config --enable KASAN
scripts/config --enable KASAN_GENERIC
scripts/config --disable DEBUG_INFO
scripts/config --enable DEBUG_INFO_NONE
scripts/config --enable NFSD
scripts/config --enable NFSD_V4
scripts/config --disable NFSD_V2
scripts/config --enable DEVTMPFS
scripts/config --enable DEVTMPFS_MOUNT
scripts/config --enable VIRTIO
scripts/config --enable VIRTIO_MMIO
scripts/config --enable VIRTIO_NET
make olddefconfig

# Hard-fail if any required feature silently dropped.
for opt in CONFIG_KASAN CONFIG_KASAN_GENERIC CONFIG_NFSD CONFIG_NFSD_V4 \
           CONFIG_VIRTIO_NET CONFIG_VIRTIO_MMIO; do
    grep -q "^${opt}=y$" .config || { echo "MISSING $opt"; exit 2; }
done
grep -q "^# CONFIG_MODULES is not set$" .config || { echo "MODULES still on"; exit 2; }

echo "===== config summary ====="
grep -E '^CONFIG_(KASAN|NFSD|VIRTIO_NET|VIRTIO_MMIO|MODULES|KALLSYMS)\b' .config || true

make -j"$(nproc)" Image
cp arch/arm64/boot/Image /out/Image
echo "===== KERNEL BUILD OK ====="
