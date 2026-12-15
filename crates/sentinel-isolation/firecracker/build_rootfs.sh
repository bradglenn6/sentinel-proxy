#!/usr/bin/env bash
set -euo pipefail

GUEST_BIN="${1:-target/x86_64-unknown-linux-musl/release/guest_agent}"
OUT_DIR="${2:-artifacts/firecracker}"
ROOTFS_DIR="$(mktemp -d /tmp/sentinel-rootfs.XXXXXX)"

trap 'rm -rf "$ROOTFS_DIR"' EXIT

if [[ ! -f "$GUEST_BIN" ]]; then
    echo "ERROR: static guest_agent binary not found at $GUEST_BIN" >&2
    exit 1
fi

mkdir -p "$OUT_DIR"

echo "[1/4] Bootstrapping minimal Alpine 3.21 rootfs..."
apk --root "$ROOTFS_DIR" \
    --initdb \
    --no-cache \
    --keys-dir /etc/apk/keys \
    --repositories-file /etc/apk/repositories \
    add alpine-baselayout busybox python3 ca-certificates

echo "[2/4] Installing static guest_agent and PID 1 init wrapper..."
install -D -m 0755 "$GUEST_BIN" "$ROOTFS_DIR/usr/local/bin/guest_agent"

mkdir -p "$ROOTFS_DIR"/{proc,sys,dev,run,tmp,work,etc}

rm -f "$ROOTFS_DIR/sbin/init" && cat << 'INNER_EOF' > "$ROOTFS_DIR/sbin/init"
#!/bin/sh
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
mount -t tmpfs -o size=64M,mode=1777 tmpfs /tmp
mount -t tmpfs -o size=128M,mode=0755,noexec,nosuid,nodev tmpfs /work

sysctl -w kernel.dmesg_restrict=1 >/dev/null 2>&1 || true
sysctl -w kernel.kptr_restrict=2 >/dev/null 2>&1 || true

exec /usr/local/bin/guest_agent
INNER_EOF
chmod 0755 "$ROOTFS_DIR/sbin/init"

rm -rf "$ROOTFS_DIR/var/cache/apk"/* \
       "$ROOTFS_DIR/usr/share/man" \
       "$ROOTFS_DIR/usr/share/doc" \
       "$ROOTFS_DIR/lib/apk"
find "$ROOTFS_DIR" -name "*.pyc" -delete

echo "[3/4] Packing SquashFS image (zstd compressed)..."
mksquashfs "$ROOTFS_DIR" "$OUT_DIR/rootfs.sqfs" \
    -noappend \
    -comp zstd \
    -Xcompression-level 15 \
    -b 131072 \
    -all-root

echo "[4/4] Rootfs built successfully:"
ls -lh "$OUT_DIR/rootfs.sqfs"
