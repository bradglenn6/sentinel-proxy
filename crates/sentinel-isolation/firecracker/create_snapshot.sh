#!/usr/bin/env bash
set -euo pipefail

FC_BIN="${FC_BIN:-/usr/local/bin/firecracker}"
ARTIFACT_DIR="${ARTIFACT_DIR:-/var/lib/sentinel/firecracker}"
KERNEL_PATH="$ARTIFACT_DIR/vmlinux.bin"
ROOTFS_PATH="$ARTIFACT_DIR/rootfs.sqfs"
SNAPSHOT_PATH="$ARTIFACT_DIR/vmstate.bin"
MEM_FILE_PATH="$ARTIFACT_DIR/mem.bin"

API_SOCK="/tmp/fc-seed.sock"
VSOCK_UDS="/tmp/fc-seed.vsock"
FC_PID=""

cleanup() {
    if [[ -n "$FC_PID" ]] && kill -0 "$FC_PID" 2>/dev/null; then
        kill -9 "$FC_PID" || true
    fi
    rm -f "$API_SOCK" "$VSOCK_UDS"
}
trap cleanup EXIT

mkdir -p "$ARTIFACT_DIR"

if [[ ! -w /dev/kvm ]]; then
    echo "ERROR: /dev/kvm is missing or not writable by $(whoami)" >&2
    exit 1
fi

if [[ ! -f "$KERNEL_PATH" ]]; then
    echo "[0/5] Downloading Firecracker CI 6.1 x86_64 vmlinux kernel..."
    curl -fsSL "https://s3.amazonaws.com/spec.ccfc.min/firecracker-ci/v1.10/x86_64/vmlinux-6.1.102" \
        -o "$KERNEL_PATH"
    chmod 0644 "$KERNEL_PATH"
fi

if [[ ! -f "$ROOTFS_PATH" ]]; then
    echo "ERROR: $ROOTFS_PATH not found. Copy rootfs.sqfs to $ARTIFACT_DIR first." >&2
    exit 1
fi
rm -f "$API_SOCK" "$VSOCK_UDS" "$SNAPSHOT_PATH" "$MEM_FILE_PATH"

echo "[1/5] Starting seed Firecracker VMM..."
"$FC_BIN" --api-sock "$API_SOCK" --id "sentinel-seed" >/tmp/fc-seed.log 2>&1 &
FC_PID=$!

for _ in $(seq 1 50); do
    [[ -S "$API_SOCK" ]] && break
    sleep 0.02
done

fc_put() {
    curl -fsS --unix-socket "$API_SOCK" -X PUT "http://localhost$1" \
        -H "Content-Type: application/json" -d "$2"
}

fc_patch() {
    curl -fsS --unix-socket "$API_SOCK" -X PATCH "http://localhost$1" \
        -H "Content-Type: application/json" -d "$2"
}

echo "[2/5] Configuring vCPU (1 vCPU, 256 MiB RAM), read-only SquashFS drive, and AF_VSOCK..."
fc_put "/machine-config" '{"vcpu_count": 1, "mem_size_mib": 256, "smt": false}'
fc_put "/boot-source" "{\"kernel_image_path\": \"$KERNEL_PATH\", \"boot_args\": \"console=ttyS0 reboot=k panic=1 pci=off init=/sbin/init root=/dev/vda ro quiet\"}"
fc_put "/drives/rootfs" "{\"drive_id\": \"rootfs\", \"path_on_host\": \"$ROOTFS_PATH\", \"is_root_device\": true, \"is_read_only\": true}"
fc_put "/vsock" "{\"guest_cid\": 3, \"uds_path\": \"$VSOCK_UDS\"}"

echo "[3/5] Booting seed microVM and waiting for guest_agent PID 1 init..."
fc_put "/actions" '{"action_type": "InstanceStart"}'
sleep 0.4

echo "[4/5] Pausing seed microVM and dumping vmstate.bin + mem.bin..."
fc_patch "/vm" '{"state": "Paused"}'
fc_put "/snapshot/create" "{\"snapshot_type\": \"Full\", \"snapshot_path\": \"$SNAPSHOT_PATH\", \"mem_file_path\": \"$MEM_FILE_PATH\"}"

echo "[5/5] Firecracker base snapshot ready:"
ls -lh "$SNAPSHOT_PATH" "$MEM_FILE_PATH"
