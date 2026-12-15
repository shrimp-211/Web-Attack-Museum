#!/bin/bash
# Build the QEMU microVM image and the read-only guest root filesystem.
# Run on the Docker host as root.
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
VM_DIR=${VM_DIR:-/var/lib/hp-vm}
KVER=${KVER:-$(uname -r)}
KERNEL=${KERNEL:-/boot/vmlinuz-$KVER}
ROOT_IMAGE=${ROOT_IMAGE:-hp-vm-ssh-root:1.0}

mkdir -p "$VM_DIR"

echo "[1/5] QEMU container image"
docker build -t hp-vm-ssh:1.0 "$HERE"

echo "[2/5] guest rootfs image (OpenSSH + PAM + synthetic data)"
docker build -f "$HERE/rootfs.Dockerfile" -t "$ROOT_IMAGE" "$HERE"

echo "[3/5] export guest rootfs"
cid=$(docker create "$ROOT_IMAGE")
trap 'docker rm -f "$cid" >/dev/null 2>&1 || true' EXIT
rm -rf "$VM_DIR/rootfs"
mkdir -p "$VM_DIR/rootfs"
docker export "$cid" | tar -x -C "$VM_DIR/rootfs"

echo "[4/5] kernel"
cp -f "$KERNEL" "$VM_DIR/vmlinuz"
chmod 0644 "$VM_DIR/vmlinuz"

echo "[5/5] ext4 root disk"
rm -f "$VM_DIR/ssh-rootfs.ext4"
mke2fs -q -t ext4 -L hpvm -d "$VM_DIR/rootfs" "$VM_DIR/ssh-rootfs.ext4" 512M
rm -rf "$VM_DIR/rootfs"
ls -lh "$VM_DIR/vmlinuz" "$VM_DIR/ssh-rootfs.ext4"
echo "built: $VM_DIR"
