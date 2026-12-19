#!/usr/bin/env bash
# Builds a Proxmox VE (KVM/QEMU) VM template from an Ubuntu cloud image, ready for
# Terraform to clone. Run on the Proxmox host as root.
#
#   ./make-cloudinit-template.sh 9000 local-lvm
set -euo pipefail

VMID="${1:?usage: $0 <template-vmid> <storage> [image-url]}"
STORAGE="${2:?usage: $0 <template-vmid> <storage> [image-url]}"
IMAGE_URL="${3:-https://cloud-images.ubuntu.com/noble/current/noble-server-cloudimg-amd64.img}"
NAME="ubuntu-cloudinit"

command -v qm >/dev/null || { echo "qm not found: run this on a Proxmox VE host" >&2; exit 1; }
if qm status "$VMID" >/dev/null 2>&1; then
  echo "VM $VMID already exists; pick another id" >&2
  exit 1
fi

workdir="$(mktemp -d)"
trap 'rm -rf -- "$workdir"' EXIT
image="$workdir/cloud.img"

echo "Downloading $IMAGE_URL"
curl -fsSL --retry 3 -o "$image" "$IMAGE_URL"

# q35 machine, VirtIO SCSI, UEFI-free BIOS boot, serial console for cloud images,
# and the QEMU guest agent so Proxmox can read IPs and shut down cleanly.
qm create "$VMID" --name "$NAME" --machine q35 --cpu host --cores 2 --memory 2048 \
  --net0 virtio,bridge=vmbr0 --scsihw virtio-scsi-single --agent enabled=1 \
  --serial0 socket --vga serial0 --ostype l26
qm importdisk "$VMID" "$image" "$STORAGE"
qm set "$VMID" --scsi0 "$STORAGE:vm-$VMID-disk-0,discard=on,iothread=1,ssd=1" \
  --boot order=scsi0 --ide2 "$STORAGE:cloudinit"
qm template "$VMID"

echo "Template $VMID ($NAME) is ready."
