#!/usr/bin/env bash
# Nightly backups of tagged VMs with vzdump, keeping the last N per VM. Run from cron or a
# systemd timer on the Proxmox host. Exits non-zero if any backup fails, so monitoring sees it.
#
#   ./backup-vms.sh <storage> [keep] [tag]
set -euo pipefail

STORAGE="${1:?usage: $0 <storage> [keep] [tag]}"
KEEP="${2:-7}"
TAG="${3:-backup}"

[[ "$KEEP" =~ ^[0-9]+$ ]] || { echo "keep must be a number" >&2; exit 1; }

mapfile -t vmids < <(
  pvesh get /cluster/resources --type vm --output-format json |
    jq -r --arg tag "$TAG" '.[] | select((.tags // "") | split(";") | index($tag)) | .vmid'
)

if [[ ${#vmids[@]} -eq 0 ]]; then
  echo "No VMs tagged '$TAG'."
  exit 0
fi

failed=0
for vmid in "${vmids[@]}"; do
  echo "Backing up VM $vmid"
  if ! vzdump "$vmid" --storage "$STORAGE" --mode snapshot --compress zstd \
      --prune-backups "keep-last=$KEEP" --notes-template "{{guestname}} nightly"; then
    echo "Backup of VM $vmid failed" >&2
    failed=1
  fi
done
exit "$failed"
