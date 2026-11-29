#!/usr/bin/env bash
set -euo pipefail

# Hardened weekly DNS blocklist updater for `nexum-dnsd`.
# Fetches HaGeZi Light over HTTPS, validates/sanitizes strictly via
# `nexum-dnsd --validate-blocklist`, atomically swaps `/etc/nexum-dnsd/blocklist.txt`,
# and restarts `nexum-dnsd.service` (socket-activated: zero dropped DNS queries) only if changed.

BLOCKLIST_URL="${BLOCKLIST_URL:-https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/light-onlydomains.txt}"
DEST="/etc/nexum-dnsd/blocklist.txt"
MIN_ENTRIES="${MIN_ENTRIES:-1000}"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

RAW_FILE="$TMP_DIR/raw.txt"
STAGED_FILE="/etc/nexum-dnsd/.blocklist.staged.$$"
trap 'rm -rf "$TMP_DIR" "$STAGED_FILE"' EXIT

echo "Fetching DNS blocklist from $BLOCKLIST_URL ..."
curl --fail --silent --show-error --location \
  --proto '=https' --tlsv1.2 \
  --max-time 30 --max-filesize 20971520 \
  --output "$RAW_FILE" \
  "$BLOCKLIST_URL"

# Validate, reject malformed/TLD/protected entries, and write canonical sorted file
/usr/local/bin/nexum-dnsd \
  --validate-blocklist "$RAW_FILE" \
  --write-sanitized "$STAGED_FILE" \
  --min-entries "$MIN_ENTRIES"

if [[ -f "$DEST" ]]; then
  OLD_HASH="$(sha256sum "$DEST" | awk '{print $1}')"
  NEW_HASH="$(sha256sum "$STAGED_FILE" | awk '{print $1}')"
  if [[ "$OLD_HASH" == "$NEW_HASH" ]]; then
    echo "DNS blocklist unchanged ($NEW_HASH); skipping restart."
    rm -f "$STAGED_FILE"
    exit 0
  fi
fi

chmod 0644 "$STAGED_FILE"
mv -f "$STAGED_FILE" "$DEST"
echo "Atomically installed updated blocklist to $DEST; restarting nexum-dnsd.service..."
systemctl restart nexum-dnsd.service
echo "DNS blocklist update complete."
