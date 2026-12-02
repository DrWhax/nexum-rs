#!/usr/bin/env bash
set -euo pipefail
export PATH="/usr/sbin:/usr/bin:/sbin:/bin"

# Hardened unprivileged weekly DNS blocklist updater for `nexum-dnsd`.
# Runs as `nexum-dns` (zero capabilities, /etc/nexum-dnsd strictly read-only).
# Fetches HaGeZi Light over HTTPS, validates/sanitizes strictly via
# `nexum-dnsd --validate-blocklist`, and atomically swaps `/var/lib/nexum-dnsd/blocklist.txt`.
# Service restart is performed by systemd's static `ExecStartPost=+` hook.

BLOCKLIST_URL="${BLOCKLIST_URL:-https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/light-onlydomains.txt}"
DEST="${BLOCKLIST_DEST:-/var/lib/nexum-dnsd/blocklist.txt}"
DEST_DIR="$(dirname "$DEST")"
MIN_ENTRIES="${MIN_ENTRIES:-1000}"
MAX_ENTRIES="${MAX_ENTRIES:-200000}"

TMP_DIR="$(mktemp -d)"
STAGED_FILE=""
cleanup() {
  rm -rf "$TMP_DIR"
  if [[ -n "$STAGED_FILE" ]]; then
    rm -f "$STAGED_FILE"
  fi
}
trap cleanup EXIT

RAW_FILE="$TMP_DIR/raw.txt"
STAGED_FILE="$(mktemp "$DEST_DIR/.blocklist.staged.XXXXXXXXXX")"

echo "Fetching DNS blocklist from $BLOCKLIST_URL ..."
/usr/bin/curl --fail --silent --show-error --location \
  --proto '=https' --proto-redir '=https' --tlsv1.2 \
  --max-redirs 5 --connect-timeout 10 --max-time 60 \
  --max-filesize 20971520 \
  --output "$RAW_FILE" \
  -- "$BLOCKLIST_URL"

# Validate, reject malformed/TLD/protected-suffix entries, and write canonical sorted file (0644)
/usr/local/bin/nexum-dnsd \
  --validate-blocklist "$RAW_FILE" \
  --write-sanitized "$STAGED_FILE" \
  --min-entries "$MIN_ENTRIES" \
  --max-entries "$MAX_ENTRIES"

if [[ -f "$DEST" ]]; then
  OLD_HASH="$(/usr/bin/sha256sum "$DEST" | /usr/bin/awk '{print $1}')"
  NEW_HASH="$(/usr/bin/sha256sum "$STAGED_FILE" | /usr/bin/awk '{print $1}')"
  if [[ "$OLD_HASH" == "$NEW_HASH" ]]; then
    echo "DNS blocklist unchanged ($NEW_HASH)."
    exit 0
  fi
fi

/usr/bin/mv -f "$STAGED_FILE" "$DEST"
STAGED_FILE=""
echo "Atomically installed updated blocklist to $DEST."
