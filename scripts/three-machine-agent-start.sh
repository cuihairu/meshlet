#!/usr/bin/env bash
# Start a meshlet agent for the three-machine test with an automatic rollback.
# Usage: sudo bash three-machine-agent-start.sh [config] [rollback-seconds]
# Example: sudo bash three-machine-agent-start.sh /etc/meshlet/agent-local.toml 300
# The rollback stops the transient unit and removes the managed WG interface,
# so a bad data-plane apply cannot leave the host disconnected.

set -euo pipefail

CONFIG="${1:-/etc/meshlet/agent-local.toml}"
TIMEOUT="${2:-300}"
UNIT="meshlet-wr-test"
ROLLBACK_UNIT="meshlet-wr-rollback"

if ! command -v systemd-run >/dev/null 2>&1; then
  echo "systemd-run is required" >&2
  exit 1
fi

echo "baseline:"
ip -4 route show default
ip -4 route show table all proto 198 || true

systemctl disable --now "$ROLLBACK_UNIT" >/dev/null 2>&1 || true
systemctl reset-failed "$ROLLBACK_UNIT" >/dev/null 2>&1 || true
systemd-run --on-active="${TIMEOUT}s" --unit="$ROLLBACK_UNIT" \
  /bin/bash -c "systemctl stop $UNIT 2>/dev/null || true; ip link del wg-mlt 2>/dev/null || true"

systemctl reset-failed "$UNIT" >/dev/null 2>&1 || true
systemd-run --unit="$UNIT" --property=Restart=on-failure \
  --property=WorkingDirectory=/var/lib/meshlet \
  /usr/local/bin/meshlet-agent "$CONFIG"

echo "started $UNIT; rollback armed in ${TIMEOUT}s"
systemctl status "$UNIT" --no-pager | head -12 || true
