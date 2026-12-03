#!/usr/bin/env bash
# Read-only preflight for a Linux meshlet agent host.
# Reports the conditions that can disconnect a machine when the data plane starts.
# Usage: sudo bash diagnose-linux-network.sh [overlay-cidr] [hub-endpoint-host]
# Example: sudo bash diagnose-linux-network.sh 10.240.0.0/16 106.14.216.177
# It never modifies routes, addresses, iptables, sysctl or services.

set -u

OVERLAY="${1:-10.240.0.0/16}"
HUB_HOST="${2:-}"
IFACE="${MESHLET_IFACE:-wg0}"

line() { printf '%s\n' "------------------------------------------------------------"; }
section() { line; printf '== %s ==\n' "$1"; line; }

need() { command -v "$1" >/dev/null 2>&1; }

section "1. Kernel / system"
uname -a
printf 'ip_forward = '; sysctl -n net.ipv4.ip_forward 2>/dev/null || echo unknown
printf 'wireguard module: '; if need lsmod && lsmod | grep -qi wireguard; then echo loaded; elif [ -d /sys/module/wireguard ]; then echo builtin; else echo absent; fi

section "2. Default route and global addresses"
ip -4 route show default || true
ip -4 -o addr show scope global || true

section "3. Overlay overlap with existing routes"
printf 'overlay under test: %s\n' "$OVERLAY"
# Exact-prefix check mirrors the agent pre-check in operations.rs:693-708;
# a result here means the agent will refuse to install this route.
printf 'exact route to overlay: '; ip -4 route show exact "$OVERLAY" 2>/dev/null | head -3 || true
# Connected routes whose destination contains the default gateway are the
# highest-risk takeover. Show the gateway path explicitly.
GW="$(ip -4 route show default | sed -n 's/.*via \([0-9.]*\).*/\1/p' | head -1)"
if [ -n "$GW" ]; then
  printf 'default gateway %s resolves to: ' "$GW"
  ip -4 route get "$GW" 2>/dev/null | head -2 | tr '\n' ' '; echo
else
  echo "no default gateway found"
fi

section "4. Managed interface"
if ip link show "$IFACE" >/dev/null 2>&1; then
  printf '%s type: ' "$IFACE"
  ip -o link show "$IFACE" | sed -E 's/.*link\/([^ ]+).*/\1/'
  ip -4 addr show dev "$IFACE" 2>/dev/null | grep inet || true
else
  printf '%s does not exist (agent will create it)\n' "$IFACE"
fi

section "5. Meshlet-owned kernel state"
printf 'proto 198 routes (incl. default):\n'
ip -4 route show table all proto 198 2>/dev/null | head -20 || true
printf 'any 0.0.0.0/0 route:\n'
ip -4 route show table all 2>/dev/null | grep -E 'default|0\.0\.0\.0/0' | head -20 || true
printf 'meshlet iptables rules:\n'
if need iptables; then iptables -S 2>/dev/null | grep -iE 'meshlet|MLT_' | head -30 || true; else echo 'iptables unavailable'; fi
printf 'meshlet processes:\n'
ps -eo pid,user,cmd | grep -E 'meshlet-(agent|server)' | grep -v grep || true

section "6. Hub endpoint path"
if [ -n "$HUB_HOST" ]; then
  printf 'hub %s resolves to: ' "$HUB_HOST"
  getent hosts "$HUB_HOST" | head -2 | tr '\n' ' '; echo
  printf 'route to hub: '
  ip -4 route get "$HUB_HOST" 2>/dev/null | head -2 | tr '\n' ' '; echo
else
  echo "hub endpoint not supplied; pass it as the second argument"
fi

section "7. Foreign overlays (AGENT-ISO-1 risk)"
printf 'other VPN interfaces:\n'
ip -o link show 2>/dev/null | grep -Ei 'zt|tailscale|wg|tun|tap' | head -20 || true
printf 'zerotier-like processes:\n'
ps -eo pid,user,cmd | grep -Ei 'zerotier|tailscale' | grep -v grep | head -10 || true

section "8. Verdict hints"
echo "- If a meshlet route covers the default gateway or DNS server, expect an immediate outage."
echo "- If item 5 shows a proto-198 default route, it is invisible to the agent cleanup path and will persist."
echo "- If $IFACE is an existing non-WireGuard link, apply_tunnel_sync will reuse and re-address it."
echo "- If a foreign overlay exists, isolation rules are scoped to $IFACE only; verify before blaming them."
echo "This script is read-only; no changes were made."
