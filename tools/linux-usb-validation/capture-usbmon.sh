#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 TopScan project contributors
# SPDX-License-Identifier: AGPL-3.0-only
set -euo pipefail
state=${TMPDIR:-/tmp}/topscan-usbmon.state
case "${1:-}" in
  --start)
    command -v tshark >/dev/null || { echo 'tshark unavailable; install it manually if capture is approved' >&2; exit 2; }
    [[ $EUID -eq 0 ]] || { echo '--start requires root for usbmon' >&2; exit 2; }
    modprobe usbmon
    bus=$(lsusb -d 1a86:55d3 | sed -n 's/^Bus \([0-9][0-9]*\) Device.*/\1/p')
    [[ -n "$bus" ]] || { echo 'dongle 1a86:55d3 not found' >&2; exit 3; }
    out=${2:-"topscan-usbmon-$(date -u +%Y%m%dT%H%M%SZ).pcapng"}
    printf '%s\n%s\n' "$bus" "$out" > "$state"
    tshark -i "usbmon$((10#$bus))" -f 'usb' -w "$out" >/dev/null 2>&1 & echo $! >> "$state"
    printf 'capture=%s bus=%s\n' "$out" "$bus"
    ;;
  --stop)
    [[ -s "$state" ]] || { echo 'no capture state' >&2; exit 2; }
    pid=$(sed -n '3p' "$state")
    kill "$pid" 2>/dev/null || true
    rm -f "$state"
    echo 'capture=stopped'
    ;;
  *) echo 'usage: capture-usbmon.sh --start [file.pcapng] | --stop' >&2; exit 2;;
esac
