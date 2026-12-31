#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 TopScan project contributors
# SPDX-License-Identifier: AGPL-3.0-only
set -euo pipefail
apply=false
for arg in "$@"; do case "$arg" in --apply) apply=true;; --show) ;; *) echo "unknown option: $arg" >&2; exit 2;; esac; done
mapfile -t bound < <(for d in /sys/bus/usb-serial/drivers/usb_ch343/*; do [[ -e "$d" ]] && basename "$d"; done)
printf 'wch_bound=%s\n' "${bound[*]:-none}"
$apply || { echo 'preview only; rerun with --apply' >&2; exit 0; }
for iface in "${bound[@]}"; do printf '%s\n' "$iface" > /sys/bus/usb-serial/drivers/usb_ch343/unbind; done
if [[ -e /sys/bus/usb-serial/drivers/usb_ch343/remove_id ]]; then printf '1a86 55d3\n' > /sys/bus/usb-serial/drivers/usb_ch343/remove_id; fi
modprobe cdc_acm
for iface in "${bound[@]}"; do printf '%s\n' "$iface" > /sys/bus/usb/drivers/cdc_acm/bind 2>/dev/null || true; done
printf 'restore=applied\n'
