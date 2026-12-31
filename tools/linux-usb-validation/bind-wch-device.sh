#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 TopScan project contributors
# SPDX-License-Identifier: AGPL-3.0-only
set -euo pipefail
apply=false
module=''
for arg in "$@"; do case "$arg" in --apply) apply=true;; --show) ;; -*) echo "unknown option: $arg" >&2; exit 2;; *) module=$arg;; esac; done
mapfile -t devices < <(for d in /sys/bus/usb/devices/*; do [[ -f "$d/idVendor" && -f "$d/idProduct" ]] || continue; [[ $(<"$d/idVendor") == 1a86 && $(<"$d/idProduct") == 55d3 ]] && basename "$d"; done)
((${#devices[@]}==1)) || { printf 'expected one 1a86:55d3 device, found %s\n' "${#devices[@]}" >&2; exit 3; }
usb=${devices[0]}
mapfile -t ifaces < <(compgen -G "/sys/bus/usb/devices/${usb}:*" || true)
((${#ifaces[@]})) || { echo 'no USB interfaces found' >&2; exit 3; }
printf 'usb=%s\n' "$usb"
for iface in "${ifaces[@]}"; do name=$(basename "$iface"); driver=none; [[ -L "$iface/driver" ]] && driver=$(basename "$(readlink -f "$iface/driver")"); printf 'interface=%s driver=%s\n' "$name" "$driver"; done
$apply || { echo 'preview only; rerun with --apply [module.ko]' >&2; exit 0; }
[[ -n "$module" && -f "$module" ]] || { echo '--apply requires path to usb_ch343.ko' >&2; exit 2; }
/sbin/insmod "$module" 2>/dev/null || modprobe usb_ch343
printf '1a86 55d3\n' > /sys/bus/usb-serial/drivers/usb_ch343/new_id
for iface in "${ifaces[@]}"; do [[ -L "$iface/driver" ]] || continue; driver=$(basename "$(readlink -f "$iface/driver")"); [[ "$driver" == cdc_acm ]] || continue; printf '%s\n' "$(basename "$iface")" > /sys/bus/usb/drivers/cdc_acm/unbind; done
for iface in "${ifaces[@]}"; do name=$(basename "$iface"); [[ -L "$iface/driver" ]] || printf '%s\n' "$name" > /sys/bus/usb-serial/drivers/usb_ch343/bind 2>/dev/null || true; done
printf 'bind=applied usb=%s\n' "$usb"
