#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 TopScan project contributors
# SPDX-License-Identifier: AGPL-3.0-only
set -euo pipefail
arch=$(uname -m)
os=$(uname -s)
kernel=$(uname -r)
printf 'os=%s arch=%s kernel=%s\n' "$os" "$arch" "$kernel"
[[ "$os" == Linux ]] || { echo 'error: Linux required' >&2; exit 2; }
[[ "$arch" == x86_64 ]] || { echo 'error: x86-64 required' >&2; exit 2; }
missing=()
for tool in gcc make git lsusb modprobe modinfo udevadm stty; do command -v "$tool" >/dev/null || missing+=("$tool"); done
if ((${#missing[@]})); then printf 'missing=%s\n' "${missing[*]}"; exit 2; fi
headers="/lib/modules/$kernel/build"
[[ -d "$headers" ]] || { echo "missing kernel headers: $headers" >&2; exit 2; }
printf 'kernel_headers=%s\n' "$headers"
printf 'cdc_acm=%s\n' "$(modinfo -F filename cdc_acm 2>/dev/null || echo unavailable)"
printf 'wch_module=%s\n' "$(modinfo -F filename usb_ch343 2>/dev/null || echo not-installed)"
lsusb -d 1a86:55d3 || { echo 'dongle 1a86:55d3 not present; keep test stopped' >&2; exit 3; }
