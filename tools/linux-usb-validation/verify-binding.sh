#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 TopScan project contributors
# SPDX-License-Identifier: AGPL-3.0-only
set -euo pipefail
found=false
for d in /sys/bus/usb-serial/drivers/usb_ch343/*; do [[ -e "$d" ]] || continue; found=true; printf 'wch_interface=%s\n' "$(basename "$d")"; done
if ! $found; then echo 'wch_interface=none' >&2; exit 1; fi
for d in /dev/ttyCH343USB*; do [[ -e "$d" ]] || continue; printf 'device=%s\n' "$d"; done
