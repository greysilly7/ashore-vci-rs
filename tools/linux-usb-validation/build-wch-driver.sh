#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 TopScan project contributors
# SPDX-License-Identifier: AGPL-3.0-only
set -euo pipefail
root=$(cd "$(dirname "$0")" && pwd)
source="$root/vendor/ch343ser_linux"
[[ -d "$source" ]] || { echo 'run fetch-wch-driver.sh first' >&2; exit 2; }
[[ "$(uname -s)" == Linux && "$(uname -m)" == x86_64 ]] || { echo 'Linux x86-64 required' >&2; exit 2; }
make -C "$source/driver" clean all
find "$source/driver" -name 'usb_ch343.ko' -print -quit | grep -q . || { echo 'usb_ch343.ko not produced' >&2; exit 1; }
find "$source/driver" -name 'usb_ch343.ko' -print -quit
