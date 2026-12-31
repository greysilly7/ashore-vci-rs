#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 TopScan project contributors
# SPDX-License-Identifier: AGPL-3.0-only
set -euo pipefail
endpoint=${1:?usage: run-validation.sh /dev/ttyCH343USB0 [output-dir]}
root=$(cd "$(dirname "$0")/../.." && pwd)
out=${2:-"$root/topscan-usb-linux-$(date -u +%Y%m%dT%H%M%SZ)"}
mkdir -p "$out"
printf 'started_utc=%s\nendpoint=%s\nbaud=4000000\nframing=8N1\nflow=RTSCTS\n' "$(date -u +%FT%TZ)" "$endpoint" > "$out/conditions.txt"
{ stty -F "$endpoint" -a || true; } > "$out/termios-before.txt" 2>&1
printf 'test=passthru-open operation=0x00\n' >> "$out/conditions.txt"
(cd "$root/rust" && cargo run --release -p topscan-cli -- physical-usb-open "$endpoint" --trace-wire) 2>&1 | tee "$out/passthru-open.log"
printf 'test=firmware-version operation=0x0B\n' >> "$out/conditions.txt"
(cd "$root/rust" && cargo run --release -p topscan-cli -- physical-usb-version "$endpoint" --trace-wire) 2>&1 | tee "$out/firmware-version.log"
printf 'finished_utc=%s\n' "$(date -u +%FT%TZ)" >> "$out/conditions.txt"
