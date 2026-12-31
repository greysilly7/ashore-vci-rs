#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 TopScan project contributors
# SPDX-License-Identifier: AGPL-3.0-only
set -euo pipefail
root=$(cd "$(dirname "$0")" && pwd)
dest="$root/vendor/ch343ser_linux"
repo=https://github.com/WCHSoftGroup/ch343ser_linux.git
commit=b5515b91110f30b8c1a7423674c2dc88f1069a29
mkdir -p "$root/vendor"
if [[ ! -d "$dest/.git" ]]; then git clone "$repo" "$dest"; fi
 git -C "$dest" fetch --quiet origin "$commit"
git -C "$dest" checkout --detach --quiet "$commit"
printf 'repo=%s\ncommit=%s\n' "$repo" "$(git -C "$dest" rev-parse HEAD)"
[[ "$(git -C "$dest" rev-parse HEAD)" == "$commit" ]]
