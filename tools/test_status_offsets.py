# SPDX-FileCopyrightText: 2026 TopScan project contributors
# SPDX-License-Identifier: AGPL-3.0-only
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from topscan.lifecycle import ConnectResponse, DisconnectResponse
from topscan.read_response import ReadResponse
from topscan.j2534 import Status


def main() -> None:
    rejected = (20).to_bytes(4, "little") + b"\0" * 8 + (1).to_bytes(4, "little") + b"\0" * 4
    assert ConnectResponse.parse(rejected).status == Status.ERR_NOT_SUPPORTED
    assert DisconnectResponse.parse(rejected).status == Status.ERR_NOT_SUPPORTED
    empty = (24).to_bytes(4, "little") + b"\0" * 8 + (0x10).to_bytes(4, "little") + b"\0" * 4 + b"\0" * 4
    assert ReadResponse.parse(empty).status == Status.ERR_BUFFER_EMPTY
    assert ReadResponse.parse(empty).kind == "buffer-empty"
    print("status-offset regression self-check: ok")


if __name__ == "__main__":
    main()
