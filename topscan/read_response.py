# SPDX-FileCopyrightText: 2026 TopScan project contributors
# SPDX-License-Identifier: AGPL-3.0-only
from __future__ import annotations
from dataclasses import dataclass
import struct

ERR_BUFFER_EMPTY = 0x10

@dataclass(frozen=True)
class ReadResponse:
    length: int
    status: int | None
    message_count: int | None
    payload: bytes
    kind: str

    @classmethod
    def parse(cls, body: bytes) -> 'ReadResponse':
        if len(body) < 20:
            raise ValueError('read response too short')
        declared, _token, _extension = struct.unpack_from('<3I', body)
        if declared != len(body):
            raise ValueError('read response length mismatch')
        # Native read responses are command-specific. A 24-byte empty poll
        # carries ERR_BUFFER_EMPTY at offset 12; offset 16 is reserved.
        if len(body) == 24:
            status, reserved, count = struct.unpack_from('<3I', body, 12)
            if status == ERR_BUFFER_EMPTY:
                return cls(len(body), status, count, b'', 'buffer-empty')
        if len(body) >= 24:
            status, reserved, count = struct.unpack_from('<3I', body, 12)
            if status == 0 and count:
                return cls(len(body), status, count, body[24:], 'messages')
        return cls(len(body), None, None, body[12:], 'ack-or-unknown')
