# SPDX-FileCopyrightText: 2026 TopScan project contributors
# SPDX-License-Identifier: AGPL-3.0-only
from __future__ import annotations
from dataclasses import dataclass
import struct

@dataclass(frozen=True)
class WriteMessage:
    protocol_id: int
    rx_status: int
    tx_flags: int
    timestamp: int
    data_size: int
    extra_data_index: int
    data: bytes

@dataclass(frozen=True)
class WriteRequest:
    token: int
    token_extension: int
    messages: tuple[WriteMessage, ...]

    @classmethod
    def parse(cls, payload: bytes) -> "WriteRequest":
        if len(payload) < 28:
            raise ValueError("write request too short")
        total, token, extension, _reserved, operation, count, _flags = struct.unpack_from("<7I", payload)
        if total != len(payload) or operation != 5:
            raise ValueError("not a write request")
        pos, messages = 28, []
        for _ in range(count):
            if pos + 4 > len(payload):
                raise ValueError("truncated write record length")
            record_length = struct.unpack_from("<I", payload, pos)[0]
            if record_length < 28 or pos + record_length > len(payload):
                raise ValueError("invalid write record length")
            protocol, rx, tx, timestamp, data_size, extra = struct.unpack_from("<6I", payload, pos + 4)
            raw = payload[pos + 28:pos + record_length]
            if data_size > len(raw):
                raise ValueError("write data exceeds record")
            messages.append(WriteMessage(protocol, rx, tx, timestamp, data_size, extra, raw[:data_size]))
            pos += record_length
        if pos != len(payload):
            raise ValueError("trailing write request data")
        return cls(token, extension, tuple(messages))

def encode_write(token: int, token_extension: int, messages: tuple[WriteMessage, ...]) -> bytes:
    records = bytearray()
    for message in messages:
        data = bytes(message.data)
        if len(data) != message.data_size:
            raise ValueError("data_size does not match data")
        padded = data + b"\0" * ((-len(data)) % 4)
        record_length = 28 + len(padded)
        records += struct.pack("<7I", record_length, message.protocol_id, message.rx_status, message.tx_flags, message.timestamp, message.data_size, message.extra_data_index) + padded
    total = 28 + len(records)
    return struct.pack("<7I", total, token & 0xffffffff, token_extension & 0xffffffff, 0, 5, len(messages), 0) + records
