# SPDX-FileCopyrightText: 2026 TopScan project contributors
# SPDX-License-Identifier: AGPL-3.0-only
from __future__ import annotations

from dataclasses import dataclass
import struct


@dataclass(frozen=True)
class NativeMessage:
    record_length: int
    protocol_id: int
    rx_status: int
    tx_flags: int
    timestamp: int
    declared_data_size: int
    extra_data_index: int
    data: bytes


@dataclass(frozen=True)
class ReadMessagesResponse:
    total_length: int
    token: int
    status: int
    message_count: int
    messages: tuple[NativeMessage, ...]


def parse_read_messages(payload: bytes) -> ReadMessagesResponse:
    """Parse the verified 32-bit-token operation-0x04 response.

    Header offsets are length=0, token=4, extension=8, command field=12,
    status=16, and message count=20. The previous 64-bit-token interpretation
    silently shifted every field and was only masked by the VIN fixture.
    """
    if len(payload) < 24:
        raise ValueError("read response header is truncated")
    total, token, extension, _command_field, status, count = struct.unpack_from(
        "<6I", payload
    )
    if total != len(payload):
        raise ValueError("read response length mismatch")
    offset = 24
    messages: list[NativeMessage] = []
    for _ in range(count):
        if offset + 28 > len(payload):
            raise ValueError("message record header is truncated")
        length, protocol, rx, tx, timestamp, size, extra = struct.unpack_from(
            "<7I", payload, offset
        )
        if length < 28 or offset + length > len(payload):
            raise ValueError("invalid message record length")
        data = payload[offset + 28 : offset + length]
        if size > len(data):
            raise ValueError("message data size exceeds record")
        messages.append(
            NativeMessage(length, protocol, rx, tx, timestamp, size, extra, data[:size])
        )
        offset += length
    if offset != len(payload):
        raise ValueError("trailing bytes after message records")
    return ReadMessagesResponse(total, token, status, count, tuple(messages))
