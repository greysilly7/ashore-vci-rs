# SPDX-FileCopyrightText: 2026 TopScan project contributors
# SPDX-License-Identifier: AGPL-3.0-only
from __future__ import annotations

from dataclasses import dataclass

from .protocol import NativeFrame


@dataclass(frozen=True)
class DeviceInfo:
    firmware_version: str
    firmware_fields: tuple[bytes, ...]
    correlation: int


def decode_version(frame: NativeFrame) -> DeviceInfo:
    payload = frame.payload
    if len(payload) < 100:
        raise ValueError("version response payload is truncated")
    if int.from_bytes(payload[12:16], "little") != 0:
        raise ValueError("version response status is nonzero")
    fields = tuple(payload[offset:offset + 16] for offset in range(20, 100, 16))
    text = b"".join(fields).split(b"\0", 1)[0].decode("ascii", "strict")
    return DeviceInfo(text, fields, frame.token)


def decode_identification(frame: NativeFrame) -> str:
    payload = frame.payload
    if len(payload) < 20:
        raise ValueError("identification response payload is truncated")
    return payload[20:].split(b"\0", 1)[0].decode("ascii", "strict")
