# SPDX-FileCopyrightText: 2026 TopScan project contributors
# SPDX-License-Identifier: AGPL-3.0-only
from __future__ import annotations
from dataclasses import dataclass
import struct


@dataclass(frozen=True)
class FilterRequest:
    total_length: int
    token: int
    operation: int
    filter_type: int
    entry_length: int
    body: bytes

    @classmethod
    def parse(cls, payload: bytes) -> "FilterRequest":
        if len(payload) < 28:
            raise ValueError("filter request too short")
        total, token, reserved, operation, filter_type, entry_length = struct.unpack_from("<IQ4I", payload)
        if total != len(payload) or operation != 8:
            raise ValueError("not a captured filter request")
        return cls(total, token, operation, filter_type, entry_length, payload[28:])


@dataclass(frozen=True)
class FilterResponse:
    total_length: int
    token: int
    token_extension: int
    command_result: int
    status: int
    filter_id: int | None

    @classmethod
    def parse(cls, payload: bytes) -> "FilterResponse":
        if len(payload) != 24:
            raise ValueError("filter response must be 24 bytes")
        total, token, extension, result, status, handle = struct.unpack("<6I", payload)
        if total != len(payload):
            raise ValueError("invalid filter response length")
        return cls(total, token, extension, result, status, handle if status == 0 else None)


@dataclass(frozen=True)
class IoctlRequest:
    total_length: int
    token: int
    operation: int
    ioctl_id: int | None
    body: bytes
    @classmethod
    def parse(cls, payload: bytes) -> "IoctlRequest":
        if len(payload) < 20:
            raise ValueError("ioctl request too short")
        total, token, _reserved, operation = struct.unpack_from("<IQ2I", payload)
        if total != len(payload) or operation != 10:
            raise ValueError("not a captured ioctl request")
        ioctl_id = struct.unpack_from("<I", payload, 20)[0] if len(payload) >= 24 else None
        return cls(total, token, operation, ioctl_id, payload[24:] if ioctl_id is not None else b"")
