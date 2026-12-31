# SPDX-FileCopyrightText: 2026 TopScan project contributors
# SPDX-License-Identifier: AGPL-3.0-only
from __future__ import annotations
from dataclasses import dataclass
import struct


@dataclass(frozen=True)
class ConnectRequest:
    token: int
    token_extension: int
    protocol_id: int
    flags: int
    baudrate: int

    @classmethod
    def parse(cls, payload: bytes) -> "ConnectRequest":
        if len(payload) != 32:
            raise ValueError("connect request must be 32 bytes")
        length, token, extension, reserved, operation, protocol, flags, baudrate = struct.unpack("<8I", payload)
        if length != 32 or operation != 2:
            raise ValueError("not a connect request")
        return cls(token, extension, protocol, flags, baudrate)


@dataclass(frozen=True)
class ConnectResponse:
    token: int
    token_extension: int
    status: int
    value0: int
    value1: int

    @classmethod
    def parse(cls, payload: bytes) -> "ConnectResponse":
        if len(payload) == 20:
            length, token, extension, status, trailing = struct.unpack("<5I", payload)
            if length != 20:
                raise ValueError("connect response length mismatch")
            return cls(token, extension, status, trailing, 0)
        if len(payload) != 28:
            raise ValueError("connect response must be 20 or 28 bytes")
        length, token, extension, _field12, status, value0, value1 = struct.unpack("<7I", payload)
        if length != 28:
            raise ValueError("connect response length mismatch")
        return cls(token, extension, status, value0, value1)


@dataclass(frozen=True)
class DisconnectResponse:
    token: int
    token_extension: int
    status: int
    trailing: int

    @classmethod
    def parse(cls, payload: bytes) -> "DisconnectResponse":
        if len(payload) == 20:
            length, token, extension, status, trailing = struct.unpack("<5I", payload)
            if length != 20:
                raise ValueError("disconnect response length mismatch")
            return cls(token, extension, status, trailing)
        if len(payload) != 24:
            raise ValueError("disconnect response must be 20 or 24 bytes")
        length, token, extension, _field12, status, trailing = struct.unpack("<6I", payload)
        if length != 24:
            raise ValueError("disconnect response length mismatch")
        return cls(token, extension, status, trailing)




def encode_connect(token: int, protocol_id: int, flags: int, baudrate: int, token_extension: int = 0) -> bytes:
    return struct.pack("<8I", 32, token & 0xffffffff, token_extension & 0xffffffff, 0, 2, protocol_id, flags, baudrate)


def encode_lifecycle(token: int, operation: int, token_extension: int = 0) -> bytes:
    if operation not in (1, 3):
        raise ValueError("only native close/disconnect operations are supported")
    if operation == 3:
        return struct.pack("<5I", 20, token & 0xffffffff, token_extension & 0xffffffff, 0, operation)
    return struct.pack("<5I", 20, token & 0xffffffff, token_extension & 0xffffffff, 0xffffffff, operation)

