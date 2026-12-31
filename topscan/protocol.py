# SPDX-FileCopyrightText: 2026 TopScan project contributors
# SPDX-License-Identifier: AGPL-3.0-only
from __future__ import annotations

from dataclasses import dataclass
import struct

MAGIC = 0xAAAA5555


def crc32c(data: bytes, seed: int = 0) -> int:
    crc = seed & 0xFFFFFFFF
    for byte in bytes(data):
        crc ^= byte
        for _ in range(8):
            crc = (crc >> 1) ^ (0x82F63B78 if crc & 1 else 0)
    return crc & 0xFFFFFFFF

_HEADER = struct.Struct("<IIII")


@dataclass(frozen=True)
class NativeFrame:
    token: int
    payload: bytes
    raw: bytes

    @property
    def length(self) -> int:
        return len(self.payload)

    @property
    def command(self) -> int | None:
        return int.from_bytes(self.payload[16:20], "little") if len(self.payload) >= 20 else None


def encode_frame(payload: bytes) -> bytes:
    payload = bytes(payload)
    if len(payload) < 8:
        raise ValueError("payload must contain length and correlation token")
    total = len(payload) + 20
    token = int.from_bytes(payload[4:8], "little")
    header = _HEADER.pack(MAGIC, total, token, (MAGIC + total + token) & 0xFFFFFFFF)
    return header + payload + struct.pack("<I", crc32c(payload))


def parse_frame(raw: bytes, *, expected_token: int | None = None) -> NativeFrame:
    raw = bytes(raw)
    if len(raw) < 20:
        raise ValueError("native frame is truncated")
    magic, total, token, additive = _HEADER.unpack_from(raw)
    if magic != MAGIC or total != len(raw) or total < 20:
        raise ValueError("native frame header is invalid")
    if additive != (MAGIC + total + token) & 0xFFFFFFFF:
        raise ValueError("native frame header checksum is invalid")
    payload = raw[16:-4]
    if crc32c(payload) != int.from_bytes(raw[-4:], "little"):
        raise ValueError("native frame CRC32C is invalid")
    if expected_token is not None and token != expected_token:
        raise ValueError("native frame correlation does not match request")
    return NativeFrame(token, payload, raw)


class NativeFrameStream:
    """Fragment-safe native frame parser; never transmits data."""

    def __init__(self, max_frame: int = 0x10000) -> None:
        self._buffer = bytearray()
        self.max_frame = max_frame

    def feed(self, chunk: bytes) -> list[NativeFrame]:
        self._buffer.extend(chunk)
        frames: list[NativeFrame] = []
        magic = struct.pack("<I", MAGIC)
        while True:
            start = self._buffer.find(magic)
            if start < 0:
                del self._buffer[:-3]
                return frames
            if start:
                del self._buffer[:start]
            if len(self._buffer) < 8:
                return frames
            total = int.from_bytes(self._buffer[4:8], "little")
            if total < 20 or total > self.max_frame:
                del self._buffer[:4]
                continue
            if len(self._buffer) < total:
                return frames
            raw = bytes(self._buffer[:total])
            del self._buffer[:total]
            frames.append(parse_frame(raw))
