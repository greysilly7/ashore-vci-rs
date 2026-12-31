# SPDX-FileCopyrightText: 2026 TopScan project contributors
# SPDX-License-Identifier: AGPL-3.0-only
from __future__ import annotations
from dataclasses import dataclass
import struct

@dataclass(frozen=True)
class ChannelConfig:
    token: int
    extension: int
    channel: int
    config_id: int
    value: int

    def encode(self) -> bytes:
        return struct.pack('<8I', 32, self.token, self.extension, 1, 2, self.channel, self.config_id, self.value)

@dataclass(frozen=True)
class Filter:
    token: int
    extension: int
    filter_type: int
    records: tuple[bytes, ...]

    def encode(self) -> bytes:
        body = b''.join(self.records)
        return struct.pack('<6I', 24 + len(body), self.token, self.extension, 0, 8, self.filter_type) + body

def parse_filter(payload: bytes) -> Filter:
    if len(payload) < 24: raise ValueError('filter too short')
    length, token, extension, reserved, op, filter_type = struct.unpack_from('<6I', payload)
    if length != len(payload) or reserved != 0 or op != 8: raise ValueError('invalid filter')
    body = payload[24:]
    if len(body) % 40: raise ValueError('filter records must be 40-byte records')
    return Filter(token, extension, filter_type, tuple(body[i:i+40] for i in range(0, len(body), 40)))

def parse_config(payload: bytes) -> ChannelConfig:
    if len(payload) != 32: raise ValueError('channel config must be 32 bytes')
    length, token, extension, reserved, op, channel, config_id, value = struct.unpack('<8I', payload)
    if length != 32 or reserved != 1 or op != 2: raise ValueError('invalid channel config')
    return ChannelConfig(token, extension, channel, config_id, value)

