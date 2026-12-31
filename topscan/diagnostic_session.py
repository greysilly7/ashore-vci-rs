# SPDX-FileCopyrightText: 2026 TopScan project contributors
# SPDX-License-Identifier: AGPL-3.0-only
from __future__ import annotations
from dataclasses import dataclass
import secrets, struct
from .lifecycle import encode_connect, encode_lifecycle, ConnectResponse, DisconnectResponse
from .write_messages import WriteMessage, encode_write

@dataclass(frozen=True)
class ConfigValue:
    identifier: int
    value: int

# J2534-2 protocol IDs.
CAN_PS = 0x8004
ISO15765_PS = 0x8005
SW_ISO15765_PS = 0x8007
SW_CAN_PS = 0x8008
CAN_MIXED_FORMAT = 0x8000
J1962_PINS = 0x8001
TOPDON_DATA_RATE = 0x0900
STANDARD_J1962_PINS = 0x060E

# Standard J2534-1/2 profiles. These deliberately omit TopScan-specific
# channel selectors and mixed-mode values; callers add them only when needed.
STANDARD_CAN_CONFIG = (
    ConfigValue(0x0001, 500000),
    ConfigValue(J1962_PINS, STANDARD_J1962_PINS),
)
STANDARD_ISO15765_CONFIG = STANDARD_CAN_CONFIG + (
    ConfigValue(0x001E, 0),
    ConfigValue(0x001F, 0),
)

# Captured SW_ISO15765_PS + CAN_MIXED_FORMAT session. The associated
# SW_CAN_PS filters carry raw CAN records; this is not an exclusively raw-CAN
# channel.
SW_ISO15765_MIXED_CONFIG = (
    ConfigValue(TOPDON_DATA_RATE, 33333),
    ConfigValue(J1962_PINS, 0x0100),
    ConfigValue(CAN_MIXED_FORMAT, 1),
    ConfigValue(0x10021, 1),
    ConfigValue(0x000A, 0),
    ConfigValue(0x10000, 4),
)
CAN_CONFIG = (ConfigValue(TOPDON_DATA_RATE, 500000), ConfigValue(J1962_PINS, 0x100), ConfigValue(CAN_MIXED_FORMAT, 1), ConfigValue(0x10021, 1), ConfigValue(0xA, 0), ConfigValue(0x10000, 4))
ISO15765_CONFIG = (ConfigValue(TOPDON_DATA_RATE, 500000), ConfigValue(0x10002, 200), ConfigValue(CAN_MIXED_FORMAT, 1), ConfigValue(0x10001, 255), ConfigValue(0x10021, 1), ConfigValue(0xA, 0), ConfigValue(0x10000, 1))

def encode_config(token: int, extension: int, config: ConfigValue, channel: int = 1) -> bytes:
    return struct.pack('<8I', 32, token & 0xffffffff, extension & 0xffffffff, 1, 2, channel, config.identifier, config.value)

def encode_filter(token: int, extension: int, filter_type: int, records: tuple[bytes, ...]) -> bytes:
    if filter_type not in (1, 3) or len(records) not in (2, 3) or any(len(r) != 40 for r in records):
        raise ValueError('captured filter variants require type 1/2 records or type 3/3 records')
    return struct.pack('<6I', 24 + 40 * len(records), token & 0xffffffff, extension & 0xffffffff, 0, 8, filter_type) + b''.join(records)

def encode_read(token: int, extension: int, max_messages: int = 100, timeout: int = 0) -> bytes:
    if max_messages <= 0 or timeout < 0:
        raise ValueError("invalid read limits")
    return struct.pack("<7I", 28, token & 0xffffffff, extension & 0xffffffff,
                       0, 4, max_messages, timeout)

class DiagnosticSession:
    def __init__(self, client, *, protocol=6, flags=0x30000900, baudrate=500000, extension=None):
        self.client, self.protocol, self.flags, self.baudrate = client, protocol, flags, baudrate
        self.extension = secrets.randbits(32) if extension is None else extension & 0xffffffff
        self.channel_id = None
        self.filter_handles = []

    def _exchange(self, body):
        return self.client.exchange(body)

    def connect(self):
        ex = self._exchange(encode_connect(0, self.protocol, self.flags, self.baudrate, self.extension))
        r = ConnectResponse.parse(ex.response.body)
        if r.status: raise RuntimeError(f'connect failed: 0x{r.status:08x}')
        self.channel_id = r.value0
        return r

    def configure(self, values=CAN_CONFIG):
        if self.channel_id is None: raise RuntimeError('not connected')
        return [self._exchange(encode_config(0, self.extension, v, self.channel_id)) for v in values]

    def install_filters(self, filter_specs):
        if self.channel_id is None: raise RuntimeError('not connected')
        out=[]
        for kind, records in filter_specs:
            out.append(self._exchange(encode_filter(0, self.extension, kind, records)))
        self.filter_handles.extend(out)
        return out

    def write(self, messages):
        if self.channel_id is None: raise RuntimeError('not connected')
        return self._exchange(encode_write(0, self.extension, tuple(messages)))

    def disconnect(self):
        if self.channel_id is None: return None
        try:
            ex = self._exchange(encode_lifecycle(0, 3, self.extension))
            r = DisconnectResponse.parse(ex.response.body)
            if r.status: raise RuntimeError(f'disconnect failed: 0x{r.status:08x}')
            return r
        finally:
            self.channel_id = None
            self.filter_handles.clear()
