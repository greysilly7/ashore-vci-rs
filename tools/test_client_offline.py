#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 TopScan project contributors
# SPDX-License-Identifier: AGPL-3.0-only
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[1]))

from topscan.device_info import decode_identification, decode_version
from topscan.obd import (
    coolant_temperature, decode_coolant_temperature, decode_rpm,
    decode_supported_pids, decode_trouble_codes, decode_vehicle_speed,
    decode_vin, engine_rpm, request, stored_trouble_codes, supported_pids,
    vehicle_speed, vin,
)
from topscan.protocol import NativeFrame, NativeFrameStream, encode_frame, parse_frame
from topscan.transport import TopScanClient


class FakeTransport:
    def __init__(self, response: bytes) -> None:
        self.response = response
        self.writes: list[bytes] = []
        self.opened = False

    def open(self) -> None: self.opened = True
    def close(self) -> None: self.opened = False
    def write(self, data: bytes) -> None: self.writes.append(data)
    def read(self, timeout: float) -> bytes: return self.response


def main() -> None:
    body = (20).to_bytes(4, "little") + b"\0" * 4 + b"\xff" * 4 + b"\0" * 4 + (0x0B).to_bytes(4, "little")
    response_payload = (100).to_bytes(4, "little") + (0x12345678).to_bytes(4, "little") + b"\xff" * 4 + b"\0" * 8
    response_payload += b"TopVciV2.1 Aug 27 2026 V1.63\0".ljust(80, b"\0")
    transport = FakeTransport(encode_frame(response_payload))
    client = TopScanClient(transport, timeout=0.1)
    client.open()
    exchange = client.exchange(body, token=0x12345678)
    assert exchange.response.token == 0x12345678
    assert decode_version(exchange.response).firmware_version == "TopVciV2.1 Aug 27 2026 V1.63"
    client.close()
    assert len(transport.writes) == 1

    stream = NativeFrameStream()
    raw = encode_frame(body[:4] + (1).to_bytes(4, "little") + body[8:])
    assert stream.feed(raw[:7]) == []
    assert parse_frame(stream.feed(raw[7:])[0].raw).token == 1

    ident = NativeFrame(1, (36).to_bytes(4, "little") + b"\0" * 16 + b"AD900:SAE J2534\0", b"")
    assert decode_identification(ident) == "AD900:SAE J2534"

    assert supported_pids().can_payload == bytes.fromhex("02 01 00 00 00 00 00 00")
    assert vin().can_payload == bytes.fromhex("02 09 02 00 00 00 00 00")
    assert engine_rpm().service == 1 and coolant_temperature().pid == 5
    assert vehicle_speed().pid == 0x0D and stored_trouble_codes().pid is None
    assert request(1, 0).can_payload[0] == 2
    assert decode_supported_pids(bytes.fromhex("06 41 00 ff 1b 00 00")) == (1, 2, 3, 4, 5, 6, 7, 8, 12, 13, 15, 16)
    assert decode_vin(bytes.fromhex("49 02 01 31 48 47 43 4d 38 32 36 33 33 41 30 30 34 33 35 32")) == "1HGCM82633A004352"
    assert decode_rpm(bytes.fromhex("04 41 0c 1a f8")) == 1726.0
    assert decode_coolant_temperature(bytes.fromhex("03 41 05 7b")) == 83
    assert decode_vehicle_speed(bytes.fromhex("03 41 0d 40")) == 64
    assert decode_trouble_codes(bytes.fromhex("05 43 03 01 00 00")) == ("P0301",)
    print("offline client and OBD self-check: ok")


if __name__ == "__main__":
    main()
