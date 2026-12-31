# SPDX-FileCopyrightText: 2026 TopScan project contributors
# SPDX-License-Identifier: AGPL-3.0-only
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class ObdRequest:
    service: int
    pid: int | None
    can_payload: bytes


def request(service: int, pid: int | None = None) -> ObdRequest:
    if not 0 <= service <= 0xFF or (pid is not None and not 0 <= pid <= 0xFF):
        raise ValueError("service and PID must fit one byte")
    payload = bytes([2 if pid is not None else 1, service] + ([] if pid is None else [pid]))
    return ObdRequest(service, pid, payload + bytes(8 - len(payload)))


def supported_pids() -> ObdRequest:
    return request(0x01, 0x00)


def vin() -> ObdRequest:
    return request(0x09, 0x02)


def engine_rpm() -> ObdRequest:
    return request(0x01, 0x0C)


def coolant_temperature() -> ObdRequest:
    return request(0x01, 0x05)


def vehicle_speed() -> ObdRequest:
    return request(0x01, 0x0D)


def stored_trouble_codes() -> ObdRequest:
    return request(0x03)


def _response(data: bytes, service: int, pid: int | None = None) -> bytes:
    data = bytes(data)
    if data and data[0] <= 0x10 and len(data) >= data[0] + 1:
        data = data[1:1 + data[0]]
    expected = service + 0x40
    if not data or data[0] != expected or (pid is not None and len(data) < 2 or (pid is not None and data[1] != pid)):
        raise ValueError("unexpected OBD response")
    return data


def decode_supported_pids(data: bytes) -> tuple[int, ...]:
    payload = _response(data, 0x01, 0x00)
    if len(payload) < 6:
        raise ValueError("supported-PID response is truncated")
    bitmap = int.from_bytes(payload[2:6], "big")
    return tuple(pid for pid in range(1, 33) if bitmap & (1 << (32 - pid)))


def decode_vin(data: bytes) -> str:
    payload = _response(data, 0x09, 0x02)
    value = payload[3:].split(b"\0", 1)[0].decode("ascii", "strict")
    if len(value) != 17:
        raise ValueError("VIN must contain 17 characters")
    return value


def decode_rpm(data: bytes) -> float:
    payload = _response(data, 0x01, 0x0C)
    if len(payload) < 4:
        raise ValueError("RPM response is truncated")
    return ((payload[2] << 8) | payload[3]) / 4.0


def decode_coolant_temperature(data: bytes) -> int:
    payload = _response(data, 0x01, 0x05)
    if len(payload) < 3:
        raise ValueError("coolant response is truncated")
    return payload[2] - 40


def decode_vehicle_speed(data: bytes) -> int:
    payload = _response(data, 0x01, 0x0D)
    if len(payload) < 3:
        raise ValueError("speed response is truncated")
    return payload[2]


def decode_trouble_codes(data: bytes) -> tuple[str, ...]:
    payload = _response(data, 0x03)
    if (len(payload) - 1) % 2:
        raise ValueError("DTC response has an incomplete code")
    result: list[str] = []
    prefixes = "PCBU"
    for index in range(1, len(payload), 2):
        first, second = payload[index:index + 2]
        if first == 0 and second == 0:
            continue
        result.append(f"{prefixes[(first >> 6) & 3]}{(first >> 4) & 3:X}{first & 0xF:X}{second:02X}")
    return tuple(result)
