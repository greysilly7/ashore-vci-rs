# SPDX-FileCopyrightText: 2026 TopScan project contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Incremental parser for the LEGACY TopScan firmware-upgrade frame envelope.

NOTE: This module parses the legacy `0x55 0xAA` upgrade frame documented by
`TopkeyVciUpgradeUtil.assembleByte`. It is NOT the live RFCOMM diagnostic
protocol (`0xAAAA5555` + additive header sum + CRC32C).
"""

from __future__ import annotations

from dataclasses import dataclass
import argparse
import json
import re
from typing import Iterable


@dataclass(frozen=True)
class Frame:
    sequence: int
    payload: bytes
    checksum: int
    checksum_valid: bool
    raw: bytes

    @property
    def length(self) -> int:
        return len(self.payload)

    def as_dict(self) -> dict[str, object]:
        return {
            "sequence": self.sequence,
            "length": self.length,
            "payload": self.payload.hex(" "),
            "checksum": self.checksum,
            "checksum_valid": self.checksum_valid,
            "raw": self.raw.hex(" "),
        }


class FrameParser:
    """Parse frames from arbitrary RFCOMM read chunks."""

    def __init__(self, *, max_payload: int = 0xFFFF) -> None:
        self._buffer = bytearray()
        self.max_payload = max_payload

    def feed(self, data: bytes) -> list[Frame]:
        self._buffer.extend(data)
        frames: list[Frame] = []

        while True:
            start = self._buffer.find(b"\x55\xaa")
            if start < 0:
                # Keep a possible first sync byte split across reads.
                if self._buffer[-1:] == b"\x55":
                    del self._buffer[:-1]
                else:
                    self._buffer.clear()
                break
            if start:
                del self._buffer[:start]
            if len(self._buffer) < 6:
                break

            sequence = int.from_bytes(self._buffer[2:4], "big")
            length = int.from_bytes(self._buffer[4:6], "big")
            if length > self.max_payload:
                del self._buffer[:2]
                continue
            total = length + 7
            if len(self._buffer) < total:
                break

            raw = bytes(self._buffer[:total])
            del self._buffer[:total]
            checksum = raw[-1]
            expected = sum(raw[:-1]) & 0xFF
            frames.append(Frame(sequence, raw[6:-1], checksum, checksum == expected, raw))

        return frames


_HEX_LOG = re.compile(r"\bhex=(?P<hex>[0-9a-fA-F ]+)")


def parse_hex_log(lines: Iterable[str]) -> list[Frame]:
    parser = FrameParser()
    frames: list[Frame] = []
    for line in lines:
        match = _HEX_LOG.search(line)
        if match:
            frames.extend(parser.feed(bytes.fromhex(match.group("hex"))))
    return frames


def main() -> int:
    argument_parser = argparse.ArgumentParser(description=__doc__)
    argument_parser.add_argument("capture", help="binary capture or RFCOMM monitor log")
    args = argument_parser.parse_args()
    data = open(args.capture, "rb").read()
    if b"hex=" in data:
        frames = parse_hex_log(data.decode(errors="replace").splitlines())
    else:
        frames = FrameParser().feed(data)
    for frame in frames:
        print(json.dumps(frame.as_dict(), sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
