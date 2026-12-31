# SPDX-FileCopyrightText: 2026 TopScan project contributors
# SPDX-License-Identifier: AGPL-3.0-only
from topscan_frame import FrameParser, parse_hex_log


def test_split_and_checksum() -> None:
    # seq=1, payload=f0, additive checksum over header and payload.
    raw = bytes.fromhex("55 aa 00 01 00 01 f0 f1")
    parser = FrameParser()
    assert parser.feed(raw[:3]) == []
    frame = parser.feed(raw[3:])[0]
    assert frame.sequence == 1
    assert frame.payload == b"\xf0"
    assert frame.checksum == 0xF1
    assert frame.checksum_valid


def test_bad_checksum_is_reported() -> None:
    frame = FrameParser().feed(bytes.fromhex("55 aa 00 02 00 01 f0 00"))[0]
    assert frame.sequence == 2
    assert not frame.checksum_valid


def test_monitor_log_parser() -> None:
    lines = ["RFCOMM_DATA channel=1 len=8 hex=55 aa 00 03 00 01 f0 f3"]
    assert parse_hex_log(lines)[0].sequence == 3


if __name__ == "__main__":
    test_split_and_checksum()
    test_bad_checksum_is_reported()
    test_monitor_log_parser()
    print("topscan_frame self-check: ok")
