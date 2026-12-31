#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 TopScan project contributors
# SPDX-License-Identifier: AGPL-3.0-only
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[1]))
from topscan.j2534 import (
    CAN, CLEAR_RX_BUFFER, ERR_INVALID_CHANNEL_ID, ERR_NOT_SUPPORTED,
    GET_CONFIG, ISO15765, PASS_FILTER, PassThruMsg, ProtocolId, SimulatedBackend,
    Status, J2534Driver, BluetoothVersionBackend,
)


def main() -> None:
    driver = J2534Driver(SimulatedBackend())
    status, device = driver.PassThruOpen()
    assert status == Status.STATUS_NOERROR and device == 1
    assert driver.PassThruReadVersion(device)[1][0].startswith("TopVciV2.1")
    status, channel = driver.PassThruConnect(device, ISO15765, 0, 500000)
    assert status == Status.STATUS_NOERROR and channel is not None
    message = PassThruMsg(ISO15765, bytes.fromhex("02 01 00"))
    assert driver.PassThruWriteMsgs(channel, [message], 100)[1] == 1
    assert driver.PassThruReadMsgs(channel, 1, 0)[0] == Status.ERR_BUFFER_EMPTY
    assert driver.PassThruStartMsgFilter(channel, PASS_FILTER, message, message)[0] == Status.STATUS_NOERROR
    assert driver.PassThruIoctl(channel, GET_CONFIG, {})[0] == Status.STATUS_NOERROR
    assert driver.PassThruIoctl(channel, CLEAR_RX_BUFFER)[0] == Status.STATUS_NOERROR
    assert driver.PassThruDisconnect(channel) == Status.STATUS_NOERROR
    assert driver.PassThruClose(device) == Status.STATUS_NOERROR

    driver = J2534Driver(SimulatedBackend())
    assert driver.PassThruOpen()[0] == Status.STATUS_NOERROR
    assert driver.PassThruConnect(1, 0xFFFF, 0, 500000)[0] == Status.ERR_INVALID_PROTOCOL_ID
    assert driver.PassThruReadMsgs(99, 1, 0)[0] == Status.ERR_INVALID_CHANNEL_ID
    assert driver.PassThruClose(1) == Status.STATUS_NOERROR

    class VersionOnly:
        def open(self): pass
        def close(self): pass
        def version(self): raise AssertionError("live transport not used in offline test")

    bluetooth_driver = J2534Driver(BluetoothVersionBackend(VersionOnly()))
    assert bluetooth_driver.PassThruOpen()[0] == Status.STATUS_NOERROR
    assert bluetooth_driver.PassThruConnect(1, CAN, 0, 500000)[0] == Status.ERR_NOT_SUPPORTED
    assert bluetooth_driver.PassThruClose(1) == Status.STATUS_NOERROR
    print("J2534 API self-check: ok")


if __name__ == "__main__":
    main()
