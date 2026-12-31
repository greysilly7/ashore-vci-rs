# SPDX-FileCopyrightText: 2026 TopScan project contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Bounded public-API physical smoke test; vehicle-specific request stays here."""
import sys
import time
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parents[1]))
from topscan.j2534 import J2534Driver, PassThruMsg, ProtocolId, PASS_FILTER, SET_CONFIG, Status
from topscan.macos import MacOSRFCOMMTransport
from topscan.physical_lifecycle import PhysicalJ2534Backend
from topscan.transport import TopScanClient


def main() -> None:
    if len(sys.argv) not in (3, 4) or sys.argv[1] != "--vehicle-connected-authorized":
        raise SystemExit(f"usage: {sys.argv[0]} --vehicle-connected-authorized BLUETOOTH_ADDRESS [--passive-only]")
    passive_only = len(sys.argv) == 4 and sys.argv[3] == "--passive-only"
    pins = 0x060E if passive_only else 0x0C0D
    transport = MacOSRFCOMMTransport(sys.argv[2])
    driver = J2534Driver(PhysicalJ2534Backend(TopScanClient(transport), allow_write=not passive_only))
    status, device = driver.PassThruOpen()
    assert status == Status.STATUS_NOERROR and device is not None
    channel = None
    try:
        status, _ = driver.PassThruReadVersion(device)
        print(f"VERSION status={status.name} error={driver.last_error}")
        if status != Status.STATUS_NOERROR:
            return
        status, channel = driver.PassThruConnect(device, ProtocolId.ISO15765_PS, 0x20000900, 500000)
        print(f"CONNECT status={status.name} channel={channel} error={driver.last_error}")
        assert status == Status.STATUS_NOERROR and channel is not None
        config = [(0x8001, pins), (0x8000, 1), (0x10021, 1), (0x000A, 0), (0x10000, 4)]
        status, _ = driver.PassThruIoctl(channel, SET_CONFIG, config)
        assert status == Status.STATUS_NOERROR
        zero = PassThruMsg(ProtocolId.CAN_PS, b"\0\0\0\0")
        status, filter_id = driver.PassThruStartMsgFilter(channel, PASS_FILTER, zero, zero)
        assert status == Status.STATUS_NOERROR and filter_id is not None
        for _ in range(10):
            status, records = driver.PassThruReadMsgs(channel, 100, 0)
            if status == Status.ERR_FAILED and getattr(backend, "last_exchange", None):
                print(f"PASSIVE_RAW={backend.last_exchange.response.payload.hex()}")
            if records:
                break
        if not passive_only:
            request = PassThruMsg(ProtocolId.ISO15765, b"\0\0\x07\xdf\x01\0", tx_flags=0x40)
            status, count = driver.PassThruWriteMsgs(channel, [request], 1000)
            print(f"WRITE status={status.name} count={count}")
            for _ in range(10):
                status, records = driver.PassThruReadMsgs(channel, 100, 1000)
                print(f"READ status={status.name} records={len(records)}")
                if records:
                    break
                time.sleep(0.1)
    finally:
        if channel is not None:
            print(f"DISCONNECT status={driver.PassThruDisconnect(channel).name}")
        print(f"CLOSE status={driver.PassThruClose(device).name}")


if __name__ == "__main__":
    main()
