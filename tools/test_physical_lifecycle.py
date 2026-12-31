#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 TopScan project contributors
# SPDX-License-Identifier: AGPL-3.0-only
from __future__ import annotations
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parents[1]))
from topscan.physical_lifecycle import LifecycleState, RestrictedLifecycleBackend, _status_value
from topscan.j2534 import Status, ProtocolId, ISO15765_BS
from topscan.protocol import encode_frame
from topscan.transport import TopScanClient

class MockTransport:
    def __init__(self): self.opened = False; self.writes = []; self.reads = []
    def open(self): self.opened = True
    def close(self): self.opened = False
    def write(self, data):
        self.writes.append(data)
        token = int.from_bytes(data[8:12], 'little')
        op = int.from_bytes(data[32:36], 'little') if len(data) >= 36 else int.from_bytes(data[16:20], 'little')
        if op == 2:
            body = (28).to_bytes(4,'little') + token.to_bytes(4,'little') + b'\0'*4 + b'\0'*4 + b'\0'*4 + (0x1234).to_bytes(4,'little') + (0x5678).to_bytes(4,'little')
        elif op == 3:
            body = (24).to_bytes(4,'little') + token.to_bytes(4,'little') + b'\0'*4 + b'\0'*4 + b'\0'*4 + b'\0'*4
        else: raise AssertionError(f'unexpected op {op}')
        self.reads.append(encode_frame(body))
    def read(self, timeout): return self.reads.pop(0) if self.reads else b''

def main():
    assert ProtocolId.ISO15765_PS == 0x8005
    assert ISO15765_BS == 0x1E
    assert Status.ERR_INVALID_IOCTL_PARAM_ID == 0x1E
    assert _status_value(0x1E) is Status.ERR_INVALID_IOCTL_PARAM_ID
    from topscan.diagnostic_session import STANDARD_CAN_CONFIG, STANDARD_ISO15765_CONFIG
    assert STANDARD_CAN_CONFIG[0].identifier == 1
    assert STANDARD_CAN_CONFIG[1].value == 0x060E
    assert STANDARD_ISO15765_CONFIG[-2].identifier == 0x1E
    t = MockTransport()
    b = RestrictedLifecycleBackend(TopScanClient(t))
    b.open()
    try:
        b.connect()
        raise AssertionError('vehicle safety guard failed')
    except RuntimeError as exc:
        assert "vehicle-disconnected" in str(exc)
    b.close()
    t = MockTransport()
    b = RestrictedLifecycleBackend(TopScanClient(t), vehicle_disconnected=True)
    assert b.state is LifecycleState.CLOSED
    try: b.disconnect(); raise AssertionError('disconnect before connect')
    except RuntimeError: pass
    b.open(); assert b.state is LifecycleState.OPEN
    ch = b.connect(); assert ch.channel_id == 0x1234 and b.state is LifecycleState.CONNECTED
    assert b.configure(0x8001, 0x100) == Status.STATUS_NOERROR
    assert len(t.writes[-1]) == 52
    try: b.write_msgs(); raise AssertionError('write enabled')
    except NotImplementedError: pass
    b.disconnect(); assert b.state is LifecycleState.OPEN and b.channel is None
    b.close(); assert b.state is LifecycleState.CLOSED and not t.opened
    from topscan.physical_lifecycle import PhysicalJ2534Backend
    t = MockTransport()
    p = PhysicalJ2534Backend(TopScanClient(t))
    p.open()
    mixed = p.connect(0x8007, 0x30000900, 33333)
    assert mixed.protocol_id == 0x8007
    p.disconnect()
    p.close()
    print('restricted physical lifecycle self-check: connect/disconnect/state gating ok')

if __name__ == '__main__': main()
