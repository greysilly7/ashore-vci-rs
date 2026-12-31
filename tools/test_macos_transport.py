# SPDX-FileCopyrightText: 2026 TopScan project contributors
# SPDX-License-Identifier: AGPL-3.0-only
import os
import stat
import sys
import tempfile
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parents[1]))
from topscan.macos import MacOSRFCOMMTransport
from topscan.protocol import encode_frame


def main():
    with tempfile.TemporaryDirectory() as d:
        bridge = Path(d) / "bridge.py"
        bridge.write_text("""#!/usr/bin/env python3
import os, struct, sys
os.write(1, b'\\0\\0\\0\\0')
while True:
    h=os.read(0,4)
    if not h: break
    n=struct.unpack('<I',h)[0]; body=os.read(0,n)
    os.write(1, struct.pack('<I',len(body)))
    os.write(1, body[:3]); os.write(1, body[3:])
""")
        bridge.chmod(bridge.stat().st_mode | stat.S_IXUSR)
        transport = MacOSRFCOMMTransport("test", bridge=bridge)
        transport.open()
        frame = encode_frame((20).to_bytes(4, "little") + (7).to_bytes(4, "little") + b"\0" * 12)
        transport.write(frame)
        assert transport.read(1) == frame
        transport.close()
    print("persistent transport lifecycle self-check: fragmented binary exchange ok")


if __name__ == "__main__":
    main()
