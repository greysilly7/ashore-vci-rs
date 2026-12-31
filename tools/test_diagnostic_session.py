# SPDX-FileCopyrightText: 2026 TopScan project contributors
# SPDX-License-Identifier: AGPL-3.0-only
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parents[1]))
from topscan.diagnostic_session import *
from topscan.write_messages import WriteMessage

def main():
    e = 0x12345678
    c = encode_config(1, e, ConfigValue(0x0900, 500000))
    assert len(c) == 32 and int.from_bytes(c[8:12], 'little') == e
    assert tuple((x.identifier, x.value) for x in SW_ISO15765_MIXED_CONFIG) == (
        (0x0900, 33333), (0x8001, 0x100), (0x8000, 1),
        (0x10021, 1), (0xA, 0), (0x10000, 4),
    )
    r1 = bytes(40); r3 = (bytes(40), bytes(40), bytes(40))
    f1 = encode_filter(1, e, 1, (bytes(40), bytes(40)))
    f3 = encode_filter(1, e, 3, r3)
    assert len(f1) == 104 and len(f3) == 144
    read = encode_read(1, e, 100, 250)
    assert int.from_bytes(read[24:28], 'little') == 250
    s = DiagnosticSession(object(), extension=e)
    assert s.extension == e and s.channel_id is None
    print('diagnostic session codec self-check: ok')

if __name__ == '__main__': main()
