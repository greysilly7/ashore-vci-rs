# SPDX-FileCopyrightText: 2026 TopScan project contributors
# SPDX-License-Identifier: AGPL-3.0-only
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parents[1]))
from topscan.read_response import ReadResponse, ERR_BUFFER_EMPTY

def main():
    empty = (24).to_bytes(4,'little') + (1).to_bytes(4,'little') + (2).to_bytes(4,'little') + ERR_BUFFER_EMPTY.to_bytes(4,'little') + b'\0'*8
    r = ReadResponse.parse(empty)
    assert r.kind == 'buffer-empty' and r.status == ERR_BUFFER_EMPTY
    ack = (20).to_bytes(4,'little') + b'\0'*16
    ack24 = (24).to_bytes(4, 'little') + b'\0' * 20
    assert ReadResponse.parse(ack24).kind == 'ack-or-unknown'
    assert ReadResponse.parse(ack).kind == 'ack-or-unknown'
    print('read response semantics self-check: ok')
if __name__ == '__main__': main()
