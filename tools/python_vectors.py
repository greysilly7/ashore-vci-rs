#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 TopScan project contributors
# SPDX-License-Identifier: AGPL-3.0-only
import json, sys, struct
sys.path.insert(0, sys.argv[1])
from topscan.lifecycle import encode_connect, encode_lifecycle
from topscan.diagnostic_session import encode_read
from topscan.protocol import encode_frame
from topscan.configuration import ChannelConfig, Filter
from topscan.write_messages import WriteMessage, encode_write
msg = WriteMessage(0x8004, 0, 0, 7, 2, 0, b'\x01\x02')
ident = struct.pack('<III', 44, 0x11223344, 0xffffffff) + b'\0' * 8 + b'J2534-1:ArtiDiag VCI' + b'\0' * 4
v = {
 'version': encode_frame(struct.pack('<II8sI',20,0x11223344,b'\xff'*4+b'\0'*4,11)).hex(),
 'connect': encode_frame(encode_connect(0x11223344,0x8005,0x20000900,500000,0x55667788)).hex(),
 'identification': encode_frame(ident).hex(),
 'disconnect': encode_frame(encode_lifecycle(0x11223344,3,0x55667788)).hex(),
 'read': encode_frame(encode_read(0x11223344,0x55667788,100,0)).hex(),
 'config': encode_frame(struct.pack('<IIIIIIII',32,0x11223344,0x55667788,1,0x8001,0x060e,0,0)).hex(),
 'filter': encode_frame(Filter(0x11223344,0x55667788,1,()).encode()).hex(),
 'write': encode_frame(encode_write(0x11223344,0x55667788,(msg,))).hex(),
}
print(json.dumps(v, sort_keys=True))
