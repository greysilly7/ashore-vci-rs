// SPDX-FileCopyrightText: 2026 TopScan project contributors
// SPDX-License-Identifier: AGPL-3.0-only
#include "../include/j2534.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

int main(void) {
    J2534_ID device = 0, channel = 0, filter = 0;
    char firmware[256], dll[256], api[256];
    PASSTHRU_MSG msg = {0}, mask = {0}, pattern = {0};
    uint32_t count = 1;

    assert(PassThruOpen(NULL, &device) == STATUS_NOERROR);
    assert(PassThruReadVersion(device, firmware, dll, api) == STATUS_NOERROR);
    assert(strcmp(api, "04.04") == 0);
    assert(PassThruConnect(device, ISO15765, 0, 500000, &channel) == STATUS_NOERROR);
    msg.ProtocolID = ISO15765; msg.DataSize = 3;
    msg.Data[0] = 0x02; msg.Data[1] = 0x01; msg.Data[2] = 0x00;
    mask.ProtocolID = pattern.ProtocolID = ISO15765;
    mask.DataSize = pattern.DataSize = 4;
    memset(mask.Data, 0xff, 4);
    pattern.Data[0] = 0x00; pattern.Data[1] = 0x00;
    assert(PassThruStartMsgFilter(channel, PASS_FILTER, &mask, &pattern, NULL, &filter) == STATUS_NOERROR);
    assert(PassThruWriteMsgs(channel, &msg, &count, 100) == STATUS_NOERROR && count == 1);
    count = 1;
    assert(PassThruReadMsgs(channel, &msg, &count, 0) == ERR_BUFFER_EMPTY && count == 0);
    assert(PassThruStopMsgFilter(channel, filter) == STATUS_NOERROR);
    assert(PassThruDisconnect(channel) == STATUS_NOERROR);
    assert(PassThruClose(device) == STATUS_NOERROR);
    puts("native J2534 public-interface self-check: ok");
    return 0;
}
