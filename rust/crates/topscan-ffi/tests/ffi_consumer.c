// SPDX-FileCopyrightText: 2026 TopScan project contributors
// SPDX-License-Identifier: AGPL-3.0-only
#include "../include/topscan_ffi.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

static void expect_write(FfiDriver *d, const unsigned char *msg, size_t len) {
    size_t count = 0;
    assert(topscan_pass_thru_write(d, msg, len, &count) == 0);
    assert(count == 1);
}

static size_t expect_read(FfiDriver *d, unsigned char *buf, size_t cap) {
    size_t n = 0;
    assert(topscan_pass_thru_read(d, buf, cap, &n) == 0);
    return n;
}

int main(void) {
    FfiDriver *d = NULL;
    unsigned int ch = 0;
    unsigned char buf[256];
    unsigned char small[4];
    size_t n = 0;

    /* Null pointer checks on documented nullable paths */
    assert(topscan_pass_thru_open(NULL, &d) == 10);
    assert(topscan_pass_thru_open("simulator", NULL) == 10);
    assert(topscan_pass_thru_disconnect(NULL) == 10);
    assert(topscan_pass_thru_close(NULL) == 10);

    assert(topscan_pass_thru_open("simulator", &d) == 0 && d != NULL);
    assert(topscan_pass_thru_read_version(d, small, sizeof small, &n) == 12 && n == 120);
    assert(topscan_pass_thru_read_version(d, buf, sizeof buf, &n) == 0 && n == 120);

    /* Disconnected write/read rejected */
    unsigned char pid00[] = {0x00, 0x00, 0x07, 0xdf, 0x01, 0x00};
    size_t cnt = 0;
    assert(topscan_pass_thru_write(d, pid00, sizeof pid00, &cnt) == 10);
    assert(topscan_pass_thru_read(d, buf, sizeof buf, &n) == 10);

    /* Active ISO15765 with silent flag 0x20000900 accepts write but yields NO reply */
    assert(topscan_pass_thru_connect(d, 0x8005, 0x20000900, 500000, 7, &ch) == 0 && ch != 0);
    expect_write(d, pid00, sizeof pid00);
    assert(expect_read(d, buf, sizeof buf) == 0);
    assert(topscan_pass_thru_disconnect(d) == 0);

    /* Active ISO15765 with default flags 0x00000900 */
    assert(topscan_pass_thru_connect(d, 0x8005, 0x00000900, 500000, 9, &ch) == 0 && ch != 0);

    /* Functional PID 00: TX indication first (FIFO), then exact 10B positive response */
    expect_write(d, pid00, sizeof pid00);
    n = expect_read(d, buf, sizeof buf);
    assert(n == 4 && memcmp(buf, "\x00\x00\x07\xdf", 4) == 0);

    /* Undersized output buffer reports required length=10 and preserves FIFO head for retry */
    assert(topscan_pass_thru_read(d, small, sizeof small, &n) == 12 && n == 10);
    n = expect_read(d, buf, sizeof buf);
    assert(n == 10);
    assert(memcmp(buf, "\x00\x00\x07\xe8\x41\x00\xbe\x7f\xb8\x13", 10) == 0);

    /* Wrong physical address (0x7e8 response ID) produces TX indication only, NO ECU reply */
    unsigned char wrong_coolant[] = {0x00, 0x00, 0x07, 0xe8, 0x01, 0x05};
    expect_write(d, wrong_coolant, sizeof wrong_coolant);
    n = expect_read(d, buf, sizeof buf);
    assert(n == 4 && memcmp(buf, "\x00\x00\x07\xe8", 4) == 0);
    assert(expect_read(d, buf, sizeof buf) == 0);

    /* Correct physical address (0x7e0 -> 0x7e8) coolant temperature: 90C -> 0x82 */
    unsigned char coolant[] = {0x00, 0x00, 0x07, 0xe0, 0x01, 0x05};
    expect_write(d, coolant, sizeof coolant);
    n = expect_read(d, buf, sizeof buf);
    assert(n == 4 && memcmp(buf, "\x00\x00\x07\xe0", 4) == 0);
    n = expect_read(d, buf, sizeof buf);
    assert(n == 7 && memcmp(buf, "\x00\x00\x07\xe8\x41\x05\x82", 7) == 0);

    /* Correct physical address (0x7e0 -> 0x7e8) RPM: 1800 rpm -> 7200 = 0x1c20 */
    unsigned char rpm[] = {0x00, 0x00, 0x07, 0xe0, 0x01, 0x0c};
    expect_write(d, rpm, sizeof rpm);
    n = expect_read(d, buf, sizeof buf);
    assert(n == 4 && memcmp(buf, "\x00\x00\x07\xe0", 4) == 0);
    n = expect_read(d, buf, sizeof buf);
    assert(n == 8 && memcmp(buf, "\x00\x00\x07\xe8\x41\x0c\x1c\x20", 8) == 0);

    /* Mode 03 stored DTC (ISO15765 count-prefixed: [0x43, 0x01, 0x01, 0x33]) */
    unsigned char dtc[] = {0x00, 0x00, 0x07, 0xdf, 0x03};
    expect_write(d, dtc, sizeof dtc);
    n = expect_read(d, buf, sizeof buf);
    assert(n == 4 && memcmp(buf, "\x00\x00\x07\xdf", 4) == 0);
    n = expect_read(d, buf, sizeof buf);
    assert(n == 8 && memcmp(buf, "\x00\x00\x07\xe8\x43\x01\x01\x33", 8) == 0);

    /* Mode 09 PID 02 VIN: TX_IND (0x09), START_OF_MESSAGE (0x02), reassembled 24B VIN (0x00) */
    assert(topscan_api_revision() == 3);
    TopscanFfiMsgMeta meta;
    unsigned char vin[] = {0x00, 0x00, 0x07, 0xdf, 0x09, 0x02};
    expect_write(d, vin, sizeof vin);
    memset(&meta, 0, sizeof meta);
    assert(topscan_pass_thru_read_msg(d, &meta, buf, sizeof buf, &n) == 0);
    assert(n == 4 && meta.rx_status == 0x09 && meta.can_id == 0x7df);
    memset(&meta, 0, sizeof meta);
    assert(topscan_pass_thru_read_msg(d, &meta, buf, sizeof buf, &n) == 0);
    assert(n == 4 && meta.rx_status == 0x02 && meta.can_id == 0x7e8 && meta.extra_data_index == 24);
    memset(&meta, 0, sizeof meta);
    assert(topscan_pass_thru_read_msg(d, &meta, buf, sizeof buf, &n) == 0);
    assert(n == 24 && meta.rx_status == 0x00 && meta.can_id == 0x7e8 && meta.data_len == 24);
    assert(memcmp(buf, "\x00\x00\x07\xe8\x49\x02\x01", 7) == 0);
    assert(memcmp(buf + 7, "1HGCM82633A004352", 17) == 0);

    /* Stale handle checks after disconnect */
    assert(topscan_pass_thru_disconnect(d) == 0);
    assert(topscan_pass_thru_write(d, pid00, sizeof pid00, &cnt) == 10);
    assert(topscan_pass_thru_read(d, buf, sizeof buf, &n) == 10);
    assert(topscan_pass_thru_disconnect(d) == 7);
    assert(topscan_pass_thru_close(d) == 0);

    printf("ffi semantic consumer: all assertions passed\n");
    return 0;
}
