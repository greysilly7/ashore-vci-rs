// SPDX-FileCopyrightText: 2026 TopScan project contributors
// SPDX-License-Identifier: AGPL-3.0-only
#ifndef TOPSCAN_FFI_H
#define TOPSCAN_FFI_H
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
typedef struct FfiDriver FfiDriver;

/* Metadata returned alongside payload bytes by topscan_pass_thru_read_msg
 * (added in API revision 3; backward-compatible with revision 2 callers). */
typedef struct TopscanFfiMsgMeta {
    uint32_t protocol_id;
    uint32_t rx_status;
    uint32_t tx_flags;
    uint32_t timestamp;
    uint32_t extra_data_index;
    uint32_t data_len;
    uint32_t can_id;
} TopscanFfiMsgMeta;

unsigned topscan_api_revision(void);
/* Note: topscan_pass_thru_open currently binds SimulatedAdapter only and does
 * not open physical Bluetooth hardware. */
int topscan_pass_thru_open(const char*, FfiDriver**);
int topscan_pass_thru_read_version(FfiDriver*, unsigned char*, size_t, size_t*);
int topscan_pass_thru_connect(FfiDriver*, unsigned, unsigned, unsigned, unsigned, unsigned*);
int topscan_pass_thru_write(FfiDriver*, const unsigned char*, size_t, size_t*);
int topscan_pass_thru_read(FfiDriver*, unsigned char*, size_t, size_t*);
int topscan_pass_thru_read_msg(FfiDriver*, TopscanFfiMsgMeta*, unsigned char*, size_t, size_t*);
int topscan_pass_thru_disconnect(FfiDriver*);
int topscan_pass_thru_close(FfiDriver*);
size_t topscan_last_error(char*, size_t);
#ifdef __cplusplus
}
#endif
#endif
