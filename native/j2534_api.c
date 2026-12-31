// SPDX-FileCopyrightText: 2026 TopScan project contributors
// SPDX-License-Identifier: AGPL-3.0-only
#include "../include/j2534.h"
#include <stdio.h>
#include <string.h>

static int g_open;
static J2534_ID g_channel;
static uint32_t g_protocol;
static J2534_ID g_next_filter = 1;
static unsigned char g_filters[256];
static char g_error[256];

static J2534_STATUS fail(J2534_STATUS status, const char *message) {
    snprintf(g_error, sizeof g_error, "%s", message);
    return status;
}
static int valid_channel(J2534_ID id) { return g_open && g_channel && id == g_channel; }

PT_EXPORT J2534_STATUS PTAPI PassThruOpen(void *name, J2534_ID *device) {
    (void)name;
    if (!device) return fail(ERR_NULL_PARAMETER, "device ID is null");
    if (g_open) return fail(ERR_DEVICE_IN_USE, "device already open");
    g_open = 1; g_channel = 0; g_next_filter = 1; memset(g_filters, 0, sizeof g_filters);
    *device = 1; g_error[0] = 0; return STATUS_NOERROR;
}
PT_EXPORT J2534_STATUS PTAPI PassThruClose(J2534_ID device) {
    if (!g_open || device != 1) return fail(ERR_INVALID_DEVICE_ID, "invalid device ID");
    if (g_channel) return fail(ERR_DEVICE_IN_USE, "channel remains open");
    g_open = 0; return STATUS_NOERROR;
}
PT_EXPORT J2534_STATUS PTAPI PassThruConnect(J2534_ID device, uint32_t protocol, uint32_t flags,
                                             uint32_t baud, J2534_ID *channel) {
    (void)flags; (void)baud;
    if (!g_open || device != 1) return fail(ERR_INVALID_DEVICE_ID, "invalid device ID");
    if (!channel) return fail(ERR_NULL_PARAMETER, "channel ID is null");
    if (protocol < J1850VPW || protocol > SCI_B_TRANS) return fail(ERR_INVALID_PROTOCOL_ID, "invalid protocol ID");
    if (g_channel) return fail(ERR_CHANNEL_IN_USE, "channel already open");
    g_protocol = protocol; g_channel = 1; *channel = 1; return STATUS_NOERROR;
}
PT_EXPORT J2534_STATUS PTAPI PassThruDisconnect(J2534_ID channel) {
    if (!valid_channel(channel)) return fail(ERR_INVALID_CHANNEL_ID, "invalid channel ID");
    g_channel = 0; memset(g_filters, 0, sizeof g_filters); return STATUS_NOERROR;
}
PT_EXPORT J2534_STATUS PTAPI PassThruReadVersion(J2534_ID device, char *firmware, char *dll, char *api) {
    if (!g_open || device != 1) return fail(ERR_INVALID_DEVICE_ID, "invalid device ID");
    if (!firmware || !dll || !api) return fail(ERR_NULL_PARAMETER, "version output is null");
    snprintf(firmware, 256, "TopVciV2.1 Aug 27 2026 V1.63");
    snprintf(dll, 256, "topscan-j2534"); snprintf(api, 256, "%s", J2534_API_VERSION);
    return STATUS_NOERROR;
}
PT_EXPORT J2534_STATUS PTAPI PassThruReadMsgs(J2534_ID channel, PASSTHRU_MSG *msg, uint32_t *count, uint32_t timeout) {
    (void)timeout;
    if (!valid_channel(channel)) return fail(ERR_INVALID_CHANNEL_ID, "invalid channel ID");
    if (!count || !msg) return fail(ERR_NULL_PARAMETER, "message argument is null");
    *count = 0; return fail(ERR_BUFFER_EMPTY, "receive buffer is empty");
}
PT_EXPORT J2534_STATUS PTAPI PassThruWriteMsgs(J2534_ID channel, PASSTHRU_MSG *msg, uint32_t *count, uint32_t timeout) {
    (void)timeout;
    if (!valid_channel(channel)) return fail(ERR_INVALID_CHANNEL_ID, "invalid channel ID");
    if (!msg || !count || *count == 0) return fail(ERR_NULL_PARAMETER, "message argument is empty");
    for (uint32_t i = 0; i < *count; ++i)
        if (msg[i].ProtocolID != g_protocol) return fail(ERR_MSG_PROTOCOL_ID, "message protocol mismatch");
    return STATUS_NOERROR;
}
PT_EXPORT J2534_STATUS PTAPI PassThruStartMsgFilter(J2534_ID channel, uint32_t type, PASSTHRU_MSG *mask,
                                                    PASSTHRU_MSG *pattern, PASSTHRU_MSG *flow, J2534_ID *filter) {
    if (!valid_channel(channel)) return fail(ERR_INVALID_CHANNEL_ID, "invalid channel ID");
    if (!mask || !pattern || !filter) return fail(ERR_NULL_PARAMETER, "filter argument is null");
    if (type != PASS_FILTER && type != BLOCK_FILTER && type != FLOW_CONTROL_FILTER)
        return fail(ERR_INVALID_FLAGS, "invalid filter type");
    if (type == FLOW_CONTROL_FILTER && !flow) return fail(ERR_NULL_PARAMETER, "flow message is null");
    if (g_next_filter >= 256) return fail(ERR_EXCEEDED_LIMIT, "filter limit exceeded");
    *filter = g_next_filter++; g_filters[*filter] = 1; return STATUS_NOERROR;
}
PT_EXPORT J2534_STATUS PTAPI PassThruStopMsgFilter(J2534_ID channel, J2534_ID filter) {
    if (!valid_channel(channel)) return fail(ERR_INVALID_CHANNEL_ID, "invalid channel ID");
    if (filter == 0 || filter >= 256 || !g_filters[filter]) return fail(ERR_INVALID_FILTER_ID, "invalid filter ID");
    g_filters[filter] = 0; return STATUS_NOERROR;
}
PT_EXPORT J2534_STATUS PTAPI PassThruGetLastError(char *description) {
    if (!description) return ERR_NULL_PARAMETER;
    snprintf(description, 256, "%s", g_error); return STATUS_NOERROR;
}
PT_EXPORT J2534_STATUS PTAPI PassThruIoctl(J2534_ID channel, uint32_t ioctl, void *input, void *output) {
    (void)input; (void)output;
    if (!valid_channel(channel)) return fail(ERR_INVALID_CHANNEL_ID, "invalid channel ID");
    if (ioctl == CLEAR_RX_BUFFER || ioctl == CLEAR_TX_BUFFER || ioctl == GET_CONFIG || ioctl == SET_CONFIG)
        return STATUS_NOERROR;
    return fail(ERR_INVALID_IOCTL_ID, "unsupported IOCTL");
}
PT_EXPORT J2534_STATUS PTAPI PassThruStartPeriodicMsg(J2534_ID channel, PASSTHRU_MSG *msg, J2534_ID *id, uint32_t interval) {
    (void)msg; (void)id; (void)interval;
    if (!valid_channel(channel)) return fail(ERR_INVALID_CHANNEL_ID, "invalid channel ID");
    return fail(ERR_NOT_SUPPORTED, "periodic messages are not implemented");
}
PT_EXPORT J2534_STATUS PTAPI PassThruStopPeriodicMsg(J2534_ID channel, J2534_ID id) {
    (void)id;
    if (!valid_channel(channel)) return fail(ERR_INVALID_CHANNEL_ID, "invalid channel ID");
    return fail(ERR_NOT_SUPPORTED, "periodic messages are not implemented");
}
