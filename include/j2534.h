// SPDX-FileCopyrightText: 2026 TopScan project contributors
// SPDX-License-Identifier: AGPL-3.0-only
#ifndef TOPSCAN_J2534_H
#define TOPSCAN_J2534_H

#include <stdint.h>

#ifdef _WIN32
#define PTAPI __stdcall
#define PT_EXPORT __declspec(dllexport)
#else
#define PTAPI
#define PT_EXPORT __attribute__((visibility("default")))
#endif

typedef uint32_t J2534_STATUS;
typedef uint32_t J2534_ID;

#define STATUS_NOERROR 0x00
#define ERR_NOT_SUPPORTED 0x01
#define ERR_INVALID_CHANNEL_ID 0x02
#define ERR_INVALID_PROTOCOL_ID 0x03
#define ERR_NULL_PARAMETER 0x04
#define ERR_INVALID_IOCTL_VALUE 0x05
#define ERR_INVALID_FLAGS 0x06
#define ERR_FAILED 0x07
#define ERR_DEVICE_NOT_CONNECTED 0x08
#define ERR_TIMEOUT 0x09
#define ERR_INVALID_MSG 0x0A
#define ERR_INVALID_TIME_INTERVAL 0x0B
#define ERR_EXCEEDED_LIMIT 0x0C
#define ERR_INVALID_MSG_ID 0x0D
#define ERR_DEVICE_IN_USE 0x0E
#define ERR_INVALID_IOCTL_ID 0x0F
#define ERR_BUFFER_EMPTY 0x10
#define ERR_BUFFER_FULL 0x11
#define ERR_BUFFER_OVERFLOW 0x12
#define ERR_PIN_INVALID 0x13
#define ERR_CHANNEL_IN_USE 0x14
#define ERR_MSG_PROTOCOL_ID 0x15
#define ERR_INVALID_FILTER_ID 0x16
#define ERR_NO_FLOW_CONTROL 0x17
#define ERR_NOT_UNIQUE 0x18
#define ERR_INVALID_DEVICE_ID 0x1A
#define ERR_INVALID_IOCTL_PARAM_ID 0x1E

#define J1850VPW 0x01
#define J1850PWM 0x02
#define ISO9141 0x03
#define ISO14230 0x04
#define CAN 0x05
#define ISO15765 0x06
#define SCI_A_ENGINE 0x07
#define SCI_A_TRANS 0x08
#define SCI_B_ENGINE 0x09
#define SCI_B_TRANS 0x0A

/* SAE J2534-2 protocol IDs and configuration parameters. */
#define J1850VPW_PS 0x8000
#define J1850PWM_PS 0x8001
#define ISO9141_PS 0x8002
#define ISO14230_PS 0x8003
#define CAN_PS 0x8004
#define ISO15765_PS 0x8005
#define J2610_PS 0x8006
#define SW_ISO15765_PS 0x8007
#define SW_CAN_PS 0x8008
#define GM_UART_PS 0x8009
#define CAN_MIXED_FORMAT 0x8000
#define J1962_PINS 0x8001
#define DATA_RATE 0x01
#define LOOPBACK 0x03
#define ISO15765_BS 0x1E
#define ISO15765_STMIN 0x1F
#define CAN_MIXED_FORMAT_OFF 0
#define CAN_MIXED_FORMAT_ON 1
#define CAN_MIXED_FORMAT_ALL_FRAMES 2
#define PASS_FILTER 0x00000001
#define BLOCK_FILTER 0x00000002
#define FLOW_CONTROL_FILTER 0x00000003
#define GET_CONFIG 0x00000001
#define SET_CONFIG 0x00000002
#define CLEAR_RX_BUFFER 0x00000008
#define CLEAR_TX_BUFFER 0x00000009

#define PASSTHRU_MESSAGE_DATA_SIZE 4128
#define J2534_API_VERSION "04.04"
#define START_PERIODIC_MSG 0x00000003
#define STOP_PERIODIC_MSG 0x00000004
#define CLEAR_PERIODIC_MSGS 0x0000000A


typedef struct {
    uint32_t ProtocolID;
    uint32_t RxStatus;
    uint32_t TxFlags;
    uint32_t Timestamp;
    uint32_t DataSize;
    uint32_t ExtraDataIndex;
    uint8_t Data[PASSTHRU_MESSAGE_DATA_SIZE];
} PASSTHRU_MSG;

typedef struct {
    uint32_t Parameter;
    uint32_t Value;
} SCONFIG;

typedef struct {
    uint32_t NumOfParams;
    SCONFIG *ConfigPtr;
} SCONFIG_LIST;
PT_EXPORT J2534_STATUS PTAPI PassThruStartPeriodicMsg(
    J2534_ID ChannelID, PASSTHRU_MSG *pMsg, J2534_ID *pMsgID, uint32_t TimeInterval);
PT_EXPORT J2534_STATUS PTAPI PassThruStopPeriodicMsg(J2534_ID ChannelID, J2534_ID MsgID);

PT_EXPORT J2534_STATUS PTAPI PassThruOpen(void *pName, J2534_ID *pDeviceID);
PT_EXPORT J2534_STATUS PTAPI PassThruClose(J2534_ID DeviceID);
PT_EXPORT J2534_STATUS PTAPI PassThruConnect(J2534_ID DeviceID, uint32_t ProtocolID, uint32_t Flags, uint32_t BaudRate, J2534_ID *pChannelID);
PT_EXPORT J2534_STATUS PTAPI PassThruDisconnect(J2534_ID ChannelID);
PT_EXPORT J2534_STATUS PTAPI PassThruReadVersion(J2534_ID DeviceID, char *pFirmwareVersion, char *pDllVersion, char *pApiVersion);
PT_EXPORT J2534_STATUS PTAPI PassThruReadMsgs(J2534_ID ChannelID, PASSTHRU_MSG *pMsg, uint32_t *pNumMsgs, uint32_t Timeout);
PT_EXPORT J2534_STATUS PTAPI PassThruWriteMsgs(J2534_ID ChannelID, PASSTHRU_MSG *pMsg, uint32_t *pNumMsgs, uint32_t Timeout);
PT_EXPORT J2534_STATUS PTAPI PassThruStartMsgFilter(J2534_ID ChannelID, uint32_t FilterType, PASSTHRU_MSG *pMaskMsg, PASSTHRU_MSG *pPatternMsg, PASSTHRU_MSG *pFlowControlMsg, J2534_ID *pFilterID);
PT_EXPORT J2534_STATUS PTAPI PassThruStopMsgFilter(J2534_ID ChannelID, J2534_ID FilterID);
PT_EXPORT J2534_STATUS PTAPI PassThruGetLastError(char *pErrorDescription);
PT_EXPORT J2534_STATUS PTAPI PassThruIoctl(J2534_ID ChannelID, uint32_t IoctlID, void *pInput, void *pOutput);

#endif
