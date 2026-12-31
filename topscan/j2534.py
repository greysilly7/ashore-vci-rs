# SPDX-FileCopyrightText: 2026 TopScan project contributors
# SPDX-License-Identifier: AGPL-3.0-only
from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any, Protocol


class Status(IntEnum):
    STATUS_NOERROR = 0x00
    ERR_NOT_SUPPORTED = 0x01
    ERR_INVALID_CHANNEL_ID = 0x02
    ERR_INVALID_PROTOCOL_ID = 0x03
    ERR_NULL_PARAMETER = 0x04
    ERR_INVALID_IOCTL_VALUE = 0x05
    ERR_INVALID_FLAGS = 0x06
    ERR_FAILED = 0x07
    ERR_DEVICE_NOT_CONNECTED = 0x08
    ERR_TIMEOUT = 0x09
    ERR_INVALID_MSG = 0x0A
    ERR_INVALID_TIME_INTERVAL = 0x0B
    ERR_EXCEEDED_LIMIT = 0x0C
    ERR_INVALID_MSG_ID = 0x0D
    ERR_DEVICE_IN_USE = 0x0E
    ERR_INVALID_IOCTL_ID = 0x0F
    ERR_BUFFER_EMPTY = 0x10
    ERR_BUFFER_FULL = 0x11
    ERR_BUFFER_OVERFLOW = 0x12
    ERR_PIN_INVALID = 0x13
    ERR_CHANNEL_IN_USE = 0x14
    ERR_MSG_PROTOCOL_ID = 0x15
    ERR_INVALID_FILTER_ID = 0x16
    ERR_NO_FLOW_CONTROL = 0x17
    ERR_NOT_UNIQUE = 0x18
    ERR_INVALID_DEVICE_ID = 0x1A
    ERR_INVALID_IOCTL_PARAM_ID = 0x1E


class ProtocolId(IntEnum):
    J1850VPW = 1
    J1850PWM = 2
    ISO9141 = 3
    ISO14230 = 4
    CAN = 5
    ISO15765 = 6
    SCI_A_ENGINE = 7
    SCI_A_TRANS = 8
    SCI_B_ENGINE = 9
    SCI_B_TRANS = 10
    J1850VPW_PS = 0x8000
    J1850PWM_PS = 0x8001
    ISO9141_PS = 0x8002
    ISO14230_PS = 0x8003
    CAN_PS = 0x8004
    ISO15765_PS = 0x8005
    J2610_PS = 0x8006
    SW_ISO15765_PS = 0x8007
    SW_CAN_PS = 0x8008
    GM_UART_PS = 0x8009


DATA_RATE = 0x01
LOOPBACK = 0x03
ISO15765_BS = 0x1E
ISO15765_STMIN = 0x1F


PASS_FILTER = 1
BLOCK_FILTER = 2
FLOW_CONTROL_FILTER = 3
GET_CONFIG = 1
SET_CONFIG = 2
CLEAR_RX_BUFFER = 8
CLEAR_TX_BUFFER = 9


@dataclass
class PassThruMsg:
    protocol_id: int
    data: bytes
    rx_status: int = 0
    tx_flags: int = 0
    timestamp: int = 0
    extra_data_index: int = 0

    def __post_init__(self) -> None:
        self.data = bytes(self.data)
        if len(self.data) > 4128:
            raise ValueError("PASSTHRU_MSG.Data exceeds 4128 bytes")


@dataclass
class _Channel:
    protocol_id: int
    flags: int
    baudrate: int
    rx: deque[PassThruMsg] = field(default_factory=deque)
    tx: list[PassThruMsg] = field(default_factory=list)
    filters: dict[int, PassThruMsg] = field(default_factory=dict)


J1850VPW = ProtocolId.J1850VPW
J1850PWM = ProtocolId.J1850PWM
ISO9141 = ProtocolId.ISO9141
ISO14230 = ProtocolId.ISO14230
CAN = ProtocolId.CAN
ISO15765 = ProtocolId.ISO15765

ERR_INVALID_CHANNEL_ID = Status.ERR_INVALID_CHANNEL_ID
ERR_NOT_SUPPORTED = Status.ERR_NOT_SUPPORTED

class J2534Backend(Protocol):
    def open(self, name: str | None) -> None: ...
    def close(self) -> None: ...
    def read_version(self) -> tuple[str, str, str]: ...


class SimulatedBackend:
    """Offline VCI: complete API state machine, no physical I/O."""

    def __init__(self, firmware: str = "TopVciV2.1 Aug 27 2026 V1.63") -> None:
        self.firmware = firmware
        self.opened = False

    def open(self, name: str | None) -> None:
        self.opened = True

    def close(self) -> None:
        self.opened = False

    def read_version(self) -> tuple[str, str, str]:
        return self.firmware, "topscan-j2534-sim", "topscan-j2534-api-0.1"


class BluetoothVersionBackend:
    """Backend seam for the verified macOS RFCOMM transport.

    Only PassThruReadVersion is enabled until diagnostic command framing is
    established. All other VCI operations remain explicitly unsupported.
    """

    def __init__(self, version_client: Any) -> None:
        self.version_client = version_client
        self.opened = False

    def open(self, name: str | None) -> None:
        self.version_client.open()
        self.opened = True

    def close(self) -> None:
        self.version_client.close()
        self.opened = False

    def read_identification(self) -> str:
        from .device_info import decode_identification
        return decode_identification(self.version_client.identification().response)

    def read_version(self) -> tuple[str, str, str]:
        from .device_info import decode_version
        exchange = self.version_client.version()
        info = decode_version(exchange.response)
        return info.firmware_version, "topscan-j2534", "topscan-j2534-api-0.1"

class J2534Driver:
    def __init__(self, backend: J2534Backend) -> None:
        self.backend = backend
        self.device_id = 0
        self.channels: dict[int, _Channel] = {}
        self.next_channel = 1
        self.next_filter = 1
        self.last_error = ""

    def _fail(self, status: Status, message: str) -> Status:
        self.last_error = message
        return status

    def PassThruOpen(self, name: str | None = None) -> tuple[Status, int | None]:
        if self.device_id:
            return self._fail(Status.ERR_DEVICE_IN_USE, "device already open"), None
        try:
            self.backend.open(name)
        except Exception as exc:
            return self._fail(Status.ERR_FAILED, str(exc)), None
        self.device_id = 1
        return Status.STATUS_NOERROR, self.device_id

    def PassThruClose(self, device_id: int) -> Status:
        if device_id != self.device_id:
            return self._fail(Status.ERR_INVALID_DEVICE_ID, "invalid device ID")
        if self.channels:
            return self._fail(Status.ERR_DEVICE_IN_USE, "channels remain open")
        self.backend.close()
        self.device_id = 0
        return Status.STATUS_NOERROR

    def PassThruConnect(self, device_id: int, protocol_id: int, flags: int, baudrate: int) -> tuple[Status, int | None]:
        if device_id != self.device_id:
            return self._fail(Status.ERR_INVALID_DEVICE_ID, "invalid device ID"), None
        if protocol_id not in {item.value for item in ProtocolId}:
            return self._fail(Status.ERR_INVALID_PROTOCOL_ID, "unsupported protocol ID"), None
        if not isinstance(self.backend, SimulatedBackend) and not hasattr(self.backend, "connect"):
            return self._fail(Status.ERR_NOT_SUPPORTED, "physical diagnostic connect is unsupported"), None
        try:
            if hasattr(self.backend, "connect"):
                self.backend.connect(protocol_id, flags, baudrate)
            channel_id = self.next_channel
            self.next_channel += 1
            self.channels[channel_id] = _Channel(protocol_id, flags, baudrate)
            return Status.STATUS_NOERROR, channel_id
        except NotImplementedError as exc:
            return self._fail(Status.ERR_NOT_SUPPORTED, str(exc)), None
        except ValueError as exc:
            return self._fail(Status.ERR_INVALID_FLAGS, str(exc)), None
        except Exception as exc:
            return self._fail(Status.ERR_FAILED, str(exc)), None

    def PassThruDisconnect(self, channel_id: int) -> Status:
        if channel_id not in self.channels:
            return self._fail(Status.ERR_INVALID_CHANNEL_ID, "invalid channel ID")
        try:
            if hasattr(self.backend, "disconnect"):
                self.backend.disconnect()
            del self.channels[channel_id]
            return Status.STATUS_NOERROR
        except Exception as exc:
            return self._fail(Status.ERR_FAILED, str(exc))

    def PassThruReadVersion(self, device_id: int) -> tuple[Status, tuple[str, str, str] | None]:
        if device_id != self.device_id:
            return self._fail(Status.ERR_INVALID_DEVICE_ID, "invalid device ID"), None
        try:
            return Status.STATUS_NOERROR, self.backend.read_version()
        except Exception as exc:
            return self._fail(Status.ERR_FAILED, str(exc)), None

    def PassThruReadMsgs(self, channel_id: int, max_messages: int, timeout: int) -> tuple[Status, list[PassThruMsg]]:
        channel = self.channels.get(channel_id)
        if channel is None:
            return self._fail(Status.ERR_INVALID_CHANNEL_ID, "invalid channel ID"), []
        if max_messages <= 0:
            return self._fail(Status.ERR_NULL_PARAMETER, "max_messages must be positive"), []
        if hasattr(self.backend, "read_msgs"):
            try:
                status, messages = self.backend.read_msgs(max_messages, timeout)
                if status != Status.STATUS_NOERROR:
                    self.last_error = "receive buffer empty" if status == Status.ERR_BUFFER_EMPTY else ""
                return status, messages
            except Exception as exc:
                return self._fail(Status.ERR_FAILED, str(exc)), []
        if not channel.rx:
            return self._fail(Status.ERR_TIMEOUT if timeout else Status.ERR_BUFFER_EMPTY, "receive queue is empty"), []
        return Status.STATUS_NOERROR, [channel.rx.popleft() for _ in range(min(max_messages, len(channel.rx)))]

    def PassThruWriteMsgs(self, channel_id: int, messages: list[PassThruMsg], timeout: int) -> tuple[Status, int]:
        channel = self.channels.get(channel_id)
        if channel is None:
            return self._fail(Status.ERR_INVALID_CHANNEL_ID, "invalid channel ID"), 0
        allowed_protocols = {channel.protocol_id}
        if channel.protocol_id == ProtocolId.ISO15765_PS:
            allowed_protocols.update((ProtocolId.ISO15765, ProtocolId.CAN_PS))
        elif channel.protocol_id == ProtocolId.SW_ISO15765_PS:
            allowed_protocols.add(ProtocolId.SW_CAN_PS)
        if any(message.protocol_id not in allowed_protocols for message in messages):
            return self._fail(Status.ERR_MSG_PROTOCOL_ID, "message protocol does not match channel"), 0
        if hasattr(self.backend, "write_msgs"):
            try:
                status, count = self.backend.write_msgs(messages, timeout)
                if status != Status.STATUS_NOERROR:
                    self.last_error = "physical write failed"
                return status, count
            except Exception as exc:
                return self._fail(Status.ERR_FAILED, str(exc)), 0
        channel.tx.extend(messages)
        return Status.STATUS_NOERROR, len(messages)


    def PassThruStartMsgFilter(self, channel_id: int, filter_type: int, mask: PassThruMsg, pattern: PassThruMsg | None = None, flow: PassThruMsg | None = None) -> tuple[Status, int | None]:
        channel = self.channels.get(channel_id)
        if channel is None:
            return self._fail(Status.ERR_INVALID_CHANNEL_ID, "invalid channel ID"), None
        if filter_type not in (PASS_FILTER, BLOCK_FILTER, FLOW_CONTROL_FILTER):
            return self._fail(Status.ERR_INVALID_FLAGS, "invalid filter type"), None
        if hasattr(self.backend, "start_filter"):
            try:
                return self.backend.start_filter(filter_type, mask, pattern, flow)
            except Exception as exc:
                return self._fail(Status.ERR_FAILED, str(exc)), None
        filter_id = self.next_filter
        self.next_filter += 1
        channel.filters[filter_id] = pattern or mask
        return Status.STATUS_NOERROR, filter_id

    def PassThruStopMsgFilter(self, channel_id: int, filter_id: int) -> Status:
        channel = self.channels.get(channel_id)
        if channel is None:
            return self._fail(Status.ERR_INVALID_CHANNEL_ID, "invalid channel ID")
        if filter_id not in channel.filters:
            return self._fail(Status.ERR_INVALID_FILTER_ID, "invalid filter ID")
        if hasattr(self.backend, "stop_filter"):
            try:
                status = self.backend.stop_filter(filter_id)
                if status != Status.STATUS_NOERROR:
                    return self._fail(status, "physical filter removal is unsupported")
            except Exception as exc:
                return self._fail(Status.ERR_FAILED, str(exc))
        del channel.filters[filter_id]
        return Status.STATUS_NOERROR

    def PassThruGetLastError(self) -> tuple[Status, str]:
        return Status.STATUS_NOERROR, self.last_error

    def PassThruIoctl(self, channel_id: int, ioctl_id: int, input_value: Any = None) -> tuple[Status, Any]:
        channel = self.channels.get(channel_id)
        if channel is None:
            return self._fail(Status.ERR_INVALID_CHANNEL_ID, "invalid channel ID"), None
        if hasattr(self.backend, "ioctl"):
            try:
                status, value = self.backend.ioctl(ioctl_id, input_value)
                if status != Status.STATUS_NOERROR:
                    self.last_error = "unsupported physical IOCTL"
                return status, value
            except Exception as exc:
                return self._fail(Status.ERR_FAILED, str(exc)), None
        if ioctl_id == CLEAR_RX_BUFFER:
            channel.rx.clear()
            return Status.STATUS_NOERROR, None
        if ioctl_id == CLEAR_TX_BUFFER:
            channel.tx.clear()
            return Status.STATUS_NOERROR, None
        if ioctl_id in (GET_CONFIG, SET_CONFIG):
            return Status.STATUS_NOERROR, input_value if ioctl_id == SET_CONFIG else {}
        return self._fail(Status.ERR_INVALID_IOCTL_ID, "unsupported IOCTL"), None
