# SPDX-FileCopyrightText: 2026 TopScan project contributors
# SPDX-License-Identifier: AGPL-3.0-only
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
import secrets
import struct

from .diagnostic_session import (
    CAN_MIXED_FORMAT,
    CAN_PS,
    ConfigValue,
    ISO15765_PS,
    SW_CAN_PS,
    SW_ISO15765_PS,
    encode_config,
    encode_filter,
    encode_read,
)
from .j2534 import (
    BLOCK_FILTER,
    FLOW_CONTROL_FILTER,
    PassThruMsg,
    ProtocolId,
    Status,
)
from .lifecycle import ConnectResponse, DisconnectResponse, encode_connect, encode_lifecycle
from .read_response import ReadResponse
from .write_messages import WriteMessage, encode_write


class LifecycleState(Enum):
    CLOSED = "closed"
    OPEN = "open"
    CONNECTED = "connected"


@dataclass(frozen=True)
class Channel:
    channel_id: int
    protocol_id: int
    flags: int
    baudrate: int
    connect: ConnectResponse


def _status_value(value: int) -> int | Status:
    """Return the standard enum when known; preserve vendor codes verbatim."""
    try:
        return Status(value)
    except ValueError:
        return value


def _status(payload: bytes) -> tuple[int, int]:
    if len(payload) < 20:
        raise ValueError("response header is truncated")
    length, _token, _extension, _field, status = struct.unpack_from("<5I", payload)
    if length != len(payload):
        raise ValueError("response length mismatch")
    count = struct.unpack_from("<I", payload, 20)[0] if len(payload) >= 24 else 0
    return status, count


def _filter_record(message: PassThruMsg, *, mask: bool = False) -> bytes:
    data = bytes(message.data)
    if len(data) > 12:
        raise ValueError("physical filter data exceeds 12 bytes")
    data += b"\0" * (12 - len(data))
    return struct.pack(
        "<7I",
        40,
        message.protocol_id,
        message.rx_status,
        message.tx_flags,
        message.timestamp,
        min(len(message.data), 12),
        message.extra_data_index,
    ) + data



class PhysicalJ2534Backend:
    """Evidence-backed physical backend over the reusable native-frame client."""

    def __init__(self, client: TopScanClient, *, allow_write: bool = False) -> None:
        self.client = client
        self.allow_write = allow_write
        self.state = LifecycleState.CLOSED
        self.channel: Channel | None = None
        self.extension = secrets.randbits(32)
        self.filters: dict[int, int] = {}
        self.last_exchange: Exchange | None = None

    def open(self, name: str | None = None) -> None:
        if self.state is not LifecycleState.CLOSED:
            raise RuntimeError("device already open")
        self.client.open()
        self.state = LifecycleState.OPEN

    def close(self) -> None:
        if self.state is LifecycleState.CONNECTED:
            raise RuntimeError("disconnect channel before closing device")
        if self.state is LifecycleState.OPEN:
            self.client.close()
        self.state = LifecycleState.CLOSED

    def read_version(self) -> tuple[str, str, str]:
        from .device_info import decode_version
        info = decode_version(self.client.version().response)
        return info.firmware_version, "topscan-j2534", "topscan-j2534-api-0.1"
    def connect(self, protocol_id: int, flags: int, baudrate: int) -> Channel:
        if self.state is not LifecycleState.OPEN:
            raise RuntimeError("connect requires an open device")
        supported = {
            int(ProtocolId.CAN),
            int(ProtocolId.ISO15765),
            CAN_PS,
            ISO15765_PS,
            SW_ISO15765_PS,
            SW_CAN_PS,
        }
        if int(protocol_id) not in supported:
            raise NotImplementedError("physical protocol is not verified")
        try:
            ex = self.client.exchange(encode_connect(
                0, int(protocol_id), flags, baudrate, self.extension))
            response = ConnectResponse.parse(ex.response.payload)
            self.last_exchange = ex
            if response.status:
                raise RuntimeError(f"connect status 0x{response.status:08x}")
            if response.value0 == 0:
                raise RuntimeError("adapter returned an invalid channel handle")
            self.channel = Channel(response.value0, int(protocol_id),
                                   flags, baudrate, response)
            self.state = LifecycleState.CONNECTED
            return self.channel
        except Exception:
            if self.state is LifecycleState.CONNECTED:
                self.disconnect()
            raise


    def configure(self, identifier: int, value: int) -> Status:
        if self.channel is None:
            return Status.ERR_INVALID_CHANNEL_ID
        try:
            ex = self.client.exchange(encode_config(
                0, self.extension, ConfigValue(identifier, value),
                self.channel.channel_id))
            status, _ = _status(ex.response.payload)
            return _status_value(status)
        except (ValueError, RuntimeError, TimeoutError):
            return Status.ERR_FAILED
        except Exception:
            if self.state is LifecycleState.CONNECTED:
                self.disconnect()
            raise

    def disconnect(self) -> DisconnectResponse:
        if self.state is not LifecycleState.CONNECTED:
            raise RuntimeError("disconnect requires an established channel")
        try:
            ex = self.client.exchange(encode_lifecycle(0, 3, self.extension))
            response = DisconnectResponse.parse(ex.response.payload)
            self.last_exchange = ex
            if response.status:
                raise RuntimeError(f"disconnect status 0x{response.status:08x}")
            return response
        finally:
            self.filters.clear()
            self.channel = None
            self.state = LifecycleState.OPEN

    def write_msgs(self, messages: list[PassThruMsg] = [], timeout: int = 1000) -> tuple[Status, int]:
        if self.channel is None:
            return Status.ERR_INVALID_CHANNEL_ID, 0
        if not self.allow_write:
            return Status.ERR_NOT_SUPPORTED, 0
        if not messages:
            return Status.ERR_NULL_PARAMETER, 0
        message_protocols = {self.channel.protocol_id}
        if self.channel.protocol_id == ISO15765_PS:
            message_protocols.update((6, CAN_PS))
        elif self.channel.protocol_id == SW_ISO15765_PS:
            message_protocols.add(SW_CAN_PS)
        if any(m.protocol_id not in message_protocols for m in messages):
            return Status.ERR_MSG_PROTOCOL_ID, 0
        try:
            ex = self.client.exchange(encode_write(0, self.extension, tuple(
                WriteMessage(m.protocol_id, m.rx_status, m.tx_flags, m.timestamp,
                             len(m.data), m.extra_data_index, bytes(m.data)) for m in messages)))
            status, count = _status(ex.response.payload)
            return _status_value(status), count
        except (ValueError, RuntimeError, TimeoutError):
            return Status.ERR_FAILED, 0

    def read_msgs(self, max_messages: int, timeout: int = 1000) -> tuple[Status, list[PassThruMsg]]:
        if self.channel is None:
            return Status.ERR_INVALID_CHANNEL_ID, []
        if max_messages <= 0:
            return Status.ERR_NULL_PARAMETER, []
        try:
            ex = self.client.exchange(encode_read(0, self.extension, max_messages, timeout))
            self.last_exchange = ex
            body = ex.response.payload
            classification = ReadResponse.parse(body)
            if classification.kind == "buffer-empty":
                return Status.ERR_BUFFER_EMPTY, []
            if classification.kind != "messages":
                return Status.ERR_FAILED, []
            parsed = parse_read_messages(body)
            if parsed.status:
                return _status_value(parsed.status), []
            return Status.STATUS_NOERROR, [PassThruMsg(m.protocol_id, m.data, m.rx_status,
                m.tx_flags, m.timestamp, m.extra_data_index) for m in parsed.messages[:max_messages]]
        except (ValueError, RuntimeError, TimeoutError):
            return Status.ERR_FAILED, []

    def start_filter(self, filter_type: int, mask: PassThruMsg, pattern: PassThruMsg,
                     flow: PassThruMsg | None = None) -> tuple[Status, int | None]:
        if self.channel is None:
            return Status.ERR_INVALID_CHANNEL_ID, None
        if filter_type == BLOCK_FILTER:
            return Status.ERR_NOT_SUPPORTED, None
        if pattern is None:
            return Status.ERR_NULL_PARAMETER, None
        message_protocols = {self.channel.protocol_id}
        if self.channel.protocol_id == ISO15765_PS:
            message_protocols.update((6, CAN_PS))
        elif self.channel.protocol_id == SW_ISO15765_PS:
            message_protocols.add(SW_CAN_PS)
        if mask.protocol_id not in message_protocols or pattern.protocol_id not in message_protocols:
            return Status.ERR_MSG_PROTOCOL_ID, None
        try:
            records = [_filter_record(mask, mask=True), _filter_record(pattern)]
            if filter_type == FLOW_CONTROL_FILTER:
                if flow is None:
                    return Status.ERR_NULL_PARAMETER, None
                records.append(_filter_record(flow))
            body = self.client.exchange(encode_filter(
                0, self.extension, filter_type, tuple(records))).response.payload
            if len(body) != 24:
                return Status.ERR_FAILED, None
            _length, _token, _ext, _result, status, handle = struct.unpack("<6I", body)
            if status:
                return Status(status), None
            self.filters[handle] = filter_type
            return Status.STATUS_NOERROR, handle
        except (ValueError, RuntimeError, TimeoutError):
            return Status.ERR_FAILED, None

    def stop_filter(self, filter_id: int) -> Status:
        if filter_id not in self.filters:
            return Status.ERR_INVALID_FILTER_ID
        return Status.ERR_NOT_SUPPORTED

    def ioctl(self, ioctl_id: int, input_value=None):
        if ioctl_id != 2:  # SET_CONFIG
            return Status.ERR_NOT_SUPPORTED, None
        if self.channel is None or input_value is None:
            return Status.ERR_INVALID_CHANNEL_ID, None
        values = input_value.values if hasattr(input_value, "values") else input_value
        try:
            for value in values:
                item = value if isinstance(value, ConfigValue) else ConfigValue(int(value[0]), int(value[1]))
                status = self.configure(item.identifier, item.value)
                if status != Status.STATUS_NOERROR:
                    return status, None
            return Status.STATUS_NOERROR, None
        except (TypeError, ValueError, IndexError):
            return Status.ERR_INVALID_IOCTL_VALUE, None


class RestrictedLifecycleBackend(PhysicalJ2534Backend):
    """Compatibility name for the former lifecycle-only backend."""
    def __init__(self, client: TopScanClient, *, vehicle_disconnected: bool = False) -> None:
        super().__init__(client, allow_write=False)
        self.vehicle_disconnected = vehicle_disconnected

    def connect(self, protocol_id: int = ProtocolId.ISO15765,
                flags: int = 0x30000900, baudrate: int = 500000) -> Channel:
        if not self.vehicle_disconnected:
            raise RuntimeError("physical lifecycle requires explicit vehicle-disconnected=True")
        return super().connect(protocol_id, flags, baudrate)
    def write_msgs(self, *args, **kwargs):
        raise NotImplementedError("physical write is disabled in restricted lifecycle mode")
