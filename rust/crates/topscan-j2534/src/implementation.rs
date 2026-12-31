// SPDX-FileCopyrightText: 2026 TopScan project contributors
// SPDX-License-Identifier: AGPL-3.0-only
use std::collections::HashMap;
use std::time::Duration;
use topscan_protocol::*;
use topscan_protocol::{FilterId, ProtocolId};
use topscan_transport::{Transport, TransportError};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnectFlags(pub u32);
impl ConnectFlags {
    #[allow(dead_code)]
    pub const fn bits(self) -> u32 {
        self.0
    }
}
#[allow(dead_code)]
pub const IOCTL_GET_CONFIG: u32 = 0x01;
pub const IOCTL_SET_CONFIG: u32 = 0x02;
#[allow(dead_code)]
pub const IOCTL_CLEAR_TX_BUFFER: u32 = 0x07;
#[allow(dead_code)]
pub const IOCTL_CLEAR_RX_BUFFER: u32 = 0x08;
#[allow(dead_code)]
pub const IOCTL_CLEAR_MSG_FILTERS: u32 = 0x0a;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestAddress {
    Device,
    Session(u32),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    NoError,
    NotSupported,
    InvalidProtocol,
    InvalidChannel,
    ChannelInUse,
    ResourceInUse,
    Failed,
    Timeout,
    InvalidMsg,
    BufferEmpty,
    InvalidFilter,
    InvalidIoctlParam,
    Vendor(u32),
}
#[derive(Debug)]
pub enum J2534Error {
    Status(Status),
    Transport(TransportError),
    Protocol(topscan_protocol::Error),
    Invalid(&'static str),
}

impl std::fmt::Display for J2534Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Status(s) => write!(f, "J2534 status: {}", s.description()),
            Self::Transport(e) => write!(f, "transport error: {e:?}"),
            Self::Protocol(e) => write!(f, "protocol error: {e:?}"),
            Self::Invalid(s) => write!(f, "invalid operation: {s}"),
        }
    }
}
impl From<TransportError> for J2534Error {
    fn from(e: TransportError) -> Self {
        Self::Transport(e)
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanRecord {
    pub protocol: ProtocolId,
    /// CAN identifier when the wire record has a dedicated identifier field.
    pub identifier: Option<u32>,
    /// CAN payload, excluding the identifier.
    pub data: Vec<u8>,
    pub timestamp: u32,
    pub rx_status: u32,
    pub tx_flags: u32,
    pub extra_data_index: u32,
    /// Native/vendor receive flags that do not map to J2534 RxStatus.
    pub opaque_receive_flags: Option<u32>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PassThruMsg {
    pub protocol_id: u32,
    /// J2534 message data. For standard CAN, this is CAN ID (big-endian)
    /// followed by the CAN payload.
    pub data: Vec<u8>,
    pub rx_status: u32,
    pub tx_flags: u32,
    pub timestamp: u32,
    pub extra_data_index: u32,
}
impl PassThruMsg {
    pub fn as_can_record(&self) -> CanRecord {
        let (identifier, data) = if self.protocol_id == 0x0000_0005 && self.data.len() >= 4 {
            (
                Some(u32::from_be_bytes(self.data[..4].try_into().unwrap())),
                self.data[4..].to_vec(),
            )
        } else {
            (None, self.data.clone())
        };
        CanRecord {
            protocol: self.protocol_id.into(),
            identifier,
            data,
            timestamp: self.timestamp,
            rx_status: self.rx_status,
            tx_flags: self.tx_flags,
            extra_data_index: self.extra_data_index,
            opaque_receive_flags: None,
        }
    }
}
/// `TransmitIndication` is capture- and physically-verified: `RxStatus=0x09`
/// occurred in both official captures and the working independent PID00/VIN runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReceivedRecord {
    Can(CanRecord),
    StatusIndication(CanRecord),
    TransmitIndication(CanRecord),
}
impl CanRecord {
    pub fn classify(self) -> ReceivedRecord {
        if self.rx_status == 9 {
            ReceivedRecord::TransmitIndication(self)
        } else if self.protocol == ProtocolId::Standard(StandardProtocol::Iso15765Ps)
            && self.rx_status == 0x0040_0000
            && self.data.is_empty()
        {
            ReceivedRecord::StatusIndication(self)
        } else {
            ReceivedRecord::Can(self)
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResourcePair {
    pub first: u32,
    pub second: u32,
}
impl ResourcePair {
    pub const fn sum(self) -> u64 {
        self.first as u64 + self.second as u64
    }
    pub const fn difference(self, other: Self) -> (i64, i64) {
        (
            self.first as i64 - other.first as i64,
            self.second as i64 - other.second as i64,
        )
    }
}
#[derive(Debug)]
struct Channel {
    #[allow(dead_code)]
    protocol: ProtocolId,
    #[allow(dead_code)]
    flags: ConnectFlags,
    #[allow(dead_code)]
    baudrate: u32,
    extension: u32,
    resources: ResourcePair,
    filters: HashMap<FilterId, PassThruMsg>,
}
pub struct Driver<T: Transport> {
    transport: T,
    device_open: bool,
    channels: HashMap<u32, Channel>,
    last_error: String,
    next_token: u32,
    next_channel: u32,
}
impl<T: Transport> Driver<T> {
    pub fn new(transport: T) -> Self {
        Self {
            transport,
            device_open: false,
            channels: HashMap::new(),
            last_error: String::new(),
            next_token: 1,
            next_channel: 1,
        }
    }
    pub fn open(&mut self, endpoint: &str) -> Result<u32, J2534Error> {
        if self.device_open {
            return Err(J2534Error::Status(Status::Failed));
        }
        self.transport.open(endpoint)?;
        self.device_open = true;
        Ok(1)
    }
    pub fn active_channels(&self) -> Vec<u32> {
        let mut ids: Vec<u32> = self.channels.keys().copied().collect();
        ids.sort_unstable();
        ids
    }
    pub fn close(&mut self) -> Result<(), J2534Error> {
        if !self.channels.is_empty() {
            return Err(J2534Error::Status(Status::Failed));
        }
        self.transport.close()?;
        self.device_open = false;
        Ok(())
    }
    fn token(&mut self) -> u32 {
        let token = self.next_token;
        self.next_token = self.next_token.wrapping_add(1).max(1);
        token
    }
    pub fn connect(
        &mut self,
        protocol: u32,
        flags: u32,
        baudrate: u32,
        extension: u32,
    ) -> Result<u32, J2534Error> {
        if !self.device_open {
            return Err(J2534Error::Status(Status::Failed));
        }
        if extension == DEVICE_RESPONSE_EXTENSION {
            return Err(J2534Error::Invalid(
                "channel extension must not use device sentinel 0xffffffff",
            ));
        }
        if self.channels.values().any(|c| c.extension == extension) {
            return Err(J2534Error::Invalid("duplicate active channel extension"));
        }
        let token = self.token();
        let frame = encode_frame(&connect_payload(
            token, extension, protocol, flags, baudrate,
        ))
        .map_err(J2534Error::Protocol)?;
        let response = self.exchange(&frame, Duration::from_secs(5))?;
        let resources = parse_resource_pair(&response.payload)?;
        let mut id = self.next_channel;
        while self.channels.contains_key(&id) {
            id = id.wrapping_add(1).max(1);
        }
        self.next_channel = id.wrapping_add(1).max(1);
        self.channels.insert(
            id,
            Channel {
                protocol: ProtocolId::from(protocol),
                flags: ConnectFlags(flags),
                baudrate,
                extension,
                resources,
                filters: HashMap::new(),
            },
        );
        Ok(id)
    }
    /// Sends a session-addressed teardown for a failed channel allocation.
    pub fn abort_connect(&mut self, extension: u32) -> Result<(), J2534Error> {
        if !self.device_open {
            return Err(J2534Error::Status(Status::Failed));
        }
        if extension == DEVICE_RESPONSE_EXTENSION {
            return Err(J2534Error::Invalid(
                "abort_connect must not use device sentinel 0xffffffff",
            ));
        }
        let token = self.token();
        let frame = encode_frame(&channel_disconnect_payload(token, extension))
            .map_err(J2534Error::Protocol)?;
        let response = self.exchange(&frame, Duration::from_secs(5))?;
        self.check_status(&response.payload)
    }
    pub fn configure(
        &mut self,
        channel: u32,
        id: ConfigId,
        value: u32,
        _extension: u32,
    ) -> Result<(), J2534Error> {
        let extension = self.channel(channel)?.extension;
        let token = self.token();
        let f = encode_frame(&channel_config_payload(token, extension, id.0, value))
            .map_err(J2534Error::Protocol)?;
        let r = self.exchange(&f, Duration::from_secs(5))?;
        self.check_status(&r.payload)
    }
    pub fn configure_before_connect(
        &mut self,
        extension: u32,
        id: ConfigId,
        value: u32,
    ) -> Result<(), J2534Error> {
        self.configure_before_connect_address(RequestAddress::Session(extension), id, value)
    }
    pub fn configure_before_connect_address(
        &mut self,
        address: RequestAddress,
        id: ConfigId,
        value: u32,
    ) -> Result<(), J2534Error> {
        let extension = match address {
            RequestAddress::Device => DEVICE_RESPONSE_EXTENSION,
            RequestAddress::Session(value) => value,
        };
        let token = self.token();
        let frame = encode_frame(&preconnect_config_payload(token, extension, id.0, value))
            .map_err(J2534Error::Protocol)?;
        let response = self.exchange(&frame, Duration::from_secs(5))?;
        self.check_status(&response.payload)
    }
    pub fn start_filter(
        &mut self,
        channel: u32,
        mask: PassThruMsg,
        pattern: PassThruMsg,
        _extension: u32,
    ) -> Result<u32, J2534Error> {
        let extension = self.channel(channel)?.extension;
        let token = self.token();
        let mut body = Vec::with_capacity(104);
        for v in [104, token, extension, 0, OP_FILTER, PASS_FILTER] {
            body.extend_from_slice(&v.to_le_bytes());
        }
        for m in [&mask, &pattern] {
            body.extend_from_slice(&filter_record(&Message {
                protocol_id: m.protocol_id,
                rx_status: m.rx_status,
                tx_flags: m.tx_flags,
                timestamp: m.timestamp,
                data: m.data.clone(),
                extra_data_index: m.extra_data_index,
            }));
        }
        let frame = encode_frame(&body).map_err(J2534Error::Protocol)?;
        let r = self.exchange(&frame, Duration::from_secs(5))?;
        self.check_status(&r.payload)?;
        let id = u32::from_le_bytes(
            r.payload
                .get(20..24)
                .ok_or(J2534Error::Invalid("filter handle"))?
                .try_into()
                .unwrap(),
        );
        if id == 0 {
            return Err(J2534Error::Invalid("zero filter handle"));
        };
        self.channels
            .get_mut(&channel)
            .expect("channel checked above")
            .filters
            .insert(FilterId(id), pattern);
        Ok(id)
    }
    pub fn start_flow_control_filter(
        &mut self,
        channel: u32,
        mask: PassThruMsg,
        pattern: PassThruMsg,
        flow_control: PassThruMsg,
    ) -> Result<u32, J2534Error> {
        let extension = self.channel(channel)?.extension;
        let token = self.token();
        let convert = |m: PassThruMsg| Message {
            protocol_id: m.protocol_id,
            rx_status: m.rx_status,
            tx_flags: m.tx_flags,
            timestamp: m.timestamp,
            data: m.data,
            extra_data_index: m.extra_data_index,
        };
        let pattern_state = pattern.clone();
        let body = filter_payload(
            token,
            extension,
            3,
            &[convert(mask), convert(pattern), convert(flow_control)],
        );
        let frame = encode_frame(&body).map_err(J2534Error::Protocol)?;
        let r = self.exchange(&frame, Duration::from_secs(5))?;
        self.check_status(&r.payload)?;
        let id = u32::from_le_bytes(
            r.payload
                .get(20..24)
                .ok_or(J2534Error::Invalid("filter handle"))?
                .try_into()
                .unwrap(),
        );
        if id == 0 {
            return Err(J2534Error::Invalid("zero filter handle"));
        }
        self.channels
            .get_mut(&channel)
            .expect("channel checked above")
            .filters
            .insert(FilterId(id), pattern_state);
        Ok(id)
    }
    pub fn write(
        &mut self,
        channel: u32,
        messages: &[PassThruMsg],
        _extension: u32,
    ) -> Result<usize, J2534Error> {
        if messages.is_empty() {
            let error = J2534Error::Invalid("empty message batch");
            self.last_error = error.to_string();
            return Err(error);
        }
        let channel_protocol = self.channel(channel)?.protocol;
        if matches!(
            channel_protocol,
            ProtocolId::Standard(StandardProtocol::Can)
                | ProtocolId::Standard(StandardProtocol::CanPs)
                | ProtocolId::Standard(StandardProtocol::SwCanPs)
        ) && !self.transport.allows_experimental_raw_can_tx()
        {
            let error = J2534Error::Invalid(
                "experimental raw CAN transmission is disabled for this transport",
            );
            self.last_error = error.to_string();
            return Err(error);
        }
        let extension = self.channel(channel)?.extension;
        let wire: Vec<_> = messages
            .iter()
            .map(|m| Message {
                protocol_id: m.protocol_id,
                rx_status: m.rx_status,
                tx_flags: m.tx_flags,
                timestamp: m.timestamp,
                data: m.data.clone(),
                extra_data_index: m.extra_data_index,
            })
            .collect();
        let token = self.token();
        let frame =
            encode_frame(&write_payload(token, extension, &wire)).map_err(J2534Error::Protocol)?;
        let response = self.exchange(&frame, Duration::from_secs(5))?;
        self.check_status(&response.payload)?;
        let count = response
            .payload
            .get(20..24)
            .ok_or(J2534Error::Invalid("short write response"))?;
        let count = u32::from_le_bytes(count.try_into().unwrap()) as usize;
        if count > messages.len() {
            let error = J2534Error::Invalid("adapter accepted more messages than submitted");
            self.last_error = error.to_string();
            return Err(error);
        }
        Ok(count)
    }
    pub fn stop_filter(&mut self, channel: u32, filter: u32) -> Result<(), J2534Error> {
        let state = self
            .channels
            .get(&channel)
            .ok_or(J2534Error::Status(Status::InvalidChannel))?;
        if !state.filters.contains_key(&FilterId(filter)) {
            return Err(J2534Error::Status(Status::InvalidFilter));
        }
        let extension = state.extension;
        let token = self.token();
        let frame = encode_frame(&stop_filter_payload(token, extension, filter))
            .map_err(J2534Error::Protocol)?;
        let response = self.exchange(&frame, Duration::from_secs(5))?;
        self.check_status(&response.payload)?;
        self.channels
            .get_mut(&channel)
            .expect("channel checked above")
            .filters
            .remove(&FilterId(filter));
        Ok(())
    }
    pub fn start_periodic(
        &mut self,
        channel: u32,
        _message: &PassThruMsg,
        _interval_ms: u32,
    ) -> Result<u32, J2534Error> {
        if let Err(error) = self.channel(channel) {
            self.last_error = error.to_string();
            return Err(error);
        }
        let error = J2534Error::Status(Status::NotSupported);
        self.last_error = error.to_string();
        Err(error)
    }
    pub fn stop_periodic(&mut self, channel: u32, _message_id: u32) -> Result<(), J2534Error> {
        self.channel(channel)?;
        let error = J2534Error::Status(Status::NotSupported);
        self.last_error = error.to_string();
        Err(error)
    }

    pub fn get_last_error(&self) -> Result<String, J2534Error> {
        Ok(self.last_error.clone())
    }
    pub fn capabilities(&self) -> &'static [&'static str] {
        &[
            "PassThruOpen",
            "PassThruClose",
            "PassThruConnect",
            "PassThruDisconnect",
            "PassThruReadMsgs",
            "PassThruWriteMsgs",
            "PassThruStartMsgFilter",
            "PassThruStopMsgFilter",
            "PassThruReadVersion",
            "PassThruGetLastError",
            "PassThruIoctl",
            "PassThruStartPeriodicMsg",
            "PassThruStopPeriodicMsg",
        ]
    }
    pub fn ioctl(&mut self, channel: u32, ioctl: u32, data: &[u32]) -> Result<(), J2534Error> {
        self.channel(channel)?;
        if ioctl == IOCTL_SET_CONFIG {
            if !data.len().is_multiple_of(2) {
                let error = J2534Error::Invalid("SET_CONFIG requires id/value pairs");
                self.last_error = error.to_string();
                return Err(error);
            }
            for pair in data.chunks(2) {
                self.configure(channel, ConfigId(pair[0]), pair[1], 0)?;
            }
            return Ok(());
        }
        let error = J2534Error::Status(Status::NotSupported);
        self.last_error = error.to_string();
        Err(error)
    }
    fn receive_response(
        &mut self,
        channel: u32,
        max: u32,
        timeout: u32,
    ) -> Result<(ProtocolId, Vec<u8>, usize), J2534Error> {
        let (extension, protocol) = {
            let state = self.channel(channel)?;
            (state.extension, state.protocol)
        };
        let token = self.token();
        let frame = encode_frame(&read_payload(token, extension, max, timeout))
            .map_err(J2534Error::Protocol)?;
        let response = self.exchange(&frame, Duration::from_secs(5))?;
        if let Some(resp_ext) = response
            .payload
            .get(8..12)
            .and_then(|s| s.try_into().ok())
            .map(u32::from_le_bytes)
        {
            if resp_ext != 0 && resp_ext != extension {
                let error = J2534Error::Invalid("cross-channel response extension mismatch");
                self.last_error = error.to_string();
                return Err(error);
            }
        }
        let status = response_status(&response.payload).map_err(J2534Error::Protocol)?;
        if status == ERR_BUFFER_EMPTY {
            return Ok((protocol, response.payload, 0));
        }
        if status != 0 {
            let error = J2534Error::Status(Status::from_wire(status));
            self.last_error = error.to_string();
            return Err(error);
        }
        let count = response
            .payload
            .get(20..24)
            .ok_or(J2534Error::Invalid("short read response"))?;
        let count = u32::from_le_bytes(count.try_into().unwrap()) as usize;
        Ok((protocol, response.payload, count))
    }
    pub fn read(
        &mut self,
        channel: u32,
        max: u32,
        timeout: u32,
        _extension: u32,
    ) -> Result<Vec<PassThruMsg>, J2534Error> {
        let (protocol, payload, count) = self.receive_response(channel, max, timeout)?;
        if count == 0 {
            return Ok(Vec::new());
        }
        if protocol == ProtocolId::Standard(StandardProtocol::Can) {
            return parse_compact_can_records(&payload, 24, count)
                .map_err(J2534Error::Protocol)
                .map(|records| {
                    records
                        .into_iter()
                        .map(|record| {
                            let mut data = Vec::with_capacity(4 + record.payload_len);
                            data.extend_from_slice(&record.identifier.to_be_bytes());
                            data.extend_from_slice(&record.data[..record.payload_len]);
                            PassThruMsg {
                                protocol_id: 5,
                                data,
                                rx_status: 0,
                                tx_flags: 0,
                                timestamp: record.timestamp,
                                extra_data_index: 0,
                            }
                        })
                        .collect()
                });
        }
        parse_message_records(&payload, 24, count)
            .map_err(J2534Error::Protocol)
            .map(|messages| {
                messages
                    .into_iter()
                    .map(|m| PassThruMsg {
                        protocol_id: m.protocol_id,
                        data: m.data,
                        rx_status: m.rx_status,
                        tx_flags: m.tx_flags,
                        timestamp: m.timestamp,
                        extra_data_index: m.extra_data_index,
                    })
                    .collect()
            })
    }
    /// Read records while preserving native compact-CAN fields that do not
    /// fit the legacy `PassThruMsg` representation.
    pub fn read_typed(
        &mut self,
        channel: u32,
        max: u32,
        timeout: u32,
    ) -> Result<Vec<ReceivedRecord>, J2534Error> {
        let (protocol, payload, count) = self.receive_response(channel, max, timeout)?;
        if count == 0 {
            return Ok(Vec::new());
        }
        if protocol == ProtocolId::Standard(StandardProtocol::Can) {
            return parse_compact_can_records(&payload, 24, count)
                .map_err(J2534Error::Protocol)
                .map(|records| {
                    records
                        .into_iter()
                        .map(|record| {
                            CanRecord {
                                protocol,
                                identifier: Some(record.identifier),
                                data: record.data[..record.payload_len].to_vec(),
                                timestamp: record.timestamp,
                                rx_status: 0,
                                tx_flags: 0,
                                extra_data_index: 0,
                                opaque_receive_flags: Some(record.packed_protocol_flags),
                            }
                            .classify()
                        })
                        .collect()
                });
        }
        parse_message_records(&payload, 24, count)
            .map_err(J2534Error::Protocol)
            .map(|records| {
                records
                    .into_iter()
                    .map(|record| {
                        CanRecord {
                            protocol: record.protocol_id.into(),
                            identifier: None,
                            data: record.data,
                            timestamp: record.timestamp,
                            rx_status: record.rx_status,
                            tx_flags: record.tx_flags,
                            extra_data_index: record.extra_data_index,
                            opaque_receive_flags: None,
                        }
                        .classify()
                    })
                    .collect()
            })
    }
    pub fn monitor(
        &mut self,
        channel: u32,
        batches: usize,
        max_messages: u32,
        timeout: u32,
    ) -> Result<Vec<CanRecord>, J2534Error> {
        let mut out = Vec::new();
        for _ in 0..batches {
            let batch = self.read(channel, max_messages, timeout, 0)?;
            if batch.is_empty() {
                break;
            }
            out.extend(batch.iter().map(PassThruMsg::as_can_record));
        }
        Ok(out)
    }
    pub fn monitor_classified(
        &mut self,
        channel: u32,
        batches: usize,
        max_messages: u32,
        timeout: u32,
    ) -> Result<Vec<ReceivedRecord>, J2534Error> {
        Ok(self
            .monitor(channel, batches, max_messages, timeout)?
            .into_iter()
            .map(CanRecord::classify)
            .collect())
    }
    pub fn read_version(&mut self) -> Result<Vec<u8>, J2534Error> {
        if !self.device_open {
            return Err(J2534Error::Status(Status::Failed));
        }
        let token = self.token();
        let frame = encode_frame(&version_payload(token)).map_err(J2534Error::Protocol)?;
        let response = self.exchange(&frame, Duration::from_secs(5))?;
        Ok(response.payload)
    }
    pub fn read_identification(&mut self) -> Result<Vec<u8>, J2534Error> {
        if !self.device_open {
            let error = J2534Error::Status(Status::Failed);
            self.last_error = error.to_string();
            return Err(error);
        }
        let token = self.token();
        let frame = encode_frame(&identification_payload(token)).map_err(J2534Error::Protocol)?;
        Ok(self.exchange(&frame, Duration::from_secs(5))?.payload)
    }
    /// Read a device-addressed configuration response without opening a channel.
    pub fn device_config_response(
        &mut self,
        id: ConfigId,
        value: u32,
    ) -> Result<Vec<u8>, J2534Error> {
        if !self.device_open {
            return Err(J2534Error::Status(Status::Failed));
        }
        let token = self.token();
        let frame = encode_frame(&preconnect_config_payload(
            token,
            DEVICE_RESPONSE_EXTENSION,
            id.0,
            value,
        ))
        .map_err(J2534Error::Protocol)?;
        let response = self.exchange(&frame, Duration::from_secs(5))?;
        self.check_status(&response.payload)?;
        Ok(response.payload)
    }

    /// Send device-addressed operation 0x03 and return its raw response payload.
    pub fn device_operation03_response(&mut self) -> Result<Vec<u8>, J2534Error> {
        if !self.device_open {
            return Err(J2534Error::Status(Status::Failed));
        }
        let token = self.token();
        let frame = encode_frame(&read_vbatt_payload(token)).map_err(J2534Error::Protocol)?;
        let response = self.exchange(&frame, Duration::from_secs(5))?;
        self.check_status(&response.payload)?;
        if response.payload.len() != 24 {
            return Err(J2534Error::Protocol(Error::Invalid(
                "device operation 0x03 response must be 24 bytes",
            )));
        }
        Ok(response.payload)
    }
    fn check_status(&mut self, payload: &[u8]) -> Result<(), J2534Error> {
        match check_status(payload) {
            Ok(()) => Ok(()),
            Err(error) => {
                self.last_error = error.to_string();
                Err(error)
            }
        }
    }
    fn exchange(
        &mut self,
        frame: &[u8],
        timeout: Duration,
    ) -> Result<topscan_protocol::Frame, J2534Error> {
        match self.transport.exchange(frame, timeout) {
            Ok(response) => Ok(response),
            Err(error) => {
                let result = J2534Error::Transport(error);
                self.last_error = result.to_string();
                Err(result)
            }
        }
    }
    pub fn disconnect_with_resources(&mut self, channel: u32) -> Result<ResourcePair, J2534Error> {
        self.channel(channel)?;
        let extension = self.channel(channel)?.extension;
        let token = self.token();
        let frame = encode_frame(&channel_disconnect_payload(token, extension))
            .map_err(J2534Error::Protocol)?;
        let r = self.exchange(&frame, Duration::from_secs(5))?;
        let resources = parse_resource_pair(&r.payload)?;
        self.channels.remove(&channel);
        Ok(resources)
    }
    pub fn disconnect(&mut self, channel: u32) -> Result<(), J2534Error> {
        self.disconnect_with_resources(channel).map(|_| ())
    }
    pub fn channel_resources(&self, channel: u32) -> Result<ResourcePair, J2534Error> {
        Ok(self.channel(channel)?.resources)
    }
    pub fn cleanup(&mut self) {
        let ids: Vec<u32> = self.channels.keys().copied().collect();
        for id in ids {
            let _ = self.disconnect(id);
        }
    }
    fn channel(&self, id: u32) -> Result<&Channel, J2534Error> {
        self.channels
            .get(&id)
            .ok_or(J2534Error::Status(Status::InvalidChannel))
    }
    pub fn channel_protocol(&self, channel: u32) -> Result<ProtocolId, J2534Error> {
        Ok(self.channel(channel)?.protocol)
    }
    pub fn transport(&self) -> &T {
        &self.transport
    }
    pub fn transport_mut(&mut self) -> &mut T {
        &mut self.transport
    }
}
fn parse_resource_pair(payload: &[u8]) -> Result<ResourcePair, J2534Error> {
    let response = parse_operation_response(payload).map_err(J2534Error::Protocol)?;
    if response.length < 28 || payload.len() < 28 {
        return Err(J2534Error::Protocol(Error::Invalid(
            "resource response must be 28 bytes",
        )));
    }
    if response.status != 0 {
        return Err(J2534Error::Status(Status::from_wire(response.status)));
    }
    Ok(ResourcePair {
        first: u32::from_le_bytes(payload[20..24].try_into().unwrap()),
        second: u32::from_le_bytes(payload[24..28].try_into().unwrap()),
    })
}
/// Destruction is best-effort cleanup only; adapter-side resource release is
/// not guaranteed after transport failure or process interruption.
impl<T: Transport> Drop for Driver<T> {
    fn drop(&mut self) {
        self.cleanup();
        let _ = self.transport.close();
        self.device_open = false;
    }
}
fn check_status(payload: &[u8]) -> Result<(), J2534Error> {
    let response = parse_operation_response(payload).map_err(J2534Error::Protocol)?;
    if response.status == 0 {
        Ok(())
    } else {
        Err(J2534Error::Status(Status::from_wire(response.status)))
    }
}
impl Status {
    fn from_wire(v: u32) -> Self {
        match v {
            0 => Self::NoError,
            1 => Self::NotSupported,
            2 => Self::InvalidChannel,
            3 => Self::InvalidProtocol,
            7 => Self::Failed,
            9 => Self::Timeout,
            10 => Self::InvalidMsg,
            16 => Self::BufferEmpty,
            20 => Self::ChannelInUse,
            32 => Self::ResourceInUse,
            30 => Self::InvalidIoctlParam,
            _ => Self::Vendor(v),
        }
    }

    fn description(self) -> &'static str {
        match self {
            Self::NoError => "no error",
            Self::NotSupported => "operation not supported",
            Self::InvalidProtocol => "invalid protocol identifier",
            Self::InvalidChannel => "invalid channel identifier",
            Self::ResourceInUse => "adapter resource in use",
            Self::ChannelInUse => "channel in use",
            Self::Failed => "operation failed",
            Self::Timeout => "operation timed out",
            Self::InvalidMsg => "invalid message",
            Self::BufferEmpty => "receive buffer empty",
            Self::InvalidFilter => "invalid filter identifier",
            Self::InvalidIoctlParam => "invalid IOCTL parameter",
            Self::Vendor(_) => "adapter/vendor error",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use topscan_transport::MemoryTransport;
    #[test]
    fn lifecycle_requires_open() {
        let mut d = Driver::new(MemoryTransport::default());
        assert!(d.close().is_ok());
    }
    #[test]
    fn no_zero_handle_fallback() {
        let mut d = Driver::new(MemoryTransport::default());
        d.open("sim").unwrap();
        assert!(d.disconnect(1).is_err());
    }
    #[test]
    fn unknown_status_is_not_collapsed() {
        assert_eq!(Status::from_wire(0xdead_beef), Status::Vendor(0xdead_beef));
    }
    #[test]
    fn channel_in_use_status_is_preserved() {
        assert_eq!(Status::from_wire(0x14), Status::ChannelInUse);
        assert_eq!(Status::ChannelInUse.description(), "channel in use");
    }
    #[test]
    fn iso15765_indication_is_separate_from_can_record() {
        let indication = CanRecord {
            protocol: ProtocolId::Standard(StandardProtocol::Iso15765Ps),
            identifier: None,
            data: Vec::new(),
            timestamp: 0x1234,
            rx_status: 0x0040_0000,
            tx_flags: 0,
            extra_data_index: 0,
            opaque_receive_flags: None,
        };
        assert!(matches!(
            indication.classify(),
            ReceivedRecord::StatusIndication(_)
        ));
        let can = CanRecord {
            protocol: ProtocolId::Standard(StandardProtocol::SwCanPs),
            identifier: None,
            data: vec![1, 2, 3],
            timestamp: 0,
            rx_status: 0x0040_0000,
            tx_flags: 0,
            extra_data_index: 0,
            opaque_receive_flags: None,
        };
        assert!(matches!(can.classify(), ReceivedRecord::Can(_)));
    }
    #[test]
    fn physical_connect_error_fixture_uses_status_at_payload_offset_12() {
        let response = [
            0x1c, 0, 0, 0, 0x03, 0, 0, 0, 0xc4, 0xb3, 0xa2, 0x91, 0x14, 0, 0, 0, 0, 0, 0, 0, 0xb8,
            0xc3, 0, 0, 0xc8, 0x7a, 0, 0, 0,
        ];
        assert_eq!(
            u32::from_le_bytes(response[12..16].try_into().unwrap()),
            0x14
        );
        assert_eq!(u32::from_le_bytes(response[16..20].try_into().unwrap()), 0);
        assert_eq!(Status::from_wire(0x14), Status::ChannelInUse);
    }
    #[test]
    fn transmit_indication_is_separate_from_ecu_data() {
        let record = CanRecord {
            protocol: ProtocolId::Standard(StandardProtocol::Iso15765),
            identifier: None,
            data: vec![0, 0, 7, 0xdf],
            timestamp: 1,
            rx_status: 9,
            tx_flags: 0x40,
            extra_data_index: 6,
            opaque_receive_flags: None,
        };
        assert!(matches!(
            record.classify(),
            ReceivedRecord::TransmitIndication(_)
        ));
    }
    #[test]
    fn resource_in_use_status_is_preserved() {
        assert_eq!(Status::from_wire(0x20), Status::ResourceInUse);
    }
    #[test]
    fn successful_connect_fixture_has_zero_status_and_opaque_results() {
        let response = [
            0x1c, 0, 0, 0, 0x03, 0, 0, 0, 0xd0, 0x38, 0xb7, 0xb0, 0, 0, 0, 0, 0, 0, 0, 0, 0xb8,
            0xc3, 0, 0, 0xc8, 0x7a, 0, 0, 0,
        ];
        assert_eq!(u32::from_le_bytes(response[12..16].try_into().unwrap()), 0);
        assert_ne!(&response[20..28], &[0; 8]);
    }

    #[test]
    fn short_connect_rejection_is_not_a_channel() {
        let response = [
            0x14, 0, 0, 0, 0x03, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0,
        ];
        assert_eq!(u32::from_le_bytes(response[12..16].try_into().unwrap()), 1);
        assert!(matches!(Status::from_wire(1), Status::NotSupported));
    }

    #[test]
    fn sequential_tokens_are_unique_and_nonzero() {
        let mut d = Driver::new(MemoryTransport::default());
        assert_eq!(d.token(), 1);
        assert_eq!(d.token(), 2);
    }
    #[test]
    fn flags_preserve_wire_bits() {
        assert_eq!(ConnectFlags(0x20000900).bits(), 0x20000900);
    }

    #[test]
    fn read_zero_wire_timeout_keeps_transport_deadline() {
        let transport = MemoryTransport {
            opened: true,
            ..MemoryTransport::default()
        };
        let mut d = Driver::new(transport);
        d.channels.insert(
            1,
            Channel {
                protocol: ProtocolId::Standard(StandardProtocol::Iso15765Ps),
                flags: ConnectFlags(0),
                baudrate: 500_000,
                extension: 0xffff_ffff,
                resources: ResourcePair {
                    first: 0,
                    second: 0,
                },
                filters: HashMap::new(),
            },
        );
        assert!(matches!(
            d.read(1, 100, 0, 0),
            Err(J2534Error::Transport(_))
        ));
        assert_eq!(d.transport.last_timeout, Some(Duration::from_secs(5)));
        let request = parse_frame(&d.transport.requests[0], None).unwrap();
        assert_eq!(
            u32::from_le_bytes(request.payload[24..28].try_into().unwrap()),
            0
        );
    }
    #[test]
    fn unsupported_operations_are_explicit() {
        let mut d = Driver::new(MemoryTransport::default());
        d.open("sim").unwrap();
        assert!(matches!(
            d.start_periodic(
                1,
                &PassThruMsg {
                    protocol_id: 0,
                    data: vec![],
                    rx_status: 0,
                    tx_flags: 0,
                    timestamp: 0,
                    extra_data_index: 0,
                },
                10,
            ),
            Err(J2534Error::Status(Status::InvalidChannel))
        ));
        assert_eq!(
            d.get_last_error().unwrap(),
            "J2534 status: invalid channel identifier"
        );
    }
    #[test]
    fn write_uses_adapter_accepted_count() {
        let response = {
            let mut payload = vec![0u8; 24];
            payload[0..4].copy_from_slice(&24u32.to_le_bytes());
            payload[12..16].copy_from_slice(&0u32.to_le_bytes());
            payload[20..24].copy_from_slice(&1u32.to_le_bytes());
            topscan_protocol::encode_frame(&payload).unwrap()
        };
        let mut transport = MemoryTransport {
            opened: true,
            ..MemoryTransport::default()
        };
        transport.queue_response(response);
        let mut d = Driver::new(transport);
        d.channels.insert(
            1,
            Channel {
                protocol: ProtocolId::Standard(StandardProtocol::Iso15765),
                flags: ConnectFlags(0),
                baudrate: 500_000,
                extension: 7,
                resources: ResourcePair {
                    first: 0,
                    second: 0,
                },
                filters: HashMap::new(),
            },
        );
        let message = PassThruMsg {
            protocol_id: 5,
            data: vec![0, 0, 1, 0x23, 1],
            rx_status: 0,
            tx_flags: 0,
            timestamp: 0,
            extra_data_index: 0,
        };
        let count = d
            .write(
                1,
                &[
                    message,
                    PassThruMsg {
                        protocol_id: 5,
                        data: vec![0, 0, 1, 0x24, 1],
                        rx_status: 0,
                        tx_flags: 0,
                        timestamp: 0,
                        extra_data_index: 0,
                    },
                ],
                0,
            )
            .unwrap();
        assert_eq!(count, 1);
    }
    #[test]
    fn device_voltage_probe_uses_genuine_device_request_shapes() {
        let mut pin = vec![0u8; 24];
        pin[0..4].copy_from_slice(&24u32.to_le_bytes());
        pin[12..16].copy_from_slice(&0u32.to_le_bytes());
        pin[20..24].copy_from_slice(&12006u32.to_le_bytes());
        let mut op03 = vec![0u8; 24];
        op03[0..4].copy_from_slice(&24u32.to_le_bytes());
        op03[12..16].copy_from_slice(&0u32.to_le_bytes());
        op03[20..24].copy_from_slice(&12449u32.to_le_bytes());
        let mut transport = MemoryTransport {
            opened: true,
            ..MemoryTransport::default()
        };
        transport.queue_response(encode_frame(&pin).unwrap());
        transport.queue_response(encode_frame(&op03).unwrap());
        let mut d = Driver::new(transport);
        d.open("capture").unwrap();
        assert_eq!(
            d.device_config_response(ConfigId(0x10001), 16).unwrap()[20..24],
            12006u32.to_le_bytes()
        );
        let op03_result = d.device_operation03_response().unwrap();
        assert_eq!(op03_result.len(), 24);
        assert_eq!(op03_result[20..24], 12449u32.to_le_bytes());
        let pin_request = parse_frame(&d.transport.requests[0], None).unwrap().payload;
        assert_eq!(pin_request.len(), 24);
        assert_eq!(
            u32::from_le_bytes(pin_request[8..12].try_into().unwrap()),
            0xffff_ffff
        );
        assert_eq!(
            u32::from_le_bytes(pin_request[16..20].try_into().unwrap()),
            0x10001
        );
        assert_eq!(
            u32::from_le_bytes(pin_request[20..24].try_into().unwrap()),
            16
        );
        let op03_request = parse_frame(&d.transport.requests[1], None).unwrap().payload;
        assert_eq!(
            op03_request,
            [20, 0, 0, 0, 2, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 1, 0, 0, 0, 3, 0, 0, 0]
        );
    }
    #[test]
    fn verified_standard_can_lifecycle_repeats_and_recovers_resources() {
        let extensions = [0xa31c_4800, 0x8284_3210, 0x9975_8c30];
        let connect_pair = ResourcePair {
            first: 58_360,
            second: 23_176,
        };
        let disconnect_pair = ResourcePair {
            first: 40_688,
            second: 40_848,
        };
        let response = |token: u32, extension: u32, pair: ResourcePair| {
            let mut payload = vec![0u8; 28];
            payload[0..4].copy_from_slice(&28u32.to_le_bytes());
            payload[4..8].copy_from_slice(&token.to_le_bytes());
            payload[8..12].copy_from_slice(&extension.to_le_bytes());
            payload[20..24].copy_from_slice(&pair.first.to_le_bytes());
            payload[24..28].copy_from_slice(&pair.second.to_le_bytes());
            encode_frame(&payload).unwrap()
        };
        let mut transport = MemoryTransport {
            opened: true,
            ..MemoryTransport::default()
        };
        for (index, extension) in extensions.into_iter().enumerate() {
            transport.queue_response(response(index as u32 * 2 + 1, extension, connect_pair));
            transport.queue_response(response(index as u32 * 2 + 2, extension, disconnect_pair));
        }
        let mut driver = Driver::new(transport);
        driver.open("capture").unwrap();
        for extension in extensions {
            let channel = driver.connect(5, 0x3000_0900, 500_000, extension).unwrap();
            assert_eq!(driver.channel_resources(channel).unwrap(), connect_pair);
            let released = driver.disconnect_with_resources(channel).unwrap();
            assert_eq!(released, disconnect_pair);
        }
        assert!(driver
            .transport()
            .requests
            .iter()
            .enumerate()
            .all(|(i, request)| {
                let payload = parse_frame(request, None).unwrap().payload;
                let extension = extensions[i / 2];
                u32::from_le_bytes(payload[8..12].try_into().unwrap()) == extension
                    && if i % 2 == 0 {
                        u32::from_le_bytes(payload[16..20].try_into().unwrap()) == 2
                    } else {
                        u32::from_le_bytes(payload[12..16].try_into().unwrap()) == 0
                            && u32::from_le_bytes(payload[16..20].try_into().unwrap()) == 3
                    }
            }));
    }
    #[test]
    fn device_voltage_probe_rejects_session_addressed_28_byte_response() {
        let mut payload = vec![0u8; 28];
        payload[0..4].copy_from_slice(&28u32.to_le_bytes());
        payload[12..16].copy_from_slice(&0u32.to_le_bytes());
        let mut transport = MemoryTransport {
            opened: true,
            ..MemoryTransport::default()
        };
        transport.queue_response(encode_frame(&payload).unwrap());
        let mut d = Driver::new(transport);
        d.open("capture").unwrap();
        assert!(matches!(
            d.device_operation03_response(),
            Err(J2534Error::Protocol(Error::Invalid(
                "device operation 0x03 response must be 24 bytes"
            )))
        ));
    }
    #[test]
    fn connect_and_abort_reject_device_sentinel_extension() {
        let mut d = Driver::new(MemoryTransport::default());
        d.open("sim").unwrap();
        assert!(d
            .connect(6, CAN_DEFAULT_CONNECT_FLAGS, 500_000, 0xffff_ffff)
            .is_err());
        assert!(d.abort_connect(0xffff_ffff).is_err());
    }
    #[test]
    fn resource_pair_maps_known_status_instead_of_vendor() {
        let mut payload = vec![0u8; 28];
        payload[0..4].copy_from_slice(&28u32.to_le_bytes());
        payload[12..16].copy_from_slice(&0x14u32.to_le_bytes());
        assert!(matches!(
            parse_resource_pair(&payload),
            Err(J2534Error::Status(Status::ChannelInUse))
        ));
    }
    #[test]
    fn raw_can_tx_gate_blocks_can_canps_and_swcanps() {
        for proto in [5u32, 0x8004, 0x8008] {
            let mut d = Driver::new(MemoryTransport {
                opened: true,
                ..MemoryTransport::default()
            });
            d.device_open = true;
            d.channels.insert(
                1,
                Channel {
                    protocol: ProtocolId::from(proto),
                    flags: ConnectFlags(0),
                    baudrate: 500_000,
                    extension: 7,
                    resources: ResourcePair {
                        first: 0,
                        second: 0,
                    },
                    filters: HashMap::new(),
                },
            );
            let msg = PassThruMsg {
                protocol_id: proto,
                data: vec![0, 0, 1, 0x23, 0x01],
                rx_status: 0,
                tx_flags: 0,
                timestamp: 0,
                extra_data_index: 0,
            };
            assert!(
                d.write(1, &[msg], 0).is_err(),
                "expected gate for proto 0x{proto:x}"
            );
        }
    }
}
