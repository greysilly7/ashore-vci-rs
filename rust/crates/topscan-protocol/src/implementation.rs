// SPDX-FileCopyrightText: 2026 TopScan project contributors
// SPDX-License-Identifier: AGPL-3.0-only
use std::fmt;

pub const MAGIC: u32 = 0xaaaa5555;
pub const PASS_FILTER: u32 = 1;
pub const BLOCK_FILTER: u32 = 2;
pub const FLOW_CONTROL_FILTER: u32 = 3;
pub const OP_CONNECT: u32 = 2;
pub const OP_DISCONNECT: u32 = 3;
pub const OP_READ: u32 = 4;
pub const OP_WRITE: u32 = 5;
pub const OP_FILTER: u32 = 8;
pub const OP_VERSION: u32 = 0x0b;
pub const DATA_RATE: u32 = 1;
pub const FD_CAN_DATA_PHASE_RATE: u32 = 0x805c;
pub const FD_ISO15765_TX_DATA_LENGTH: u32 = 0x805d;
pub const HS_CAN_TERMINATION: u32 = 0x805e;
pub const CAN_FD_DATA_PHASE_RATE: u32 = 0x10010;
pub const CAN_FD_TC_DATA_LENGTH: u32 = 0x10011;
pub const CAN_FD_TERMINATION: u32 = 0x10012;
pub const CAN_FD_TYPE: u32 = 0x10013;
pub const CAN_MIXED_FORMAT: u32 = 0x8000;
pub const J1962_PINS: u32 = 0x8001;
pub const CAN_PS: u32 = 0x8004;
pub const ISO15765_PS: u32 = 0x8005;
pub const SW_ISO15765_PS: u32 = 0x8007;
pub const SW_CAN_PS: u32 = 0x8008;
/// Native `stPassThruMsgTx::Tx` allocates one 0x1038-byte slot per record.
pub const NATIVE_MESSAGE_SLOT_SIZE: usize = 0x1038;
/// The native slot leaves 28 bytes for the PASSTHRU_MSG header.
pub const NATIVE_MESSAGE_DATA_CAPACITY: usize = NATIVE_MESSAGE_SLOT_SIZE - 28;
/// J2534-2 CAN-FD protocol identifiers. Native TopScan acceptance is unverified.
pub const FD_CAN_PS: u32 = 0x8011;
pub const FD_ISO15765_PS: u32 = 0x8012;
/// Successful device-level operation responses commonly use this sentinel
/// extension; rejected responses may echo the request extension instead.
pub const DEVICE_RESPONSE_EXTENSION: u32 = 0xffff_ffff;

pub const ERR_BUFFER_EMPTY: u32 = 0x10;
/// Default Connect flags used by the supported CAN profiles.
///
/// The value is retained as a protocol constant; callers should select the
/// profile appropriate for their adapter and bus.
pub const CAN_DEFAULT_CONNECT_FLAGS: u32 = 0x0000_0900;
/// Requests an adapter-side receive buffer for monitor profiles.
pub const CAN_EXTRA_BUFFER_CONNECT_FLAG: u32 = 0x1000_0000;
/// Requests listen-only operation for receive-only monitor profiles.
pub const CAN_SILENT_CONNECT_FLAG: u32 = 0x2000_0000;
/// Maximum concurrently open protocol channels supported by this driver.
pub const MAX_CONCURRENT_CHANNELS: usize = 3;
/// Wired host transport baud rate.
pub const USART1_HOST_BAUD_RATE: u32 = 4_000_000;
pub const USART1_DMA_RX_BUFFER_BYTES: usize = 1024;
/// Bluetooth module UART baud rate.
pub const USART2_BT_BAUD_RATE: u32 = 115_200;
/// Native USB identifiers, when the adapter exposes its native USB mode.
pub const NATIVE_USB_VID: u16 = 0xa8a8;
pub const NATIVE_USB_PID: u16 = 0x2534;
/// Maximum payload bytes accepted by the echo operation.
pub const ECHO_TEST_MAX_BYTES: usize = 0x1100;
/// Control namespaces verified in `VciDispatch_HandlePacket` (`0x08054090`).
pub const CTRL_J2534: u32 = 0;
pub const CTRL_IOCTL: u32 = 1;
pub const CTRL_DEVICE_BT_GPIO: u32 = 2;
pub const CTRL_STUB: u32 = 3;
pub const CTRL_EXT_8152: u32 = 4;
pub const OP_HEARTBEAT_PING: u32 = 0x20010;
pub const OP_GET_MCU_GPIO_PIN_STATUS: u32 = 0x20020;
/// Standard CAN broadcast monitor Connect flags (`extra buffer | silent | 0x900`).
pub const CAN_MONITOR_CONNECT_FLAGS: u32 =
    CAN_EXTRA_BUFFER_CONNECT_FLAG | CAN_SILENT_CONNECT_FLAG | CAN_DEFAULT_CONNECT_FLAGS;
/// Native CAN-FD arbitration rate default.
pub const CAN_FD_DEFAULT_ARBITRATION_RATE: u32 = 500_000;
pub const CAN_FD_CONNECT_FLAGS: u32 = CAN_DEFAULT_CONNECT_FLAGS;
/// GMW17753 CAN-FD protocol identifiers.
pub const FD_ISO15765_GMW17753_PS: u32 = 0x1000c;
pub const FD_CAN_GMW17753_PS: u32 = 0x1000d;
pub const MDI2_CAN_FD_PS: u32 = FD_CAN_GMW17753_PS;
pub const CAN_FD_STANDARD_TX_FLAG: u32 = 0x180000;
/// Enables the adapter's receive-buffer close/clear behavior for supported
/// message profiles.
pub const TX_FLAG_CLS_RX_BUFFER: u32 = 0x4000_0000;
pub const SW_CAN_HV_TX_FLAG: u32 = 0x400;

pub fn native_can_fd_tx_flags(base: u32, arbitration_rate: u32, mdi2: bool) -> u32 {
    if arbitration_rate <= CAN_FD_DEFAULT_ARBITRATION_RATE {
        return base;
    }
    base | if mdi2 {
        0x0300_0000
    } else {
        CAN_FD_STANDARD_TX_FLAG
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    Truncated,
    Invalid(&'static str),
    FrameTooLarge,
    Correlation { expected: u32, actual: u32 },
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for Error {}

pub fn crc32c(data: &[u8]) -> u32 {
    let mut crc = 0u32;
    for &byte in data {
        crc ^= byte as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0x82f63b78
            } else {
                crc >> 1
            };
        }
    }
    crc
}
fn put(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}
fn get(data: &[u8], at: usize) -> Result<u32, Error> {
    data.get(at..at + 4)
        .map(|x| u32::from_le_bytes(x.try_into().unwrap()))
        .ok_or(Error::Truncated)
}

pub fn encode_frame(payload: &[u8]) -> Result<Vec<u8>, Error> {
    if payload.len() < 8 {
        return Err(Error::Invalid("payload must contain length and token"));
    }
    let total = payload.len().checked_add(20).ok_or(Error::FrameTooLarge)?;
    let total_u32 = u32::try_from(total).map_err(|_| Error::FrameTooLarge)?;
    let token = get(payload, 4)?;
    let mut out = Vec::with_capacity(total);
    put(&mut out, MAGIC);
    put(&mut out, total_u32);
    put(&mut out, token);
    put(&mut out, MAGIC.wrapping_add(total_u32).wrapping_add(token));
    out.extend_from_slice(payload);
    put(&mut out, crc32c(payload));
    Ok(out)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub token: u32,
    pub payload: Vec<u8>,
}
pub fn parse_frame(raw: &[u8], expected: Option<u32>) -> Result<Frame, Error> {
    if raw.len() < 20 {
        return Err(Error::Truncated);
    }
    let magic = get(raw, 0)?;
    let total = get(raw, 4)?;
    let token = get(raw, 8)?;
    let sum = get(raw, 12)?;
    if magic != MAGIC || total as usize != raw.len() || total < 20 {
        return Err(Error::Invalid("frame header"));
    }
    if sum != MAGIC.wrapping_add(total).wrapping_add(token) {
        return Err(Error::Invalid("header checksum"));
    }
    let payload = &raw[16..raw.len() - 4];
    if crc32c(payload) != get(raw, raw.len() - 4)? {
        return Err(Error::Invalid("crc32c"));
    }
    if let Some(want) = expected {
        if token != want {
            return Err(Error::Correlation {
                expected: want,
                actual: token,
            });
        }
    }
    Ok(Frame {
        token,
        payload: payload.to_vec(),
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OperationResponse {
    pub length: u32,
    pub token: u32,
    pub extension: u32,
    pub status: u32,
    pub reserved: u32,
}

pub fn parse_operation_response(payload: &[u8]) -> Result<OperationResponse, Error> {
    if payload.len() < 20 {
        return Err(Error::Truncated);
    }
    let response = OperationResponse {
        length: get(payload, 0)?,
        token: get(payload, 4)?,
        extension: get(payload, 8)?,
        status: get(payload, 12)?,
        reserved: get(payload, 16)?,
    };
    if response.length as usize != payload.len() || response.length < 20 {
        return Err(Error::Invalid("operation response length"));
    }
    Ok(response)
}

pub struct FrameStream {
    buf: Vec<u8>,
    max_frame: usize,
}
impl FrameStream {
    pub fn new(max_frame: usize) -> Self {
        Self {
            buf: Vec::new(),
            max_frame,
        }
    }
    pub fn feed(&mut self, chunk: &[u8]) -> Result<Vec<Frame>, Error> {
        let max_buf = self.max_frame.saturating_mul(2).max(20);
        if self.buf.len().saturating_add(chunk.len()) > max_buf {
            return Err(Error::FrameTooLarge);
        }
        self.buf.extend_from_slice(chunk);
        let magic = MAGIC.to_le_bytes();
        let mut out = Vec::new();
        loop {
            let Some(start) = self.buf.windows(4).position(|w| w == magic) else {
                if self.buf.len() > 3 {
                    let n = self.buf.len() - 3;
                    self.buf.drain(..n);
                }
                break;
            };
            if start > 0 {
                self.buf.drain(..start);
            }
            if self.buf.len() < 8 {
                break;
            }
            let total = get(&self.buf, 4)? as usize;
            if total < 20 || total > self.max_frame {
                self.buf.drain(..4);
                continue;
            }
            if self.buf.len() < total {
                break;
            }
            let raw = self.buf[..total].to_vec();
            self.buf.drain(..total);
            out.push(parse_frame(&raw, None)?);
        }
        Ok(out)
    }
    pub fn buffered_len(&self) -> usize {
        self.buf.len()
    }
}

pub fn config_payload(token: u32, extension: u32, id: u32, value: u32) -> Vec<u8> {
    let mut b = Vec::with_capacity(32);
    for v in [32, token, extension, 1, id, value, 0, 0] {
        put(&mut b, v);
    }
    b
}
pub fn preconnect_config_payload(token: u32, extension: u32, id: u32, value: u32) -> Vec<u8> {
    let mut b = Vec::with_capacity(32);
    if id == 0x10020 {
        for v in [32, token, extension, 1, id, value, 0, 0] {
            put(&mut b, v);
        }
    } else {
        for v in [24, token, extension, 1, id, value] {
            put(&mut b, v);
        }
    }
    b
}
pub fn channel_config_payload(token: u32, extension: u32, id: u32, value: u32) -> Vec<u8> {
    let mut b = Vec::with_capacity(32);
    for v in [32, token, extension, 1, 2, 1, id, value] {
        put(&mut b, v);
    }
    b
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceConfigBatch {
    pub selector: u32,
    pub values: Vec<(u32, u32)>,
}

/// Decode a captured device-level configuration batch without assigning
/// semantics to its selector or values.
pub fn parse_device_config_batch(payload: &[u8]) -> Result<DeviceConfigBatch, Error> {
    let declared = get(payload, 0)? as usize;
    if declared != payload.len() || payload.len() < 24 {
        return Err(Error::Invalid("invalid device config batch length"));
    }
    let count = get(payload, 20)? as usize;
    let expected = 24usize.saturating_add(count.saturating_mul(8));
    if expected != payload.len() {
        return Err(Error::Invalid("invalid device config batch count"));
    }
    let selector = get(payload, 16)?;
    let mut values = Vec::with_capacity(count);
    for i in 0..count {
        let off = 24 + i * 8;
        values.push((get(payload, off)?, get(payload, off + 4)?));
    }
    Ok(DeviceConfigBatch { selector, values })
}
#[cfg(test)]
mod device_config_tests {
    use super::*;

    #[test]
    fn parses_captured_device_config_batch() {
        let mut payload = Vec::new();
        for value in [
            0x38,
            1,
            0xffff_ffff,
            1,
            0x8007,
            4,
            0x10000,
            0,
            0x10001,
            0,
            0x10002,
            0,
            0x10003,
            0,
        ] {
            put(&mut payload, value);
        }
        let parsed = parse_device_config_batch(&payload).unwrap();
        assert_eq!(parsed.selector, 0x8007);
        assert_eq!(parsed.values.len(), 4);
        assert_eq!(parsed.values[0], (0x10000, 0));
    }
}

pub fn connect_payload(
    token: u32,
    extension: u32,
    protocol: u32,
    flags: u32,
    baudrate: u32,
) -> Vec<u8> {
    let mut b = Vec::with_capacity(32);
    for v in [
        32, token, extension, 0, OP_CONNECT, protocol, flags, baudrate,
    ] {
        put(&mut b, v);
    }
    b
}
/// Device-addressed READ_VBATT request. It uses operation 0x03 with control 1.
pub fn read_vbatt_payload(token: u32) -> Vec<u8> {
    let mut b = Vec::with_capacity(20);
    for v in [20, token, DEVICE_RESPONSE_EXTENSION, 1, OP_DISCONNECT] {
        put(&mut b, v);
    }
    b
}
/// Session-addressed channel teardown. It uses operation 0x03 with control 0.
pub fn channel_disconnect_payload(token: u32, extension: u32) -> Vec<u8> {
    let mut b = Vec::with_capacity(20);
    for v in [20, token, extension, 0, OP_DISCONNECT] {
        put(&mut b, v);
    }
    b
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompactCanRecord {
    pub packed_protocol_flags: u32,
    pub timestamp: u32,
    pub identifier: u32,
    /// The complete native eight-byte storage area, including any padding.
    pub data: [u8; 8],
    /// Provisional length inferred from the native packed word. Native code
    /// proving this field is a CAN DLC remains unavailable.
    pub payload_len: usize,
}

pub fn compact_can_payload_len(packed_protocol_flags: u32) -> Result<usize, Error> {
    let dlc = ((packed_protocol_flags >> 24) & 0x0f) as usize;
    let payload_len = dlc
        .checked_sub(4)
        .ok_or(Error::Invalid("invalid compact CAN DLC"))?;
    if payload_len > 8 {
        return Err(Error::Invalid("compact CAN payload exceeds eight bytes"));
    }
    Ok(payload_len)
}

pub fn parse_compact_can_records(
    payload: &[u8],
    offset: usize,
    count: usize,
) -> Result<Vec<CompactCanRecord>, Error> {
    let end = offset
        .checked_add(
            count
                .checked_mul(24)
                .ok_or(Error::Invalid("record count overflow"))?,
        )
        .ok_or(Error::Invalid("record length overflow"))?;
    if end > payload.len() {
        return Err(Error::Truncated);
    }
    let mut records = Vec::with_capacity(count);
    for chunk in payload[offset..end].as_chunks::<24>().0 {
        if get(chunk, 0)? != 24 {
            return Err(Error::Invalid("invalid compact CAN record length"));
        }
        let packed_protocol_flags = get(chunk, 4)?;
        let payload_len = compact_can_payload_len(packed_protocol_flags)?;
        let mut data = [0u8; 8];
        data.copy_from_slice(&chunk[16..24]);
        records.push(CompactCanRecord {
            packed_protocol_flags,
            timestamp: get(chunk, 8)?,
            identifier: u32::from_be_bytes(chunk[12..16].try_into().unwrap()),
            data,
            payload_len,
        });
    }
    Ok(records)
}
#[cfg(test)]
mod compact_can_tests {
    use super::*;

    #[test]
    fn parses_genuine_raw_can_response() {
        let payload = [
            0x60, 0, 0, 0, 0x0b, 0x20, 0x69, 0xfc, 0xa2, 0x72, 0xa8, 0x37, 0, 0, 0, 0, 0, 0, 0, 0,
            3, 0, 0, 0, 0x18, 0, 0, 0, 5, 0, 0, 0x8c, 0x5e, 0xca, 1, 0, 0, 0, 1, 0xe5, 0x44, 0xfe,
            0xe2, 0x50, 0, 0, 2, 0xb0, 0x18, 0, 0, 0, 5, 0, 0, 0x8c, 0xd3, 0xca, 1, 0, 0, 0, 1,
            0xe7, 1, 0x90, 0, 0, 0, 0, 0x22, 0x44, 0x18, 0, 0, 0, 5, 0, 0, 0x8c, 0x4b, 0xcb, 1, 0,
            0, 0, 1, 0xe9, 0x0f, 0xe4, 0, 0x0e, 0, 2, 0x20, 0,
        ];
        let records = parse_compact_can_records(&payload, 24, 3).unwrap();
        assert_eq!(
            records.iter().map(|r| r.identifier).collect::<Vec<_>>(),
            [0x1e5, 0x1e7, 0x1e9]
        );
        assert_eq!(records[0].packed_protocol_flags, 0x8c000005);
        assert_eq!(records[0].timestamp, 117342);
        assert_eq!(
            records[2].data,
            [0x0f, 0xe4, 0x00, 0x0e, 0x00, 0x02, 0x20, 0]
        );
    }
    #[test]
    fn derives_demonstrated_compact_can_payload_lengths() {
        for (packed, length) in [
            (0x8c00_0005, 8),
            (0x8b00_0005, 7),
            (0x8a00_0005, 6),
            (0x8900_0005, 5),
            (0x8800_0005, 4),
            (0x8700_0005, 3),
            (0x8600_0005, 2),
            (0x8500_0005, 1),
        ] {
            assert_eq!(compact_can_payload_len(packed).unwrap(), length);
        }
    }
}
pub fn read_payload(token: u32, extension: u32, max_messages: u32, timeout: u32) -> Vec<u8> {
    let mut b = Vec::with_capacity(28);
    for v in [28, token, extension, 0, OP_READ, max_messages, timeout] {
        put(&mut b, v);
    }
    b
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StandardCanTx {
    pub identifier: u32,
    pub extended: bool,
    pub payload: Vec<u8>,
    pub tx_flags: u32,
}

impl StandardCanTx {
    pub fn new(
        identifier: u32,
        extended: bool,
        payload: Vec<u8>,
        tx_flags: u32,
    ) -> Result<Self, Error> {
        let max_id = if extended { 0x1fff_ffff } else { 0x7ff };
        if identifier > max_id {
            return Err(Error::Invalid("CAN identifier exceeds selected format"));
        }
        if payload.len() > 8 {
            return Err(Error::Invalid("Classical CAN payload exceeds eight bytes"));
        }
        Ok(Self {
            identifier,
            extended,
            payload,
            tx_flags,
        })
    }

    pub fn message(&self) -> Message {
        let mut data = Vec::with_capacity(4 + self.payload.len());
        data.extend_from_slice(&self.identifier.to_be_bytes());
        data.extend_from_slice(&self.payload);
        Message {
            protocol_id: 5,
            rx_status: 0,
            tx_flags: self.tx_flags,
            timestamp: 0,
            data,
            extra_data_index: 0,
        }
    }
}
/// Models the recovered internal `CVciLinkCan::PackSendOneFrame` transform.
///
/// `insert` corresponds to `CSendFrame + 0xd0`; `format` corresponds to
/// `CSendFrame + 0xd2`. They are separate native fields. This is an internal
/// VCI buffer transform, not the TopScan RFCOMM envelope.
pub fn pack_native_can_vci_buffer(
    source: &[u8],
    insert: bool,
    format: u8,
) -> Result<Vec<u8>, Error> {
    if source.is_empty() {
        return Err(Error::Invalid("empty native CAN buffer"));
    }
    if !insert || source.len() < 4 {
        return Ok(source.to_vec());
    }
    let mut packed = Vec::with_capacity(source.len() + 1);
    packed.extend_from_slice(&source[..4]);
    packed.push(format);
    packed.extend_from_slice(&source[4..]);
    Ok(packed)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub protocol_id: u32,
    pub rx_status: u32,
    pub tx_flags: u32,
    pub timestamp: u32,
    pub data: Vec<u8>,
    pub extra_data_index: u32,
}
pub fn message_record(m: &Message) -> Vec<u8> {
    let padded_len = (m.data.len() + 3) & !3;
    let mut b = Vec::with_capacity(28 + padded_len);
    put(&mut b, (28 + padded_len) as u32);
    for v in [
        m.protocol_id,
        m.rx_status,
        m.tx_flags,
        m.timestamp,
        m.data.len() as u32,
        m.extra_data_index,
    ] {
        put(&mut b, v);
    }
    b.extend_from_slice(&m.data);
    b.resize(28 + padded_len, 0);
    b
}
pub fn write_payload(token: u32, extension: u32, messages: &[Message]) -> Vec<u8> {
    let records: Vec<_> = messages.iter().flat_map(message_record).collect();
    let size = 28 + records.len();
    let mut b = Vec::with_capacity(size);
    for v in [
        size as u32,
        token,
        extension,
        0,
        OP_WRITE,
        messages.len() as u32,
        0,
    ] {
        put(&mut b, v);
    }
    b.extend_from_slice(&records);
    b
}
pub fn filter_record(m: &Message) -> Vec<u8> {
    let mut b = Vec::with_capacity(40);
    for v in [
        40u32,
        m.protocol_id,
        m.tx_flags,
        m.timestamp,
        0,
        m.rx_status,
        m.extra_data_index,
    ] {
        put(&mut b, v);
    }
    let mut data = m.data.clone();
    data.resize(12, 0);
    b.extend_from_slice(&data[..12]);
    b
}
pub fn filter_payload(
    token: u32,
    extension: u32,
    filter_type: u32,
    messages: &[Message],
) -> Vec<u8> {
    let size = 24 + messages.iter().map(|_| 40).sum::<usize>();
    let mut b = Vec::with_capacity(size);
    for v in [size as u32, token, extension, 0, OP_FILTER, filter_type] {
        put(&mut b, v);
    }
    for message in messages {
        b.extend_from_slice(&filter_record(message));
    }
    b
}
pub fn stop_filter_payload(token: u32, extension: u32, filter: u32) -> Vec<u8> {
    let mut b = Vec::with_capacity(24);
    for v in [24, token, extension, 0, 9, filter] {
        put(&mut b, v);
    }
    b
}

pub fn version_payload(token: u32) -> Vec<u8> {
    let mut b = Vec::with_capacity(20);
    for v in [20, token, 0xffff_ffff, 0, OP_VERSION] {
        put(&mut b, v);
    }
    b
}
pub fn identification_payload(token: u32) -> Vec<u8> {
    let mut b = Vec::with_capacity(44);
    put(&mut b, 44);
    put(&mut b, token);
    put(&mut b, 0xffff_ffff);
    b.extend_from_slice(&[0; 8]);
    b.extend_from_slice(b"J2534-1:ArtiDiag VCI");
    b.extend_from_slice(&[0; 4]);
    b
}
#[cfg(test)]
mod identification_tests {
    use super::identification_payload;

    #[test]
    fn identification_payload_matches_expected_layout() {
        let payload = identification_payload(0x11223344);
        assert_eq!(payload.len(), 44);
        assert_eq!(&payload[0..4], &44u32.to_le_bytes());
        assert_eq!(&payload[4..8], &0x11223344u32.to_le_bytes());
        assert_eq!(&payload[8..12], &0xffff_ffffu32.to_le_bytes());
        assert_eq!(&payload[12..20], &[0; 8]);
        assert_eq!(&payload[20..40], b"J2534-1:ArtiDiag VCI");
        assert_eq!(&payload[40..44], &[0; 4]);
    }
}

pub fn ioctl_payload(token: u32, extension: u32, ioctl: u32, data: &[u32]) -> Vec<u8> {
    let size = 24 + data.len() * 4;
    let mut b = Vec::with_capacity(size);
    for v in [size as u32, token, extension, 0, 0x06, ioctl] {
        put(&mut b, v);
    }
    for value in data {
        put(&mut b, *value);
    }
    b
}

pub fn response_status(payload: &[u8]) -> Result<u32, Error> {
    get(payload, 12)
}

pub fn parse_message_records(
    payload: &[u8],
    offset: usize,
    count: usize,
) -> Result<Vec<Message>, Error> {
    if offset > payload.len() {
        return Err(Error::Truncated);
    }
    let max_possible = (payload.len() - offset) / 28;
    if count > max_possible {
        return Err(Error::Truncated);
    }
    let mut at = offset;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let record_len = get(payload, at)? as usize;
        if record_len < 28 || at.checked_add(record_len).ok_or(Error::Truncated)? > payload.len() {
            return Err(Error::Invalid("message record length"));
        }
        let protocol_id = get(payload, at + 4)?;
        let rx_status = get(payload, at + 8)?;
        let tx_flags = get(payload, at + 12)?;
        let timestamp = get(payload, at + 16)?;
        let data_size = get(payload, at + 20)? as usize;
        let extra_data_index = get(payload, at + 24)?;
        if data_size > record_len - 28 {
            return Err(Error::Invalid("message data length"));
        }
        out.push(Message {
            protocol_id,
            rx_status,
            tx_flags,
            timestamp,
            data: payload[at + 28..at + 28 + data_size].to_vec(),
            extra_data_index,
        });
        at += record_len;
    }
    Ok(out)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn frame_roundtrip_and_fragmentation() {
        let payload = config_payload(7, 9, J1962_PINS, 0x060e);
        let raw = encode_frame(&payload).unwrap();
        let mut s = FrameStream::new(65536);
        assert!(s.feed(&raw[..5]).unwrap().is_empty());
        assert_eq!(s.feed(&raw[5..]).unwrap()[0].payload, payload);
    }
    #[test]
    fn large_frame_stream_keeps_fragmented_and_coalesced_frames() {
        let payload = vec![0x5a; 4024];
        let raw = encode_frame(&payload).unwrap();
        assert_eq!(raw.len(), 4044);
        let second = encode_frame(&config_payload(2, 3, J1962_PINS, 4)).unwrap();
        let mut s = FrameStream::new(65536);
        let mut frames = Vec::new();
        for chunk in raw.chunks(256) {
            frames.extend(s.feed(chunk).unwrap());
        }
        assert_eq!(frames.len(), 1);
        frames.extend(s.feed(&second).unwrap());
        assert_eq!(frames.len(), 2);
        assert_eq!(frames.remove(0).payload, payload);
        let second_payload = config_payload(2, 3, J1962_PINS, 4);
        assert_eq!(frames.remove(0).payload, second_payload);
    }
    #[test]
    fn sw_can_mixed_read_response_decodes_one_hundred_records() {
        let mut payload = Vec::with_capacity(24 + 100 * 40);
        for value in [4024u32, 0x1122_3344, 7, 0, 0, 100] {
            payload.extend_from_slice(&value.to_le_bytes());
        }
        for i in 0..100u32 {
            payload.extend_from_slice(&40u32.to_le_bytes());
            payload.extend_from_slice(&0x8008u32.to_le_bytes());
            payload.extend_from_slice(&0u32.to_le_bytes());
            payload.extend_from_slice(&0u32.to_le_bytes());
            payload.extend_from_slice(&(i + 1).to_le_bytes());
            payload.extend_from_slice(&12u32.to_le_bytes());
            payload.extend_from_slice(&0u32.to_le_bytes());
            payload.extend_from_slice(&[0x10, 0x20, 0x30, i as u8, 0, 0, 0, 0, 0, 0, 0, 0]);
        }
        let raw = encode_frame(&payload).unwrap();
        let frame = parse_frame(&raw, Some(0x1122_3344)).unwrap();
        let records = parse_message_records(&frame.payload, 24, 100).unwrap();
        assert_eq!(records.len(), 100);
        assert!(records.iter().all(|m| m.protocol_id == 0x8008));
        assert_eq!(
            records[99].data,
            vec![0x10, 0x20, 0x30, 99, 0, 0, 0, 0, 0, 0, 0, 0]
        );
    }
    #[test]
    fn malformed_frame_rejected() {
        let mut raw = encode_frame(&config_payload(1, 2, 3, 4)).unwrap();
        raw[4] = 0;
        assert!(parse_frame(&raw, None).is_err());
    }
    #[test]
    fn standard_constants() {
        assert_eq!(CAN_PS, 0x8004);
        assert_eq!(ISO15765_PS, 0x8005);
        assert_eq!(SW_CAN_PS, 0x8008);
    }
    #[test]
    fn variable_message_roundtrip() {
        let m = Message {
            protocol_id: CAN_PS,
            rx_status: 0,
            tx_flags: 0,
            timestamp: 7,
            data: vec![1, 2, 3],
            extra_data_index: 0,
        };
        let records = message_record(&m);
        assert_eq!(
            parse_message_records(&records, 0, 1).unwrap()[0].data,
            vec![1, 2, 3]
        );
    }
    #[test]
    fn unknown_status_is_preserved() {
        let mut payload = vec![0u8; 16];
        payload[12..16].copy_from_slice(&0xdead_beefu32.to_le_bytes());
        assert_eq!(response_status(&payload).unwrap(), 0xdead_beef);
    }
    #[test]
    fn stop_filter_preserves_raw_handle() {
        let p = stop_filter_payload(0x11223344, 0x55667788, 0x20000000);
        assert_eq!(p.len(), 24);
        assert_eq!(u32::from_le_bytes(p[16..20].try_into().unwrap()), 9);
        assert_eq!(
            u32::from_le_bytes(p[20..24].try_into().unwrap()),
            0x20000000
        );
    }
    #[test]
    fn type1_filter_records_are_forty_bytes() {
        let m = Message {
            protocol_id: 5,
            rx_status: 4,
            tx_flags: 0x100,
            timestamp: 0,
            data: vec![0; 8],
            extra_data_index: 0,
        };
        let record = filter_record(&m);
        assert_eq!(record.len(), 40);
        assert_eq!(u32::from_le_bytes(record[0..4].try_into().unwrap()), 40);
        assert_eq!(u32::from_le_bytes(record[4..8].try_into().unwrap()), 5);
        assert_eq!(u32::from_le_bytes(record[8..12].try_into().unwrap()), 0x100);
        assert_eq!(u32::from_le_bytes(record[20..24].try_into().unwrap()), 4);
        assert_eq!(&record[28..40], &[0; 12]);
    }
    #[test]
    fn header_checksum_is_full_wrapping_u32_little_endian() {
        for (payload_len, token) in [
            (8usize, 0u32),
            (12, 0x01020304),
            (0x100, 0xffff_fffe),
            (0xffff - 20, 0xdead_beef),
        ] {
            let mut payload = vec![0u8; payload_len];
            payload[4..8].copy_from_slice(&token.to_le_bytes());
            let frame = encode_frame(&payload).unwrap();
            let total = frame.len() as u32;
            let expected = MAGIC.wrapping_add(total).wrapping_add(token);
            assert_eq!(
                u32::from_le_bytes(frame[12..16].try_into().unwrap()),
                expected
            );
            assert_eq!(&frame[12..16], &expected.to_le_bytes());
            assert_eq!(u32::from_le_bytes(frame[8..12].try_into().unwrap()), token);
            assert_eq!(
                crc32c(&payload),
                u32::from_le_bytes(frame[frame.len() - 4..].try_into().unwrap())
            );
        }
    }

    #[test]
    fn each_header_checksum_byte_is_validated_independently() {
        let payload = config_payload(0x11223344, 0x55667788, J1962_PINS, 0x060e);
        let frame = encode_frame(&payload).unwrap();
        for index in 12..16 {
            let mut damaged = frame.clone();
            damaged[index] ^= 1;
            assert!(matches!(
                parse_frame(&damaged, None),
                Err(Error::Invalid("header checksum"))
            ));
        }
    }

    #[test]
    fn checksum_and_crc_are_independent_validations() {
        let payload = config_payload(7, 9, J1962_PINS, 0x060e);
        let frame = encode_frame(&payload).unwrap();
        let mut checksum_bad = frame.clone();
        checksum_bad[12] ^= 0x80;
        assert!(parse_frame(&checksum_bad, None).is_err());
        let mut crc_bad = frame;
        let last = crc_bad.len() - 1;
        crc_bad[last] ^= 0x80;
        assert!(matches!(
            parse_frame(&crc_bad, None),
            Err(Error::Invalid("crc32c"))
        ));
    }
    #[test]
    fn native_can_vci_pack_separates_condition_and_format_byte() {
        let source = [1, 2, 3, 4, 5, 6];
        assert_eq!(
            pack_native_can_vci_buffer(&source, true, 0x40).unwrap(),
            [1, 2, 3, 4, 0x40, 5, 6]
        );
        assert_eq!(
            pack_native_can_vci_buffer(&source, true, 0).unwrap(),
            [1, 2, 3, 4, 0, 5, 6]
        );
        assert_eq!(
            pack_native_can_vci_buffer(&source, false, 0x40).unwrap(),
            source
        );
        for len in [1usize, 3, 4, 5, 8, 64] {
            let input = vec![0xA5; len];
            let output = pack_native_can_vci_buffer(&input, true, 0x40).unwrap();
            assert_eq!(output.len(), if len >= 4 { len + 1 } else { len });
        }
        assert!(pack_native_can_vci_buffer(&[], true, 0x40).is_err());
    }
    #[test]
    fn standard_can_tx_is_typed_and_ordinary_variable_length() {
        let tx = StandardCanTx::new(0x7e0, false, vec![0x02, 0x01, 0x00], 0x40).unwrap();
        let record = message_record(&tx.message());
        assert_eq!(u32::from_le_bytes(record[0..4].try_into().unwrap()), 36);
        assert_eq!(u32::from_le_bytes(record[4..8].try_into().unwrap()), 5);
        assert_eq!(&record[28..35], &[0, 0, 7, 0xe0, 2, 1, 0]);
        assert_eq!(record[35], 0);
        assert!(StandardCanTx::new(0x800, false, vec![], 0).is_err());
        assert!(StandardCanTx::new(0x7e0, false, vec![0; 9], 0).is_err());
    }
}
