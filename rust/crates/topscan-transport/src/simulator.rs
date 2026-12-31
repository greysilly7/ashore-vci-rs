// SPDX-FileCopyrightText: 2026 TopScan project contributors
// SPDX-License-Identifier: AGPL-3.0-only
//! Evidence-based, stateful, multi-channel TopScan VCI simulator.
//!
//! All expected request layouts, Connect flag masks, and OBD-II addressing
//! rules are expressed as independent literals derived from verified primary
//! captures and native disassembly — NOT imported from `topscan-diagnostics`.
//!
//! Resource pair values (`(58360, 23176)` for standard CAN, `(54536, 27000)`
//! for ISO15765, `(40688, 40848)` for Disconnect, sum `81536`) reflect
//! observations from firmware `TopVciV2.1 V1.63` and are NOT claimed universal.

use crate::{Transport, TransportError};
use std::collections::{BTreeMap, VecDeque};
use std::time::Duration;
use topscan_protocol::{
    encode_frame, message_record, parse_frame, Frame, Message, OP_CONNECT, OP_DISCONNECT,
    OP_FILTER, OP_READ, OP_VERSION, OP_WRITE,
};

// Independent wire literals (not imported from topscan-diagnostics).
const OP_IDENTIFICATION: u32 = 0x00;
const OP_STOP_FILTER: u32 = 0x09;
const DEVICE_SENTINEL: u32 = 0xffff_ffff;
const PROTO_CAN: u32 = 5;
const PROTO_ISO15765: u32 = 6;
const PROTO_ISO15765_PS: u32 = 0x8005;
const PROTO_SW_ISO15765_PS: u32 = 0x8007;
const PROTO_FD_CAN_PS: u32 = 0x8011;
const FLAG_EXTRA_BUFFER: u32 = 0x1000_0000;
const FLAG_SILENT: u32 = 0x2000_0000;
const RX_TX_INDICATION: u32 = 0x09;
const RX_START_OF_MESSAGE: u32 = 0x02;
const FUNC_REQ_ID: u32 = 0x0000_07df;
const PHYS_REQ_MIN: u32 = 0x0000_07e0;
const PHYS_REQ_MAX: u32 = 0x0000_07e7;
const ERR_BUFFER_EMPTY: u32 = 0x10;
const ERR_INVALID_CHANNEL_ID: u32 = 0x03;
const ERR_DEVICE_IN_USE: u32 = 0x08;
const ERR_FAILED: u32 = 0x07;

// Firmware V1.63 observed resource accounting (sum = 81536).
const RES_TOTAL: u32 = 81_536;
const RES_BASE_USED: u32 = 40_688;
const RES_DELTA_CAN: u32 = 17_672; // 40688 + 17672 = 58360
const RES_DELTA_ISO15765: u32 = 13_848; // 40688 + 13848 = 54536
const RES_DELTA_ISO15765_PS: u32 = 13_784; // 40688 + 13784 = 54472; +13848 = 68320
const RES_DELTA_SW_ISO15765_PS: u32 = 9_656; // 54536 + 9656 = 64192
const RES_DELTA_FD_CAN_PS: u32 = 13_848;

#[derive(Debug, Clone)]
pub struct SimulatedEcu {
    /// Expected response CAN identifier (e.g. `0x7e8`, `0x7ea`, `0x7eb`).
    pub response_id: u32,
    pub supported_pids: u32,
    pub rpm: u16,
    pub coolant_c: i16,
    pub iat_c: i16,
    pub speed_kmh: u8,
    pub throttle_raw: u8,
    pub vin: String,
    pub dtcs: Vec<u16>,
    pub pending_dtcs: Vec<u16>,
    pub permanent_dtcs: Vec<u16>,
}

impl Default for SimulatedEcu {
    fn default() -> Self {
        Self {
            response_id: 0x0000_07e8,
            supported_pids: 0xbe7f_b813,
            rpm: 1800,
            coolant_c: 90,
            iat_c: 25,
            speed_kmh: 42,
            throttle_raw: 64,
            vin: "1HGCM82633A004352".into(),
            dtcs: vec![0x0133],
            pending_dtcs: vec![],
            permanent_dtcs: vec![],
        }
    }
}

impl SimulatedEcu {
    fn supports_pid(&self, pid: u8) -> bool {
        if pid == 0x00 {
            return true;
        }
        if (1..=32).contains(&pid) {
            (self.supported_pids & (1u32 << (32 - pid))) != 0
        } else {
            false
        }
    }
}

/// Configuration controlling simulator strictness and deterministic fault injection.
#[derive(Debug, Clone)]
pub struct SimulatorConfig {
    /// When true, active ISO15765 (`6`/`0x8005`) channels with the
    /// combined mask `0x3000_0900` accept writes silently and suppress TX/RX.
    pub enforce_active_connect_flags: bool,
    /// When true, also suppress on either monitor flag individually.
    pub suppress_on_individual_flag_bits: bool,
    /// Require identification (`0x00`) before firmware version (`0x0b`).
    pub require_identification_before_version: bool,
    /// Reject Connect for unknown protocols, duplicate extensions, and Disconnect when closed.
    pub strict_channel_lifecycle: bool,
    /// Maximum concurrently open logical channels on one transport session.
    pub max_concurrent_channels: usize,
    /// Model deterministic resource-pair accounting in simulator responses.
    pub conserved_resources: bool,
    /// Emit `rx_status = 0x09` TX indication before ISO15765 ECU responses.
    pub emit_tx_indication: bool,
    /// Emit a start-of-message record before multi-frame responses.
    pub emit_start_of_message: bool,
    /// Emit ISO15765 count-prefixed DTC responses (`[0x43|0x47|0x4A, count, hi, lo...]`).
    pub iso15765_count_prefixed_dtcs: bool,
    /// Number of NRC `0x78` (`ResponsePending`) records to emit before a positive ISO15765 reply.
    pub pending_nrc78_count: u32,
    /// Number of `ERR_BUFFER_EMPTY` reads before queued replies become visible.
    pub empty_reads_before_response: u32,
    /// Force `OP_CONNECT` to return this non-zero status (e.g. resource exhaustion).
    pub fail_connect_with_status: Option<u32>,
    /// Maximum queued response records per channel before rejecting additional writes.
    pub max_pending: usize,
    /// Deterministic simulated timestamp increment in microseconds per queued record.
    pub clock_step_us: u32,
    /// Optional unrelated ECU frame `(ecu_id, payload)` injected before real replies.
    pub inject_unrelated_response: Option<(u32, Vec<u8>)>,
    /// Inject a truncated/malformed record into the next ISO15765 read queue.
    pub inject_malformed_record: bool,
}

impl Default for SimulatorConfig {
    fn default() -> Self {
        Self {
            enforce_active_connect_flags: true,
            suppress_on_individual_flag_bits: true,
            require_identification_before_version: false,
            strict_channel_lifecycle: false,
            max_concurrent_channels: 2,
            conserved_resources: true,
            emit_tx_indication: true,
            emit_start_of_message: true,
            iso15765_count_prefixed_dtcs: true,
            pending_nrc78_count: 0,
            empty_reads_before_response: 0,
            fail_connect_with_status: None,
            max_pending: 256,
            clock_step_us: 1_000,
            inject_unrelated_response: None,
            inject_malformed_record: false,
        }
    }
}

impl SimulatorConfig {
    /// Strict conformance mode enforcing initialization order, protocol allowlist,
    /// active-channel lifecycle, and Connect flags.
    pub fn strict() -> Self {
        Self {
            require_identification_before_version: true,
            strict_channel_lifecycle: true,
            ..Self::default()
        }
    }
}

#[derive(Debug, Clone)]
enum QueuedRecord {
    Message(Message),
    StartOfMessage {
        protocol_id: u32,
        timestamp: u32,
        ecu_id: u32,
        expected_len: u32,
    },
    CompactCan(Vec<u8>),
}

impl QueuedRecord {
    fn encode(&self) -> Vec<u8> {
        match self {
            Self::Message(m) => message_record(m),
            Self::StartOfMessage {
                protocol_id,
                timestamp,
                ecu_id,
                expected_len,
            } => {
                let mut r = Vec::with_capacity(40);
                for v in [
                    40u32,
                    *protocol_id,
                    RX_START_OF_MESSAGE,
                    0,
                    *timestamp,
                    4,
                    *expected_len,
                ] {
                    r.extend_from_slice(&v.to_le_bytes());
                }
                r.extend_from_slice(&ecu_id.to_be_bytes());
                r.resize(40, 0);
                r
            }
            Self::CompactCan(data) => {
                let id = data
                    .get(0..4)
                    .and_then(|s| s.try_into().ok())
                    .map(u32::from_be_bytes)
                    .unwrap_or(0);
                let payload = data.get(4..).unwrap_or(&[]);
                let stored_len = payload.len().min(8);
                let packed = 0x8c00_0005u32 - ((8 - stored_len) as u32 * 0x0100_0000);
                let mut r = vec![0u8; 24];
                r[0..4].copy_from_slice(&24u32.to_le_bytes());
                r[4..8].copy_from_slice(&packed.to_le_bytes());
                r[8..12].copy_from_slice(&1u32.to_le_bytes());
                r[12..16].copy_from_slice(&id.to_be_bytes());
                r[16..16 + stored_len].copy_from_slice(&payload[..stored_len]);
                r
            }
        }
    }
}

struct SimChannel {
    protocol: u32,
    flags: u32,
    standard_can: bool,
    can_fd: bool,
    resource_cost: u32,
    filters: Vec<(u32, u32, Vec<u8>, Vec<u8>)>,
    pending: VecDeque<QueuedRecord>,
    flow_control_pending: VecDeque<QueuedRecord>,
    empty_reads_remaining: u32,
}

impl SimChannel {
    fn new(protocol: u32, flags: u32) -> Self {
        let resource_cost = match protocol {
            PROTO_CAN => RES_DELTA_CAN,
            PROTO_ISO15765 => RES_DELTA_ISO15765,
            PROTO_ISO15765_PS => RES_DELTA_ISO15765_PS,
            PROTO_SW_ISO15765_PS => RES_DELTA_SW_ISO15765_PS,
            PROTO_FD_CAN_PS => RES_DELTA_FD_CAN_PS,
            _ => RES_DELTA_ISO15765,
        };
        Self {
            protocol,
            flags,
            standard_can: protocol == PROTO_CAN,
            can_fd: protocol == PROTO_FD_CAN_PS,
            resource_cost,
            filters: Vec::new(),
            pending: VecDeque::new(),
            flow_control_pending: VecDeque::new(),
            empty_reads_remaining: 0,
        }
    }

    fn is_iso15765(&self) -> bool {
        matches!(
            self.protocol,
            PROTO_ISO15765 | PROTO_ISO15765_PS | PROTO_SW_ISO15765_PS
        )
    }

    fn is_suppressed(&self, config: &SimulatorConfig) -> bool {
        if !config.enforce_active_connect_flags
            || !matches!(self.protocol, PROTO_ISO15765 | PROTO_ISO15765_PS)
        {
            return false;
        }
        let combined = FLAG_EXTRA_BUFFER | FLAG_SILENT;
        if config.suppress_on_individual_flag_bits {
            (self.flags & combined) != 0
        } else {
            (self.flags & combined) == combined
        }
    }

    fn matches_filter(&self, message: &Message) -> bool {
        self.filters.iter().any(|(_, protocol, mask, pattern)| {
            (*protocol == 0 || *protocol == message.protocol_id)
                && mask.len() == pattern.len()
                && !message.data.is_empty()
                && mask.iter().zip(pattern).enumerate().all(|(i, (m, p))| {
                    let b = message.data.get(i).copied().unwrap_or(0);
                    (b & m) == (p & m)
                })
        })
    }

    fn enqueue(&mut self, record: QueuedRecord, max_pending: usize) -> Result<(), TransportError> {
        if self.pending.len() >= max_pending {
            return Err(TransportError::Protocol(topscan_protocol::Error::Invalid(
                "simulated receive queue full",
            )));
        }
        self.pending.push_back(record);
        Ok(())
    }
}

pub struct SimulatedAdapter {
    pub ecu: SimulatedEcu,
    /// Additional simulated ECUs (e.g. `0x7ea`, `0x7eb`) for multi-ECU scenarios.
    pub extra_ecus: Vec<SimulatedEcu>,
    pub config: SimulatorConfig,
    /// Independently generated bus traffic returned by CAN/CAN-FD reads.
    pub incoming: Vec<Message>,
    pub requests: Vec<Vec<u8>>,
    pub last_connect_flags: Option<u32>,
    pub disconnect_count: usize,
    opened: bool,
    identified: bool,
    next_filter: u32,
    channels: BTreeMap<u32, SimChannel>,
    clock_us: u32,
}

impl Default for SimulatedAdapter {
    fn default() -> Self {
        Self {
            ecu: SimulatedEcu::default(),
            extra_ecus: Vec::new(),
            config: SimulatorConfig::default(),
            incoming: Vec::new(),
            requests: Vec::new(),
            last_connect_flags: None,
            disconnect_count: 0,
            opened: false,
            identified: false,
            next_filter: 0,
            channels: BTreeMap::new(),
            clock_us: 1_000,
        }
    }
}

impl SimulatedAdapter {
    pub fn with_ecu(ecu: SimulatedEcu) -> Self {
        Self {
            ecu,
            ..Default::default()
        }
    }

    pub fn with_config(config: SimulatorConfig) -> Self {
        Self {
            config,
            ..Default::default()
        }
    }

    pub fn strict() -> Self {
        Self::with_config(SimulatorConfig::strict())
    }

    pub fn open_channel_count(&self) -> usize {
        self.channels.len()
    }

    fn current_resources(&self) -> (u32, u32) {
        if !self.config.conserved_resources {
            return (0, 0);
        }
        let used = RES_BASE_USED
            .saturating_add(self.channels.values().map(|c| c.resource_cost).sum::<u32>())
            .min(RES_TOTAL);
        (used, RES_TOTAL - used)
    }

    fn next_timestamp(&mut self) -> u32 {
        let ts = self.clock_us;
        self.clock_us = self.clock_us.saturating_add(self.config.clock_step_us);
        ts
    }

    fn all_ecus(&self) -> Vec<&SimulatedEcu> {
        std::iter::once(&self.ecu)
            .chain(self.extra_ecus.iter())
            .collect()
    }

    fn frame(&self, t: u32, b: Vec<u8>) -> Result<Frame, TransportError> {
        Ok(parse_frame(
            &encode_frame(&b).map_err(TransportError::Protocol)?,
            Some(t),
        )?)
    }

    fn status_ack(&self, t: u32, ext: u32, status: u32, op: u32) -> Result<Frame, TransportError> {
        let mut b = vec![0; 20];
        b[0..4].copy_from_slice(&20u32.to_le_bytes());
        b[4..8].copy_from_slice(&t.to_le_bytes());
        b[8..12].copy_from_slice(&ext.to_le_bytes());
        b[12..16].copy_from_slice(&status.to_le_bytes());
        b[16..20].copy_from_slice(&op.to_le_bytes());
        self.frame(t, b)
    }

    fn write_ack(
        &self,
        t: u32,
        ext: u32,
        status: u32,
        count: u32,
    ) -> Result<Frame, TransportError> {
        let mut b = vec![0; 24];
        b[0..4].copy_from_slice(&24u32.to_le_bytes());
        b[4..8].copy_from_slice(&t.to_le_bytes());
        b[8..12].copy_from_slice(&ext.to_le_bytes());
        b[12..16].copy_from_slice(&status.to_le_bytes());
        b[20..24].copy_from_slice(&count.to_le_bytes());
        self.frame(t, b)
    }

    fn resource_ack(
        &self,
        t: u32,
        ext: u32,
        status: u32,
        pair: (u32, u32),
    ) -> Result<Frame, TransportError> {
        let mut b = vec![0; 28];
        b[0..4].copy_from_slice(&28u32.to_le_bytes());
        b[4..8].copy_from_slice(&t.to_le_bytes());
        b[8..12].copy_from_slice(&ext.to_le_bytes());
        b[12..16].copy_from_slice(&status.to_le_bytes());
        b[20..24].copy_from_slice(&pair.0.to_le_bytes());
        b[24..28].copy_from_slice(&pair.1.to_le_bytes());
        self.frame(t, b)
    }

    fn empty_read(&self, t: u32, ext: u32) -> Result<Frame, TransportError> {
        let mut b = vec![0; 24];
        b[0..4].copy_from_slice(&24u32.to_le_bytes());
        b[4..8].copy_from_slice(&t.to_le_bytes());
        b[8..12].copy_from_slice(&ext.to_le_bytes());
        b[12..16].copy_from_slice(&ERR_BUFFER_EMPTY.to_le_bytes());
        self.frame(t, b)
    }

    fn read_batch(
        &self,
        t: u32,
        ext: u32,
        records: Vec<QueuedRecord>,
    ) -> Result<Frame, TransportError> {
        let encoded: Vec<Vec<u8>> = records.iter().map(QueuedRecord::encode).collect();
        let body_bytes: usize = encoded.iter().map(Vec::len).sum();
        let total = 24usize
            .checked_add(body_bytes)
            .ok_or(TransportError::Protocol(
                topscan_protocol::Error::FrameTooLarge,
            ))?;
        let total_u32 = u32::try_from(total)
            .map_err(|_| TransportError::Protocol(topscan_protocol::Error::FrameTooLarge))?;
        let mut b = Vec::with_capacity(total);
        b.extend_from_slice(&total_u32.to_le_bytes());
        b.extend_from_slice(&t.to_le_bytes());
        b.extend_from_slice(&ext.to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());
        b.extend_from_slice(&(encoded.len() as u32).to_le_bytes());
        for rec in encoded {
            b.extend_from_slice(&rec);
        }
        self.frame(t, b)
    }

    fn ecu_obd_response(
        &self,
        ecu: &SimulatedEcu,
        service_bytes: &[u8],
        iso15765: bool,
    ) -> Vec<u8> {
        match service_bytes {
            [0x01, 0x00] => vec![
                0x41,
                0x00,
                (ecu.supported_pids >> 24) as u8,
                (ecu.supported_pids >> 16) as u8,
                (ecu.supported_pids >> 8) as u8,
                ecu.supported_pids as u8,
            ],
            [0x01, pid] if !ecu.supports_pid(*pid) => vec![0x7f, 0x01, 0x12],
            [0x01, 0x01] => vec![0x41, 0x01, 0x00, 0x07, 0x61, 0x00],
            [0x01, 0x03] => vec![0x41, 0x03, 0x01, 0x01],
            [0x01, 0x05] => vec![0x41, 0x05, (ecu.coolant_c + 40).clamp(0, 255) as u8],
            [0x01, 0x0c] => vec![0x41, 0x0c, ((ecu.rpm * 4) >> 8) as u8, (ecu.rpm * 4) as u8],
            [0x01, 0x0d] => vec![0x41, 0x0d, ecu.speed_kmh],
            [0x01, 0x0f] => vec![0x41, 0x0f, (ecu.iat_c + 40).clamp(0, 255) as u8],
            [0x01, 0x11] => vec![0x41, 0x11, ecu.throttle_raw],
            [0x01, 0x20] => vec![0x41, 0x20, 0x00, 0x00, 0x00, 0x00],
            [0x09, 0x02] => {
                let mut v = Vec::with_capacity(20);
                v.extend_from_slice(&[0x49, 0x02, 0x01]);
                let bytes = ecu.vin.as_bytes();
                v.extend_from_slice(&bytes[..bytes.len().min(17)]);
                v
            }
            [0x03] => Self::encode_dtc_response(
                0x43,
                &ecu.dtcs,
                iso15765 && self.config.iso15765_count_prefixed_dtcs,
            ),
            [0x07] => Self::encode_dtc_response(
                0x47,
                &ecu.pending_dtcs,
                iso15765 && self.config.iso15765_count_prefixed_dtcs,
            ),
            [0x0a] => Self::encode_dtc_response(
                0x4a,
                &ecu.permanent_dtcs,
                iso15765 && self.config.iso15765_count_prefixed_dtcs,
            ),
            _ => vec![0x7f, service_bytes.first().copied().unwrap_or(0), 0x11],
        }
    }

    fn encode_dtc_response(sid: u8, dtcs: &[u16], count_prefixed: bool) -> Vec<u8> {
        let mut v = Vec::with_capacity(2 + dtcs.len() * 2);
        v.push(sid);
        if count_prefixed {
            v.push(dtcs.len().min(255) as u8);
        }
        for dtc in dtcs {
            v.extend_from_slice(&dtc.to_be_bytes());
        }
        v
    }

    fn target_ecus_for_request(&self, req_id: u32) -> Vec<SimulatedEcu> {
        if req_id == FUNC_REQ_ID {
            self.all_ecus().into_iter().cloned().collect()
        } else if (PHYS_REQ_MIN..=PHYS_REQ_MAX).contains(&req_id) {
            let expected_resp = req_id + 8;
            self.all_ecus()
                .into_iter()
                .filter(|ecu| ecu.response_id == expected_resp)
                .cloned()
                .collect()
        } else {
            Vec::new()
        }
    }

    fn parse_write_record(p: &[u8]) -> Result<(u32, u32, Vec<u8>), TransportError> {
        let record = p
            .get(28..)
            .ok_or(TransportError::Protocol(topscan_protocol::Error::Truncated))?;
        if record.len() < 28 {
            return Err(TransportError::Protocol(topscan_protocol::Error::Truncated));
        }
        let record_len = u32::from_le_bytes(record[0..4].try_into().unwrap()) as usize;
        let protocol = u32::from_le_bytes(record[4..8].try_into().unwrap());
        let tx_flags = u32::from_le_bytes(record[12..16].try_into().unwrap());
        let data_len = u32::from_le_bytes(record[20..24].try_into().unwrap()) as usize;
        let data_end = 28usize
            .checked_add(data_len)
            .ok_or(TransportError::Protocol(topscan_protocol::Error::Invalid(
                "write data length overflow",
            )))?;
        if record_len < 28 || record_len > record.len() || data_end > record_len {
            return Err(TransportError::Protocol(topscan_protocol::Error::Invalid(
                "invalid transmit message record",
            )));
        }
        Ok((protocol, tx_flags, record[28..data_end].to_vec()))
    }

    fn build_iso15765_records(
        &mut self,
        protocol: u32,
        data: &[u8],
        tx_flags: u32,
    ) -> Result<Vec<QueuedRecord>, TransportError> {
        if data.len() < 5 {
            return Err(TransportError::Protocol(topscan_protocol::Error::Invalid(
                "ISO15765 transmit record too short",
            )));
        }
        let req_id = u32::from_be_bytes(data[0..4].try_into().unwrap());
        let service_bytes = &data[4..];
        let mut out = Vec::new();
        if self.config.emit_tx_indication {
            let ts = self.next_timestamp();
            out.push(QueuedRecord::Message(Message {
                protocol_id: protocol,
                rx_status: RX_TX_INDICATION,
                tx_flags,
                timestamp: ts,
                data: req_id.to_be_bytes().to_vec(),
                extra_data_index: data.len() as u32,
            }));
        }
        if let Some((unrelated_id, unrelated_payload)) =
            self.config.inject_unrelated_response.clone()
        {
            let ts = self.next_timestamp();
            let mut framed = unrelated_id.to_be_bytes().to_vec();
            framed.extend_from_slice(&unrelated_payload);
            out.push(QueuedRecord::Message(Message {
                protocol_id: protocol,
                rx_status: 0,
                tx_flags: 0,
                timestamp: ts,
                data: framed,
                extra_data_index: 0,
            }));
        }
        if self.config.inject_malformed_record {
            let ts = self.next_timestamp();
            out.push(QueuedRecord::Message(Message {
                protocol_id: protocol,
                rx_status: 0,
                tx_flags: 0,
                timestamp: ts,
                data: vec![0x00, 0x00],
                extra_data_index: 0,
            }));
        }
        let targets = self.target_ecus_for_request(req_id);
        let service_id = service_bytes.first().copied().unwrap_or(0);
        for ecu in targets {
            for _ in 0..self.config.pending_nrc78_count {
                let ts = self.next_timestamp();
                let mut pending = ecu.response_id.to_be_bytes().to_vec();
                pending.extend_from_slice(&[0x7f, service_id, 0x78]);
                out.push(QueuedRecord::Message(Message {
                    protocol_id: protocol,
                    rx_status: 0,
                    tx_flags: 0,
                    timestamp: ts,
                    data: pending,
                    extra_data_index: 0,
                }));
            }
            let payload = self.ecu_obd_response(&ecu, service_bytes, true);
            if self.config.emit_start_of_message
                && service_bytes == [0x09, 0x02]
                && payload.starts_with(&[0x49, 0x02])
            {
                let som_ts = self.next_timestamp();
                out.push(QueuedRecord::StartOfMessage {
                    protocol_id: protocol,
                    timestamp: som_ts,
                    ecu_id: ecu.response_id,
                    expected_len: (4 + payload.len()) as u32,
                });
            }
            let ts = self.next_timestamp();
            let mut framed = ecu.response_id.to_be_bytes().to_vec();
            framed.extend_from_slice(&payload);
            let extra = framed.len() as u32;
            out.push(QueuedRecord::Message(Message {
                protocol_id: protocol,
                rx_status: 0,
                tx_flags: 0,
                timestamp: ts,
                data: framed,
                extra_data_index: extra,
            }));
        }
        Ok(out)
    }

    fn build_standard_can_records(
        &self,
        data: &[u8],
    ) -> Result<(bool, Vec<QueuedRecord>, Vec<QueuedRecord>), TransportError> {
        if data.len() < 4 {
            return Err(TransportError::Protocol(topscan_protocol::Error::Invalid(
                "standard CAN transmit record lacks identifier",
            )));
        }
        if data.get(4).map(|b| b >> 4) == Some(3) {
            return Ok((true, Vec::new(), Vec::new()));
        }
        let req_id = u32::from_be_bytes(data[0..4].try_into().unwrap());
        let service_bytes = &data[4..];
        let trimmed = match service_bytes {
            [0x01, _, ..] => &service_bytes[..2],
            [0x09, 0x02, ..] => &service_bytes[..2],
            [0x03, ..] | [0x07, ..] | [0x0a, ..] => &service_bytes[..1],
            other => other,
        };
        let mut first_batch = Vec::new();
        let mut fc_batch = Vec::new();
        for ecu in self.target_ecus_for_request(req_id) {
            let iso = self.ecu_obd_response(&ecu, trimmed, false);
            let mut frames = Vec::new();
            if iso.len() <= 7 {
                let mut f = Vec::with_capacity(1 + iso.len());
                f.push(iso.len() as u8);
                f.extend_from_slice(&iso);
                frames.push(f);
            } else {
                let len = iso.len();
                let mut first = Vec::with_capacity(8);
                first.push(0x10 | ((len >> 8) as u8 & 0x0f));
                first.push(len as u8);
                first.extend_from_slice(&iso[..6]);
                frames.push(first);
                let mut offset = 6;
                let mut seq = 1u8;
                while offset < len {
                    let end = (offset + 7).min(len);
                    let mut cf = Vec::with_capacity(1 + end - offset);
                    cf.push(0x20 | (seq & 0x0f));
                    cf.extend_from_slice(&iso[offset..end]);
                    frames.push(cf);
                    offset = end;
                    seq = (seq + 1) & 0x0f;
                }
            }
            let mut iter = frames.into_iter().map(|frame| {
                let mut can = ecu.response_id.to_be_bytes().to_vec();
                can.extend_from_slice(&frame);
                QueuedRecord::CompactCan(can)
            });
            if let Some(first) = iter.next() {
                first_batch.push(first);
            }
            fc_batch.extend(iter);
        }
        Ok((false, first_batch, fc_batch))
    }
}

impl Transport for SimulatedAdapter {
    fn open(&mut self, _: &str) -> Result<(), TransportError> {
        self.opened = true;
        self.identified = false;
        self.channels.clear();
        Ok(())
    }

    fn exchange(&mut self, raw: &[u8], _: Duration) -> Result<Frame, TransportError> {
        if !self.opened {
            return Err(TransportError::Closed);
        }
        self.requests.push(raw.to_vec());
        let f = parse_frame(raw, None)?;
        let p = &f.payload;
        let ext = u32::from_le_bytes(
            p.get(8..12)
                .ok_or(TransportError::Protocol(topscan_protocol::Error::Truncated))?
                .try_into()
                .unwrap(),
        );
        let ctrl = u32::from_le_bytes(
            p.get(12..16)
                .ok_or(TransportError::Protocol(topscan_protocol::Error::Truncated))?
                .try_into()
                .unwrap(),
        );
        let op = u32::from_le_bytes(
            p.get(16..20)
                .ok_or(TransportError::Protocol(topscan_protocol::Error::Truncated))?
                .try_into()
                .unwrap(),
        );
        match (ctrl, op) {
            (0, OP_IDENTIFICATION) => {
                self.identified = true;
                self.status_ack(f.token, DEVICE_SENTINEL, 0, 0)
            }
            (0, OP_VERSION) => {
                if self.config.require_identification_before_version && !self.identified {
                    return Err(TransportError::Timeout);
                }
                let mut b = vec![0; 120];
                b[0..4].copy_from_slice(&120u32.to_le_bytes());
                b[4..8].copy_from_slice(&f.token.to_le_bytes());
                b[8..12].copy_from_slice(&DEVICE_SENTINEL.to_le_bytes());
                self.frame(f.token, b)
            }
            (0, OP_CONNECT) => {
                if let Some(err_status) = self.config.fail_connect_with_status {
                    return self.resource_ack(f.token, ext, err_status, (0, 0));
                }
                if self.channels.contains_key(&ext)
                    || self.channels.len() >= self.config.max_concurrent_channels
                {
                    return self.resource_ack(f.token, ext, ERR_DEVICE_IN_USE, (0, 0));
                }
                let protocol = p
                    .get(20..24)
                    .and_then(|v| v.try_into().ok())
                    .map(u32::from_le_bytes)
                    .unwrap_or_default();
                let flags = p
                    .get(24..28)
                    .and_then(|v| v.try_into().ok())
                    .map(u32::from_le_bytes)
                    .unwrap_or_default();
                if self.config.strict_channel_lifecycle
                    && !matches!(
                        protocol,
                        PROTO_CAN
                            | PROTO_ISO15765
                            | PROTO_ISO15765_PS
                            | PROTO_SW_ISO15765_PS
                            | PROTO_FD_CAN_PS
                    )
                {
                    return self.resource_ack(f.token, ext, ERR_FAILED, (0, 0));
                }
                self.last_connect_flags = Some(flags);
                self.channels.insert(ext, SimChannel::new(protocol, flags));
                let res = self.current_resources();
                self.resource_ack(f.token, ext, 0, res)
            }
            (0, OP_FILTER) => {
                self.next_filter += 1;
                let fid = self.next_filter;
                let parse_rec = |at: usize| -> Option<(u32, Vec<u8>)> {
                    let length = u32::from_le_bytes(p.get(at..at + 4)?.try_into().ok()?) as usize;
                    if length != 40 {
                        return None;
                    }
                    let protocol = u32::from_le_bytes(p.get(at + 4..at + 8)?.try_into().ok()?);
                    Some((protocol, p.get(at + 28..at + 40)?.to_vec()))
                };
                if let (Some((mp, mask)), Some((pp, pattern))) = (parse_rec(24), parse_rec(64)) {
                    if mp == pp {
                        if let Some(ch) = self.channels.get_mut(&ext) {
                            ch.filters.push((fid, mp, mask, pattern));
                        }
                    }
                }
                let mut b = vec![0; 24];
                b[0..4].copy_from_slice(&24u32.to_le_bytes());
                b[4..8].copy_from_slice(&f.token.to_le_bytes());
                b[8..12].copy_from_slice(&ext.to_le_bytes());
                b[20..24].copy_from_slice(&fid.to_le_bytes());
                self.frame(f.token, b)
            }
            (0, OP_STOP_FILTER) => {
                let fid = p
                    .get(20..24)
                    .and_then(|v| v.try_into().ok())
                    .map(u32::from_le_bytes)
                    .unwrap_or(0);
                if let Some(ch) = self.channels.get_mut(&ext) {
                    ch.filters.retain(|(id, _, _, _)| *id != fid);
                }
                self.status_ack(f.token, ext, 0, OP_STOP_FILTER)
            }
            (0, OP_WRITE) => {
                let Some((proto, is_std, is_fd, is_iso, suppressed)) =
                    self.channels.get(&ext).map(|ch| {
                        (
                            ch.protocol,
                            ch.standard_can,
                            ch.can_fd,
                            ch.is_iso15765(),
                            ch.is_suppressed(&self.config),
                        )
                    })
                else {
                    return self.write_ack(f.token, ext, ERR_INVALID_CHANNEL_ID, 0);
                };
                let (record_proto, tx_flags, data) = Self::parse_write_record(p)?;
                if record_proto == PROTO_FD_CAN_PS {
                    if let Some(ch) = self.channels.get_mut(&ext) {
                        ch.can_fd = true;
                    }
                }
                let max_pending = self.config.max_pending;
                let empty_delay = self.config.empty_reads_before_response;
                if is_std {
                    let (is_fc, first, fc_tail) = self.build_standard_can_records(&data)?;
                    let ch = self.channels.get_mut(&ext).unwrap();
                    if is_fc {
                        while let Some(item) = ch.flow_control_pending.pop_front() {
                            ch.enqueue(item, max_pending)?;
                        }
                    } else {
                        for item in first {
                            ch.enqueue(item, max_pending)?;
                        }
                        ch.flow_control_pending.extend(fc_tail);
                    }
                } else if is_fd || record_proto == PROTO_FD_CAN_PS {
                    let ts = self.next_timestamp();
                    let ch = self.channels.get_mut(&ext).unwrap();
                    ch.enqueue(
                        QueuedRecord::Message(Message {
                            protocol_id: PROTO_FD_CAN_PS,
                            rx_status: 0,
                            tx_flags: if tx_flags == 0 { 0x180000 } else { tx_flags },
                            timestamp: ts,
                            data,
                            extra_data_index: 0,
                        }),
                        max_pending,
                    )?;
                } else if is_iso {
                    if !suppressed {
                        let recs = self.build_iso15765_records(proto, &data, tx_flags)?;
                        let ch = self.channels.get_mut(&ext).unwrap();
                        for rec in recs {
                            ch.enqueue(rec, max_pending)?;
                        }
                        ch.empty_reads_remaining = empty_delay;
                    }
                } else {
                    return self.write_ack(f.token, ext, ERR_FAILED, 0);
                }
                let count = p
                    .get(20..24)
                    .and_then(|v| v.try_into().ok())
                    .map(u32::from_le_bytes)
                    .unwrap_or(0);
                self.write_ack(f.token, ext, 0, count)
            }
            (0, OP_READ) => {
                if !self.channels.contains_key(&ext) {
                    return self.empty_read(f.token, ext);
                }
                let max_messages = p
                    .get(20..24)
                    .and_then(|v| v.try_into().ok())
                    .map(u32::from_le_bytes)
                    .unwrap_or(1)
                    .max(1) as usize;
                let incoming_idx = {
                    let ch = self.channels.get(&ext).unwrap();
                    self.incoming.iter().position(|m| ch.matches_filter(m))
                };
                if let Some(index) = incoming_idx {
                    let message = self.incoming.remove(index);
                    let is_std = self.channels.get(&ext).unwrap().standard_can;
                    let rec = if is_std {
                        QueuedRecord::CompactCan(message.data)
                    } else {
                        QueuedRecord::Message(message)
                    };
                    return self.read_batch(f.token, ext, vec![rec]);
                }
                let ch = self.channels.get_mut(&ext).unwrap();
                if ch.empty_reads_remaining > 0 {
                    ch.empty_reads_remaining -= 1;
                    return self.empty_read(f.token, ext);
                }
                let mut batch = Vec::new();
                while batch.len() < max_messages {
                    match ch.pending.pop_front() {
                        Some(rec) => batch.push(rec),
                        None => break,
                    }
                }
                if batch.is_empty() {
                    self.empty_read(f.token, ext)
                } else {
                    self.read_batch(f.token, ext, batch)
                }
            }
            (1, OP_DISCONNECT) if ext == DEVICE_SENTINEL => {
                let mut voltage = vec![0; 24];
                voltage[0..4].copy_from_slice(&24u32.to_le_bytes());
                voltage[4..8].copy_from_slice(&f.token.to_le_bytes());
                voltage[8..12].copy_from_slice(&DEVICE_SENTINEL.to_le_bytes());
                voltage[12..16].copy_from_slice(&0u32.to_le_bytes());
                voltage[20..24].copy_from_slice(&12449u32.to_le_bytes());
                self.frame(f.token, voltage)
            }
            (0, OP_DISCONNECT) if ext != DEVICE_SENTINEL => {
                if self.channels.remove(&ext).is_none() && self.config.strict_channel_lifecycle {
                    return self.resource_ack(f.token, ext, ERR_INVALID_CHANNEL_ID, (0, 0));
                }
                self.disconnect_count += 1;
                let res = self.current_resources();
                self.resource_ack(f.token, ext, 0, res)
            }
            (_, OP_DISCONNECT) => Err(TransportError::Protocol(topscan_protocol::Error::Invalid(
                "invalid operation 0x03 namespace",
            ))),
            _ => self.status_ack(f.token, ext, 0, op),
        }
    }

    fn close(&mut self) -> Result<(), TransportError> {
        self.opened = false;
        self.identified = false;
        self.channels.clear();
        Ok(())
    }

    fn allows_experimental_raw_can_tx(&self) -> bool {
        true
    }
}
