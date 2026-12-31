// SPDX-FileCopyrightText: 2026 TopScan project contributors
// SPDX-License-Identifier: AGPL-3.0-only
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

pub const FUNCTIONAL_REQUEST_ID: u32 = 0x0000_07df;
pub const OBD_PHYSICAL_REQUEST_BASE: u32 = 0x0000_07e0;
pub const OBD_PHYSICAL_RESPONSE_BASE: u32 = 0x0000_07e8;
pub const RX_STATUS_START_OF_MESSAGE: u32 = 0x0000_0002;
pub const RX_STATUS_TX_INDICATION: u32 = 0x0000_0009;
pub const MODE_01_CURRENT_DATA: u8 = 0x01;
pub const MODE_09_VEHICLE_INFO: u8 = 0x09;
pub const PID_SUPPORTED_20: u8 = 0x20;
pub const ISO15765_TX_FLAGS_PAD: u32 = 0x40;

/// Strongly typed 11-bit OBD-II diagnostic **request** CAN identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ObdRequestId(pub u32);

/// Strongly typed 11-bit OBD-II diagnostic **response** CAN identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ObdResponseId(pub u32);

impl ObdResponseId {
    /// Map a supported standard 11-bit OBD-II ECU response ID (`0x7E8..=0x7EF`)
    /// to its paired physical request ID (`0x7E0..=0x7E7`). Explicitly rejects
    /// 29-bit, manufacturer-specific, and all other identifiers.
    pub fn physical_request_id(self) -> Result<ObdRequestId, J2534Error> {
        if (OBD_PHYSICAL_RESPONSE_BASE..=OBD_PHYSICAL_RESPONSE_BASE + 7).contains(&self.0) {
            Ok(ObdRequestId(self.0 - 8))
        } else {
            Err(J2534Error::Invalid(
                "unsupported OBD-II ECU response ID (expected 0x7E8..=0x7EF)",
            ))
        }
    }
}

/// Convenience helper for mapping standard 11-bit ECU response IDs
/// `0x7E8..=0x7EF` to physical request IDs `0x7E0..=0x7E7`.
pub fn obd_physical_request_id(response_id: u32) -> Result<u32, J2534Error> {
    ObdResponseId(response_id)
        .physical_request_id()
        .map(|id| id.0)
}

/// Validated standard 11-bit OBD-II physical request/response pair.
/// Fields are private so callers cannot construct inverted or arbitrary pairs
/// (such as manufacturer GM `0x7e0 -> 0x5e8`, which belongs in a separate type).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ObdPhysicalPair {
    request: ObdRequestId,
    expected_response: ObdResponseId,
}

impl ObdPhysicalPair {
    pub const fn request_id(self) -> ObdRequestId {
        self.request
    }
    pub const fn expected_response_id(self) -> ObdResponseId {
        self.expected_response
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObdAddress {
    /// Functional broadcast (`0x7DF`), accepting any responding ECU.
    Functional,
    /// Validated standard 11-bit physical request (`0x7E0..=0x7E7`) paired
    /// with its expected ECU response identifier (`0x7E8..=0x7EF`).
    Physical(ObdPhysicalPair),
}

impl ObdAddress {
    /// Build a validated physical address pair from a standard 11-bit ECU
    /// response ID (`0x7E8..=0x7EF`).
    pub fn physical_for_response(response_id: u32) -> Result<Self, J2534Error> {
        let expected_response = ObdResponseId(response_id);
        let request = expected_response.physical_request_id()?;
        Ok(Self::Physical(ObdPhysicalPair {
            request,
            expected_response,
        }))
    }

    /// Actual CAN identifier placed in the serialized WriteMsgs request.
    pub const fn request_id(self) -> ObdRequestId {
        match self {
            Self::Functional => ObdRequestId(FUNCTIONAL_REQUEST_ID),
            Self::Physical(pair) => pair.request,
        }
    }

    /// Expected ECU response CAN identifier, or `None` for functional requests.
    pub const fn expected_response_id(self) -> Option<ObdResponseId> {
        match self {
            Self::Functional => None,
            Self::Physical(pair) => Some(pair.expected_response),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NegativeResponse {
    pub ecu_id: u32,
    pub service_id: u8,
    pub nrc: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObdExchangeResult {
    pub request_id: u32,
    pub expected_response_id: Option<u32>,
    pub accepted_messages: usize,
    pub transmit_indications: usize,
    pub start_of_message_indications: usize,
    pub responses: Vec<(u32, Vec<u8>)>,
    pub negative_responses: Vec<NegativeResponse>,
    pub unrelated_responses: usize,
    pub malformed_records: usize,
    pub timed_out: bool,
    pub elapsed: Duration,
}

/// Concise per-(ECU, PID) outcome for reporting and deterministic testing.
#[derive(Debug, Clone, PartialEq)]
pub struct Mode01PidReport {
    pub ecu_response_id: u32,
    pub request_id: u32,
    pub pid: u8,
    pub exchange: ObdExchangeResult,
    pub value: Option<crate::decoded::Mode01Value>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VinExchangeResult {
    pub accepted_messages: usize,
    pub transmit_indications: usize,
    pub start_of_message_indications: usize,
    pub ecu_vins: BTreeMap<u32, String>,
    pub negative_responses: Vec<NegativeResponse>,
    pub malformed_records: usize,
    pub timed_out: bool,
}

impl VinExchangeResult {
    /// Returns the single consensus VIN when at least one valid ECU responded
    /// and all valid responses agree. Returns `Err` on conflict or missing VIN.
    pub fn consensus_vin(&self) -> Result<&str, &'static str> {
        let mut iter = self.ecu_vins.values();
        let first = iter.next().ok_or("no valid VIN response received")?;
        if iter.any(|v| v != first) {
            return Err("conflicting VIN responses across ECUs");
        }
        Ok(first.as_str())
    }
}

/// Verified ISO15765 post-connect configuration selector/value pairs.
pub const ISO15765_POST_CONNECT_CONFIGS: &[(u32, u32)] = &[
    (0x10002, 200),
    (0x8000, 1),
    (0x10001, 255),
    (0x10021, 1),
    (0x000a, 0),
    (0x10000, 1),
];

/// Verified pre-connect device ops used by direct ISO15765 OBD-II sessions.
pub const ISO15765_PRECONNECT_OPS: &[(u32, u32)] =
    &[(0x10020, 8), (0x10021, 0), (0x10001, 6), (0x10001, 14)];

/// Open and configure a physically verified ISO15765 OBD-II diagnostic channel
/// on an already-identified adapter using default Connect flags (`0x00000900`).
pub fn open_iso15765_obd_session<T: Transport>(
    d: &mut Driver<T>,
    extension: u32,
) -> Result<u32, J2534Error> {
    for &(id, value) in ISO15765_PRECONNECT_OPS {
        d.configure_before_connect_address(
            topscan_j2534::RequestAddress::Device,
            topscan_protocol::ConfigId(id),
            value,
        )?;
    }
    let ch = d.connect(
        6,
        topscan_protocol::CAN_DEFAULT_CONNECT_FLAGS,
        500_000,
        extension,
    )?;
    if let Err(error) = configure_iso15765_channel(d, ch, extension) {
        let _ = d.disconnect(ch);
        return Err(error);
    }
    Ok(ch)
}

fn configure_iso15765_channel<T: Transport>(
    d: &mut Driver<T>,
    ch: u32,
    extension: u32,
) -> Result<(), J2534Error> {
    for &(id, value) in ISO15765_POST_CONNECT_CONFIGS {
        d.configure(ch, topscan_protocol::ConfigId(id), value, extension)?;
    }
    for (mask, pattern, flow) in pid00_flow_control_filters() {
        d.start_flow_control_filter(ch, mask, pattern, flow)?;
    }
    Ok(())
}

/// Build an ISO15765 OBD-II request message (`4B big-endian request CAN ID + payload`).
pub fn build_obd_request(
    protocol_id: u32,
    address: ObdAddress,
    service_payload: &[u8],
) -> PassThruMsg {
    let mut data = Vec::with_capacity(4 + service_payload.len());
    data.extend_from_slice(&address.request_id().0.to_be_bytes());
    data.extend_from_slice(service_payload);
    PassThruMsg {
        protocol_id,
        data,
        rx_status: 0,
        tx_flags: ISO15765_TX_FLAGS_PAD,
        timestamp: 0,
        extra_data_index: 0,
    }
}

/// Send one read-only OBD-II request and collect adapter indications, positive
/// ECU payloads, negative responses (`0x7f`), unrelated responses, and malformed records.
pub fn obd_exchange<T: Transport>(
    d: &mut Driver<T>,
    ch: u32,
    ext: u32,
    address: ObdAddress,
    service_payload: &[u8],
    budget: Duration,
    stop_on_first_batch: bool,
) -> Result<ObdExchangeResult, J2534Error> {
    let start = Instant::now();
    let request_id = address.request_id().0;
    let expected_response_id = address.expected_response_id().map(|id| id.0);
    let protocol: u32 = d.channel_protocol(ch)?.into();
    let req = build_obd_request(protocol, address, service_payload);
    let accepted_messages = d.write(ch, &[req], ext)?;
    let deadline = start + budget;
    let mut transmit_indications = 0;
    let mut start_of_message_indications = 0;
    let mut responses = Vec::new();
    let mut negative_responses = Vec::new();
    let mut unrelated_responses = 0;
    let mut malformed_records = 0;
    loop {
        let batch = match d.read(ch, 100, 0, ext) {
            Ok(batch) => batch,
            Err(J2534Error::Transport(TransportError::Timeout)) if Instant::now() < deadline => {
                continue;
            }
            Err(error) => return Err(error),
        };
        let mut saw_ecu_outcome = false;
        for record in batch {
            if record.rx_status == RX_STATUS_TX_INDICATION {
                if record.data.len() >= 4
                    && u32::from_be_bytes(record.data[0..4].try_into().unwrap()) == request_id
                {
                    transmit_indications += 1;
                } else {
                    malformed_records += 1;
                }
                continue;
            }
            if record.rx_status == RX_STATUS_START_OF_MESSAGE {
                start_of_message_indications += 1;
                continue;
            }
            if record.data.len() < 5 {
                malformed_records += 1;
                continue;
            }
            let ecu_id = u32::from_be_bytes(record.data[0..4].try_into().unwrap());
            if let Some(expected) = expected_response_id {
                if ecu_id != expected {
                    unrelated_responses += 1;
                    continue;
                }
            }
            let payload = &record.data[4..];
            if payload[0] == 0x7f {
                if payload.len() >= 3 {
                    // ISO 14229/15765 NRC 0x78 (ResponsePending): keep waiting until deadline.
                    if payload[2] == 0x78 {
                        continue;
                    }
                    negative_responses.push(NegativeResponse {
                        ecu_id,
                        service_id: payload[1],
                        nrc: payload[2],
                    });
                    saw_ecu_outcome = true;
                } else {
                    malformed_records += 1;
                }
                continue;
            }
            responses.push((ecu_id, payload.to_vec()));
            saw_ecu_outcome = true;
        }
        if stop_on_first_batch && saw_ecu_outcome {
            return Ok(ObdExchangeResult {
                request_id,
                expected_response_id,
                accepted_messages,
                transmit_indications,
                start_of_message_indications,
                responses,
                negative_responses,
                unrelated_responses,
                malformed_records,
                timed_out: false,
                elapsed: start.elapsed(),
            });
        }
        if Instant::now() >= deadline {
            let timed_out = responses.is_empty() && negative_responses.is_empty();
            return Ok(ObdExchangeResult {
                request_id,
                expected_response_id,
                accepted_messages,
                transmit_indications,
                start_of_message_indications,
                responses,
                negative_responses,
                unrelated_responses,
                malformed_records,
                timed_out,
                elapsed: start.elapsed(),
            });
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Query a single read-only Mode 01 PID using functional or validated physical addressing.
pub fn mode01_query<T: Transport>(
    d: &mut Driver<T>,
    ch: u32,
    ext: u32,
    address: ObdAddress,
    pid: u8,
    budget: Duration,
) -> Result<ObdExchangeResult, J2534Error> {
    obd_exchange(
        d,
        ch,
        ext,
        address,
        &[MODE_01_CURRENT_DATA, pid],
        budget,
        true,
    )
}

/// Query requested Mode 01 PIDs only from ECUs that advertise support in their
/// PID 00 bitmap (`0x01..=0x20`), returning detailed per-request reports.
/// Maps each ECU response ID (`0x7E8..=0x7EF`) to its physical request ID (`0x7E0..=0x7E7`).
pub fn mode01_query_supported_pids_with_reports<T: Transport>(
    d: &mut Driver<T>,
    ch: u32,
    ext: u32,
    ecu_bitmaps: &BTreeMap<u32, u32>,
    requested_pids: &[u8],
    budget: Duration,
) -> Result<Vec<Mode01PidReport>, J2534Error> {
    let mut reports = Vec::new();
    for (&ecu_response_id, &bitmap) in ecu_bitmaps {
        let address = ObdAddress::physical_for_response(ecu_response_id)?;
        let request_id = address.request_id().0;
        for &pid in requested_pids {
            if pid != 0x00 && !crate::decoded::is_pid_supported(bitmap, 0x00, pid) {
                continue;
            }
            let exchange = mode01_query(d, ch, ext, address, pid, budget)?;
            let mut decoded = None;
            for (resp_id, payload) in &exchange.responses {
                if *resp_id == ecu_response_id
                    && payload.len() >= 2
                    && payload[0] == 0x41
                    && payload[1] == pid
                {
                    if let Ok(value) = crate::decoded::decode_mode01_pid(pid, payload) {
                        decoded = Some(value);
                        break;
                    }
                }
            }
            reports.push(Mode01PidReport {
                ecu_response_id,
                request_id,
                pid,
                exchange,
                value: decoded,
            });
        }
    }
    Ok(reports)
}

/// Query requested Mode 01 PIDs only from ECUs that advertise support in their
/// PID 00 bitmap (`0x01..=0x20`). Does not assume all ECUs support all PIDs.
pub fn mode01_query_supported_pids<T: Transport>(
    d: &mut Driver<T>,
    ch: u32,
    ext: u32,
    ecu_bitmaps: &BTreeMap<u32, u32>,
    requested_pids: &[u8],
    budget: Duration,
) -> Result<BTreeMap<(u32, u8), crate::decoded::Mode01Value>, J2534Error> {
    let mut out = BTreeMap::new();
    for report in
        mode01_query_supported_pids_with_reports(d, ch, ext, ecu_bitmaps, requested_pids, budget)?
    {
        if let Some(value) = report.value {
            out.insert((report.ecu_response_id, report.pid), value);
        }
    }
    Ok(out)
}

/// Send functional read-only Mode 09 PID 02 (VIN) and validate VCI-reassembled
/// responses. Rejects conflicting VINs and counts malformed/start-of-message records.
pub fn mode09_pid02_vin_observed<T: Transport>(
    d: &mut Driver<T>,
    ch: u32,
    ext: u32,
) -> Result<VinExchangeResult, J2534Error> {
    mode09_pid02_vin_observed_until(d, ch, ext, Duration::from_secs(15))
}

pub fn mode09_pid02_vin_observed_until<T: Transport>(
    d: &mut Driver<T>,
    ch: u32,
    ext: u32,
    budget: Duration,
) -> Result<VinExchangeResult, J2534Error> {
    let exchange = obd_exchange(
        d,
        ch,
        ext,
        ObdAddress::Functional,
        &[MODE_09_VEHICLE_INFO, PID_VIN],
        budget,
        true,
    )?;
    let mut ecu_vins: BTreeMap<u32, String> = BTreeMap::new();
    let mut malformed_records = exchange.malformed_records;
    for (ecu_id, payload) in exchange.responses {
        match crate::decoded::decode_vin_strict(&payload) {
            Ok(vin) => {
                if let Some(existing) = ecu_vins.get(&ecu_id) {
                    if existing != &vin {
                        return Err(J2534Error::Invalid(
                            "conflicting VIN response from same ECU",
                        ));
                    }
                } else {
                    ecu_vins.insert(ecu_id, vin);
                }
            }
            Err(_) => {
                malformed_records += 1;
            }
        }
    }
    Ok(VinExchangeResult {
        accepted_messages: exchange.accepted_messages,
        transmit_indications: exchange.transmit_indications,
        start_of_message_indications: exchange.start_of_message_indications,
        timed_out: exchange.timed_out && ecu_vins.is_empty(),
        ecu_vins,
        negative_responses: exchange.negative_responses,
        malformed_records,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pid00ExchangeResult {
    pub accepted_messages: usize,
    pub transmit_indications: usize,
    pub ecu_supported_pids: BTreeMap<u32, u32>,
    pub timed_out: bool,
}

/// Offline module-discovery outcome keeping unanswered modules distinct from
/// confirmed absent modules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModuleQueryOutcome {
    Responded { response_id: u32, payload: Vec<u8> },
    NegativeResponse(NegativeResponse),
    Unanswered,
}

/// Send one read-only OBD-II DTC query (Mode `0x03`, `0x07`, or `0x0A`) and
/// decode ISO15765 count-prefixed DTC lists per responding ECU.
///
/// NOTE: Mode `0x04` (clear DTCs) is intentionally excluded. Standard OBD-II
/// DTC Modes have 0 occurrences in current official captures (`SV` only).
pub fn query_readonly_dtcs<T: Transport>(
    d: &mut Driver<T>,
    ch: u32,
    ext: u32,
    category: crate::decoded::DtcCategory,
    budget: Duration,
) -> Result<Vec<(u32, Vec<crate::decoded::StandardDtc>)>, J2534Error> {
    let exchange = obd_exchange(
        d,
        ch,
        ext,
        ObdAddress::Functional,
        &[category.request_service()],
        budget,
        true,
    )?;
    let mut out = Vec::new();
    for (ecu_id, payload) in exchange.responses {
        if let Ok(dtcs) = crate::decoded::decode_obd_dtcs(category, &payload) {
            out.push((ecu_id, dtcs));
        }
    }
    Ok(out)
}
use topscan_j2534::{Driver, J2534Error, PassThruMsg};
use topscan_transport::{Transport, TransportError};
pub fn pid00_flow_control_filters() -> Vec<(PassThruMsg, PassThruMsg, PassThruMsg)> {
    (0..8)
        .map(|i| {
            let record = |data: Vec<u8>, tx_flags| PassThruMsg {
                protocol_id: 6,
                data,
                rx_status: 4,
                tx_flags,
                timestamp: 0x40,
                extra_data_index: 0,
            };
            (
                record(vec![0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0, 0, 0, 0, 0], 0xc8),
                record(vec![0, 0, 0x07, 0xe8 + i, 0, 0, 0, 0, 0, 0, 0, 0], 0),
                record(vec![0, 0, 0x07, 0xe0 + i, 0, 0, 0, 0, 0, 0, 0, 0], 0),
            )
        })
        .collect()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StandardCanDiscoveryProfile {
    pub protocol_id: u32,
    pub flags: u32,
    pub bitrate: u32,
    pub configurations: Vec<(u32, u32)>,
    pub filters: Vec<PassThruMsg>,
}

/// Offline profile for the understood portion of the official preliminary
/// standard-CAN discovery session. It is not used by physical commands.
pub fn standard_can_discovery_profile() -> StandardCanDiscoveryProfile {
    let filter = |tx_flags| PassThruMsg {
        protocol_id: 5,
        data: vec![0; 12],
        rx_status: 4,
        tx_flags,
        timestamp: 0,
        extra_data_index: 0,
    };
    StandardCanDiscoveryProfile {
        protocol_id: 5,
        flags: topscan_protocol::CAN_MONITOR_CONNECT_FLAGS,
        bitrate: 500_000,
        configurations: vec![(0x10021, 1), (0x000a, 0)],
        filters: vec![filter(0), filter(0x100)],
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SequentialDiagnosticResult {
    pub discovery_records: Vec<topscan_j2534::ReceivedRecord>,
    pub diagnostic: Pid00ExchangeResult,
    pub discovery_cleanup: bool,
    pub diagnostic_cleanup: bool,
}
pub enum Pid00InitializationProfile {
    Direct,
    StandardCanDiscovery,
}

/// Capture-backed PID 00 device initialization, before Connect.
pub fn pid00_preconnect_config() -> Vec<(u32, u32)> {
    [
        (0x10020, 8),
        (0x10021, 0),
        (0x10001, 1),
        (0x10001, 2),
        (0x10001, 3),
        (0x10001, 6),
        (0x10001, 7),
        (0x10001, 8),
        (0x10001, 9),
        (0x10001, 10),
        (0x10001, 11),
        (0x10001, 12),
        (0x10001, 13),
        (0x10001, 14),
        (0x10001, 15),
        (0x10001, 14),
    ]
    .into()
}

#[cfg(test)]
mod profile_tests {
    use super::*;

    #[test]
    fn pid00_profile_has_eight_capture_backed_flow_filters() {
        let filters = pid00_flow_control_filters();
        assert_eq!(filters.len(), 8);
        for (i, (mask, pattern, flow)) in filters.into_iter().enumerate() {
            assert_eq!(mask.protocol_id, 6);
            assert_eq!(
                mask.data,
                vec![0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0, 0, 0, 0, 0]
            );
            assert_eq!(pattern.data[3], 0xe8 + i as u8);
            assert_eq!(flow.data[3], 0xe0 + i as u8);
            assert_eq!(mask.data.len(), 12);
            assert_eq!(pattern.data.len(), 12);
            assert_eq!(flow.data.len(), 12);
        }
    }
    #[test]
    fn standard_can_discovery_profile_contains_only_understood_setup() {
        let profile = standard_can_discovery_profile();
        assert_eq!(profile.protocol_id, 5);
        assert_eq!(profile.flags, 0x3000_0900);
        assert_eq!(profile.flags, topscan_protocol::CAN_MONITOR_CONNECT_FLAGS);
        assert_eq!(profile.bitrate, 500_000);
        assert_eq!(profile.configurations, vec![(0x10021, 1), (0x000a, 0)]);
    }

    #[test]
    fn iso15765_connect_flags_omit_silent_and_extra_buffer_bits() {
        use topscan_protocol::{
            CAN_DEFAULT_CONNECT_FLAGS, CAN_EXTRA_BUFFER_CONNECT_FLAG, CAN_MONITOR_CONNECT_FLAGS,
            CAN_SILENT_CONNECT_FLAG,
        };
        assert_eq!(CAN_DEFAULT_CONNECT_FLAGS, 0x0000_0900);
        assert_eq!(CAN_DEFAULT_CONNECT_FLAGS & CAN_EXTRA_BUFFER_CONNECT_FLAG, 0);
        assert_eq!(CAN_DEFAULT_CONNECT_FLAGS & CAN_SILENT_CONNECT_FLAG, 0);
        assert_eq!(CAN_MONITOR_CONNECT_FLAGS, 0x3000_0900);
        assert_ne!(CAN_MONITOR_CONNECT_FLAGS & CAN_EXTRA_BUFFER_CONNECT_FLAG, 0);
        assert_ne!(CAN_MONITOR_CONNECT_FLAGS & CAN_SILENT_CONNECT_FLAG, 0);
    }

    #[test]
    fn sequential_discovery_pid00_uses_monitor_flags_for_can_and_default_flags_for_iso15765() {
        use topscan_protocol::{
            parse_frame, Frame, CAN_DEFAULT_CONNECT_FLAGS, CAN_MONITOR_CONNECT_FLAGS,
        };
        use topscan_transport::simulator::SimulatedAdapter;

        #[derive(Default)]
        struct RecordingAdapter {
            inner: SimulatedAdapter,
            requests: Vec<Vec<u8>>,
        }
        impl Transport for RecordingAdapter {
            fn open(&mut self, endpoint: &str) -> Result<(), TransportError> {
                self.inner.open(endpoint)
            }
            fn exchange(
                &mut self,
                request: &[u8],
                timeout: Duration,
            ) -> Result<Frame, TransportError> {
                self.requests.push(request.to_vec());
                self.inner.exchange(request, timeout)
            }
            fn close(&mut self) -> Result<(), TransportError> {
                self.inner.close()
            }
        }

        let mut driver = Driver::new(RecordingAdapter::default());
        driver.open("simulator").unwrap();
        let _ = sequential_discovery_pid00(&mut driver, 0x1111_2222, 0x3333_4444).unwrap();
        let connects: Vec<(u32, u32, u32)> = driver
            .transport()
            .requests
            .iter()
            .filter_map(|raw| {
                let frame = parse_frame(raw, None).ok()?;
                let p = frame.payload;
                if p.len() >= 32
                    && u32::from_le_bytes(p[12..16].try_into().ok()?) == 0
                    && u32::from_le_bytes(p[16..20].try_into().ok()?) == 2
                {
                    Some((
                        u32::from_le_bytes(p[20..24].try_into().ok()?),
                        u32::from_le_bytes(p[24..28].try_into().ok()?),
                        u32::from_le_bytes(p[28..32].try_into().ok()?),
                    ))
                } else {
                    None
                }
            })
            .collect();
        assert_eq!(
            connects,
            vec![
                (5, CAN_MONITOR_CONNECT_FLAGS, 500_000),
                (6, CAN_DEFAULT_CONNECT_FLAGS, 500_000),
            ]
        );
    }
}
pub const PID_SUPPORTED_00: u8 = 0;
pub const PID_VIN: u8 = 2;
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiagnosticError {
    InvalidResponse,
    IncompleteIsoTp,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SupportedPids {
    pub bitmap: u32,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Vin(pub String);
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DtcCode {
    pub raw: u16,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiagnosticProfile {
    pub schema_version: u32,
    pub name: String,
    pub parent: Option<String>,
    pub protocol_id: u32,
    pub request_id: u32,
}
pub fn mode01_pid00_observed<T: Transport>(
    d: &mut Driver<T>,
    ch: u32,
    ext: u32,
) -> Result<Pid00ExchangeResult, J2534Error> {
    mode01_pid00_observed_until(d, ch, ext, Duration::from_secs(15))
}

fn mode01_pid00_observed_until<T: Transport>(
    d: &mut Driver<T>,
    ch: u32,
    ext: u32,
    budget: Duration,
) -> Result<Pid00ExchangeResult, J2534Error> {
    let exchange = obd_exchange(
        d,
        ch,
        ext,
        ObdAddress::Functional,
        &[MODE_01_CURRENT_DATA, PID_SUPPORTED_00],
        budget,
        true,
    )?;
    if !exchange.negative_responses.is_empty() {
        return Err(J2534Error::Invalid("negative ECU response"));
    }
    let mut ecu_supported_pids = BTreeMap::new();
    for (identifier, payload) in exchange.responses {
        if payload.len() >= 6 && payload[0..2] == [0x41, PID_SUPPORTED_00] {
            let bitmap = u32::from_be_bytes(payload[2..6].try_into().unwrap());
            ecu_supported_pids.insert(identifier, bitmap);
        }
    }
    Ok(Pid00ExchangeResult {
        accepted_messages: exchange.accepted_messages,
        transmit_indications: exchange.transmit_indications,
        timed_out: exchange.timed_out || ecu_supported_pids.is_empty(),
        ecu_supported_pids,
    })
}

pub fn mode01_pid00<T: Transport>(
    d: &mut Driver<T>,
    ch: u32,
    ext: u32,
) -> Result<SupportedPids, J2534Error> {
    let result = mode01_pid00_observed(d, ch, ext)?;
    let bitmap = result
        .ecu_supported_pids
        .values()
        .next()
        .copied()
        .ok_or(J2534Error::Invalid("PID00 ECU response deadline expired"))?;
    Ok(SupportedPids { bitmap })
}
/// Runs the understood discovery session and then the direct PID00 workflow
/// over one already-open transport. This is offline/optional; physical callers
/// must keep the raw-CAN transmission gate disabled.
pub fn sequential_discovery_pid00<T: Transport>(
    d: &mut Driver<T>,
    discovery_extension: u32,
    iso_extension: u32,
) -> Result<SequentialDiagnosticResult, J2534Error> {
    let _ = d.read_identification()?;
    let _ = d.read_version()?;
    let profile = standard_can_discovery_profile();
    let discovery = d.connect(
        profile.protocol_id,
        profile.flags,
        profile.bitrate,
        discovery_extension,
    )?;
    for (id, value) in profile.configurations {
        d.configure(discovery, topscan_protocol::ConfigId(id), value, 0)?;
    }
    let mask = profile
        .filters
        .first()
        .cloned()
        .ok_or(J2534Error::Invalid("discovery filters"))?;
    for pattern in profile.filters.iter().skip(1) {
        d.start_filter(discovery, mask.clone(), pattern.clone(), 0)?;
    }
    let records = d.read_typed(discovery, 100, 0)?;
    d.disconnect(discovery)?;

    let iso = open_iso15765_obd_session(d, iso_extension)?;
    let diagnostic = match mode01_pid00_observed(d, iso, iso_extension) {
        Ok(result) => result,
        Err(error) => {
            let _ = d.disconnect(iso);
            return Err(error);
        }
    };
    let diagnostic_cleanup = d.disconnect(iso).is_ok();
    if !diagnostic_cleanup {
        return Err(J2534Error::Invalid("ISO15765 cleanup failed"));
    }
    Ok(SequentialDiagnosticResult {
        discovery_records: records,
        diagnostic,
        discovery_cleanup: true,
        diagnostic_cleanup,
    })
}
pub fn decode_isotp(frames: &[Vec<u8>]) -> Result<Vec<u8>, DiagnosticError> {
    let f = frames.first().ok_or(DiagnosticError::IncompleteIsoTp)?;
    if f.is_empty() {
        return Err(DiagnosticError::InvalidResponse);
    };
    match f[0] >> 4 {
        0 => {
            let n = (f[0] & 15) as usize;
            if f.len() < n + 1 {
                return Err(DiagnosticError::IncompleteIsoTp);
            }
            Ok(f[1..=n].to_vec())
        }
        1 => {
            if f.len() < 2 {
                return Err(DiagnosticError::IncompleteIsoTp);
            }
            let n = (((f[0] & 15) as usize) << 8) | f[1] as usize;
            let mut o = f[2..].to_vec();
            for x in &frames[1..] {
                if x.is_empty() || x[0] >> 4 != 2 {
                    return Err(DiagnosticError::InvalidResponse);
                }
                o.extend_from_slice(&x[1..]);
            }
            if o.len() < n {
                return Err(DiagnosticError::IncompleteIsoTp);
            }
            o.truncate(n);
            Ok(o)
        }
        _ => Err(DiagnosticError::InvalidResponse),
    }
}
pub fn decode_vin(p: &[u8]) -> Result<Vin, DiagnosticError> {
    if p.len() < 3 || p[0] != 0x49 || p[1] != PID_VIN {
        return Err(DiagnosticError::InvalidResponse);
    }
    let s = String::from_utf8(p[2..].iter().copied().filter(|b| *b != 0).collect())
        .map_err(|_| DiagnosticError::InvalidResponse)?;
    if s.len() != 17 {
        return Err(DiagnosticError::InvalidResponse);
    }
    Ok(Vin(s))
}
/// Legacy unprefixed DTC decoder (`[0x43, hi, lo, ...]`, non-ISO15765).
/// For ISO15765 count-prefixed responses (`[0x43|0x47|0x4A, count, hi, lo, ...]`),
/// use [`crate::decode_obd_dtcs`].
pub fn decode_dtcs(p: &[u8]) -> Result<Vec<DtcCode>, DiagnosticError> {
    if p.len() < 2 || p[0] != 0x43 {
        return Err(DiagnosticError::InvalidResponse);
    }
    if !(p.len() - 1).is_multiple_of(2) {
        return Err(DiagnosticError::InvalidResponse);
    }
    Ok(p[1..]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|x| DtcCode {
            raw: u16::from_be_bytes(*x),
        })
        .collect())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn iso() {
        assert_eq!(
            decode_isotp(&[vec![3, 0x49, 2, 1]]).unwrap(),
            vec![0x49, 2, 1]
        );
    }
    #[test]
    fn multi() {
        assert_eq!(
            decode_isotp(&[vec![0x10, 10, 1, 2, 3, 4, 5, 6], vec![0x21, 7, 8, 9, 10]]).unwrap(),
            (1..=10).collect::<Vec<u8>>()
        );
    }
    #[test]
    fn accepted_write_without_transmit_times_out() {
        use topscan_protocol::encode_frame;
        use topscan_transport::MemoryTransport;
        let response = |token: u32, extension: u32, status: u32, count: u32| {
            encode_frame(
                &[24, token, extension, status, 0, count]
                    .into_iter()
                    .flat_map(u32::to_le_bytes)
                    .collect::<Vec<_>>(),
            )
            .unwrap()
        };
        let connect = encode_frame(
            &[28u32, 1, 7, 0, 0, 0, 0]
                .into_iter()
                .flat_map(u32::to_le_bytes)
                .collect::<Vec<_>>(),
        )
        .unwrap();
        let mut transport = MemoryTransport::default();
        transport.queue_response(connect);
        transport.queue_response(response(2, 7, 0, 1));
        transport.queue_response(response(3, 7, 0x10, 0));
        let mut driver = Driver::new(transport);
        driver.open("failed-physical-replay").unwrap();
        let channel = driver
            .connect(6, topscan_protocol::CAN_DEFAULT_CONNECT_FLAGS, 500_000, 7)
            .unwrap();
        let result = mode01_pid00_observed_until(&mut driver, channel, 7, Duration::ZERO).unwrap();
        assert_eq!(result.accepted_messages, 1);
        assert_eq!(result.transmit_indications, 0);
        assert!(result.ecu_supported_pids.is_empty());
        assert!(result.timed_out);
    }
    #[test]
    fn vin() {
        assert_eq!(
            decode_vin(b"I\x02\x001234567890ABCDEFG").unwrap().0.len(),
            17
        );
    }
    #[test]
    fn dtc() {
        assert_eq!(decode_dtcs(&[0x43, 0x01, 0x02]).unwrap()[0].raw, 0x0102);
    }
}
