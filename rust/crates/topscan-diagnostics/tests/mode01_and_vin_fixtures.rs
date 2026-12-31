// SPDX-FileCopyrightText: 2026 TopScan project contributors
// SPDX-License-Identifier: AGPL-3.0-only
//! Non-tautological offline regression fixtures for validated standard 11-bit
//! OBD-II physical addressing, Mode 01 PIDs, progress reporting, and VIN.

use std::collections::BTreeMap;
use std::time::Duration;
use topscan_diagnostics::{
    build_obd_request, decode_mode01_pid, decode_vin_strict, is_pid_supported,
    mode01_pid00_observed, mode01_query, mode01_query_supported_pids,
    mode01_query_supported_pids_with_reports, mode09_pid02_vin_observed,
    mode09_pid02_vin_observed_until, obd_exchange, obd_physical_request_id, Mode01Value,
    NegativeResponse, ObdAddress, ObdResponseId, RX_STATUS_START_OF_MESSAGE,
    RX_STATUS_TX_INDICATION,
};
use topscan_j2534::Driver;
use topscan_protocol::{encode_frame, parse_frame, Frame, CAN_DEFAULT_CONNECT_FLAGS};
use topscan_transport::{Transport, TransportError};

const EXT: u32 = 0x2233_4455;
// Public textbook example VIN — NOT the owner's vehicle VIN.
const SYNTHETIC_VIN: &str = "1HGCM82633A004352";
const SYNTHETIC_VIN_ALT: &str = "2T1BURHE0FC310999";

type ScriptedRecord = (u32, u32, u32, Vec<u8>);
type ScriptedBatch = (u32, Vec<ScriptedRecord>);

fn build_response(token: u32, ext: u32, status: u32, tail: &[u8]) -> Vec<u8> {
    let mut inner = Vec::with_capacity(16 + tail.len());
    inner.extend_from_slice(&((16 + tail.len()) as u32).to_le_bytes());
    inner.extend_from_slice(&token.to_le_bytes());
    inner.extend_from_slice(&ext.to_le_bytes());
    inner.extend_from_slice(&status.to_le_bytes());
    inner.extend_from_slice(tail);
    encode_frame(&inner).unwrap()
}

fn push_msg_record(
    out: &mut Vec<u8>,
    rx_status: u32,
    tx_flags: u32,
    ts: u32,
    extra: u32,
    data: &[u8],
) {
    let padded_data_len = (data.len() + 3) & !3;
    let rlen = (28 + padded_data_len) as u32;
    out.extend_from_slice(&rlen.to_le_bytes());
    out.extend_from_slice(&6u32.to_le_bytes());
    out.extend_from_slice(&rx_status.to_le_bytes());
    out.extend_from_slice(&tx_flags.to_le_bytes());
    out.extend_from_slice(&ts.to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out.extend_from_slice(&extra.to_le_bytes());
    out.extend_from_slice(data);
    out.resize(out.len() + (padded_data_len - data.len()), 0);
}

#[derive(Default)]
struct ScriptedObdAdapter {
    tx_records: Vec<Vec<u8>>,
    read_batches: std::collections::VecDeque<ScriptedBatch>,
    disconnect_seen: bool,
}

impl Transport for ScriptedObdAdapter {
    fn open(&mut self, _endpoint: &str) -> Result<(), TransportError> {
        Ok(())
    }

    fn exchange(&mut self, request: &[u8], _timeout: Duration) -> Result<Frame, TransportError> {
        let req = parse_frame(request, None).map_err(TransportError::Protocol)?;
        let token = u32::from_le_bytes(req.payload[4..8].try_into().unwrap());
        let ext = u32::from_le_bytes(req.payload[8..12].try_into().unwrap());
        let ctrl = u32::from_le_bytes(req.payload[12..16].try_into().unwrap());
        let op = u32::from_le_bytes(req.payload[16..20].try_into().unwrap());
        let raw = match (ctrl, op) {
            (0, 2) => {
                let mut tail = Vec::new();
                tail.extend_from_slice(&0u32.to_le_bytes());
                tail.extend_from_slice(&54_536u32.to_le_bytes());
                tail.extend_from_slice(&27_000u32.to_le_bytes());
                build_response(token, ext, 0, &tail)
            }
            (0, 5) => {
                let dsz = u32::from_le_bytes(req.payload[48..52].try_into().unwrap()) as usize;
                self.tx_records.push(req.payload[56..56 + dsz].to_vec());
                let mut tail = Vec::new();
                tail.extend_from_slice(&0u32.to_le_bytes());
                tail.extend_from_slice(&1u32.to_le_bytes());
                build_response(token, ext, 0, &tail)
            }
            (0, 4) => {
                let (status, recs) = self.read_batches.pop_front().unwrap_or((0x10, Vec::new()));
                let mut tail = Vec::new();
                tail.extend_from_slice(&0u32.to_le_bytes());
                tail.extend_from_slice(&(recs.len() as u32).to_le_bytes());
                for (rx_st, tx_fl, extra, data) in recs {
                    push_msg_record(&mut tail, rx_st, tx_fl, 1_000, extra, &data);
                }
                build_response(token, ext, status, &tail)
            }
            (0, 3) => {
                self.disconnect_seen = true;
                let mut tail = Vec::new();
                tail.extend_from_slice(&0u32.to_le_bytes());
                tail.extend_from_slice(&40_688u32.to_le_bytes());
                tail.extend_from_slice(&40_848u32.to_le_bytes());
                build_response(token, ext, 0, &tail)
            }
            other => panic!("unexpected op {other:?}"),
        };
        parse_frame(&raw, Some(token)).map_err(TransportError::Protocol)
    }

    fn close(&mut self) -> Result<(), TransportError> {
        Ok(())
    }
}

#[test]
fn all_eight_standard_obd_pairs_map_and_invalid_ids_are_rejected() {
    let expected = [
        (0x7e8, 0x7e0),
        (0x7e9, 0x7e1),
        (0x7ea, 0x7e2),
        (0x7eb, 0x7e3),
        (0x7ec, 0x7e4),
        (0x7ed, 0x7e5),
        (0x7ee, 0x7e6),
        (0x7ef, 0x7e7),
    ];
    for (resp, req) in expected {
        assert_eq!(obd_physical_request_id(resp).unwrap(), req);
        assert_eq!(ObdResponseId(resp).physical_request_id().unwrap().0, req);
    }
    // Reject request IDs, functional ID, manufacturer IDs, and 29-bit IDs.
    for invalid in [
        0x0000_0000,
        0x0000_0243,
        0x0000_07df,
        0x0000_07e0,
        0x0000_07e7,
        0x0000_07f0,
        0x18da_f110,
        0x18db_33f1,
    ] {
        assert!(
            obd_physical_request_id(invalid).is_err(),
            "expected err for 0x{invalid:x}"
        );
        assert!(ObdAddress::physical_for_response(invalid).is_err());
    }
}

#[test]
fn mode01_decoders_units_and_strict_lengths() {
    match decode_mode01_pid(0x00, &[0x41, 0x00, 0xbe, 0x7f, 0xb8, 0x13]).unwrap() {
        Mode01Value::Supported00(s) => assert_eq!(s.bitmap, 0xbe7f_b813),
        other => panic!("unexpected {other:?}"),
    }
    match decode_mode01_pid(0x01, &[0x41, 0x01, 0x83, 0x07, 0x65, 0x00]).unwrap() {
        Mode01Value::MonitorStatus(m) => {
            assert!(m.mil_on);
            assert_eq!(m.dtc_count, 3);
        }
        other => panic!("unexpected {other:?}"),
    }
    match decode_mode01_pid(0x05, &[0x41, 0x05, 130]).unwrap() {
        Mode01Value::CoolantTemp(c) => assert_eq!(c.celsius, 90),
        other => panic!("unexpected {other:?}"),
    }
    match decode_mode01_pid(0x0c, &[0x41, 0x0c, 0x0b, 0xb8]).unwrap() {
        Mode01Value::EngineRpm(r) => assert_eq!(r.rpm, 750.0),
        other => panic!("unexpected {other:?}"),
    }
    match decode_mode01_pid(0x0d, &[0x41, 0x0d, 64]).unwrap() {
        Mode01Value::VehicleSpeed(v) => assert_eq!(v.kmh, 64),
        other => panic!("unexpected {other:?}"),
    }
    match decode_mode01_pid(0x0f, &[0x41, 0x0f, 65]).unwrap() {
        Mode01Value::IntakeAirTemp(t) => assert_eq!(t.celsius, 25),
        other => panic!("unexpected {other:?}"),
    }
    match decode_mode01_pid(0x11, &[0x41, 0x11, 255]).unwrap() {
        Mode01Value::ThrottlePosition(t) => assert!((t.percent - 100.0).abs() < 0.01),
        other => panic!("unexpected {other:?}"),
    }
    match decode_mode01_pid(0x20, &[0x41, 0x20, 0x80, 0x00, 0x00, 0x01]).unwrap() {
        Mode01Value::Supported20(s) => assert_eq!(s.supported, vec![0x21, 0x40]),
        other => panic!("unexpected {other:?}"),
    }
    assert!(decode_mode01_pid(0x05, &[0x41, 0x05, 130, 0]).is_err());
    assert!(decode_mode01_pid(0x05, &[0x41, 0x0d, 64]).is_err());
    assert!(decode_mode01_pid(0x0c, &[0x41, 0x0c, 0x0b]).is_err());
    assert!(decode_mode01_pid(0x11, &[0x41, 0x11]).is_err());
    assert!(decode_mode01_pid(0x99, &[0x41, 0x99, 0]).is_err());
}

#[test]
fn physical_addressing_sends_7e0_7e2_7e3_and_gates_by_bitmap() {
    assert!(is_pid_supported(0xbe7f_b813, 0x00, 0x05));
    assert!(!is_pid_supported(0x8000_0001, 0x00, 0x05));
    assert!(is_pid_supported(0x8000_0001, 0x00, 0x20));
    assert!(is_pid_supported(0x8040_0001, 0x00, 0x20));

    let mut adapter = ScriptedObdAdapter::default();
    // 1. Functional PID00 -> 0x7df
    adapter.read_batches.push_back((
        0,
        vec![
            (RX_STATUS_TX_INDICATION, 0x40, 6, vec![0, 0, 0x07, 0xdf]),
            (
                0,
                0,
                10,
                vec![0, 0, 0x07, 0xe8, 0x41, 0x00, 0xbe, 0x7f, 0xb8, 0x13],
            ),
            (
                0,
                0,
                10,
                vec![0, 0, 0x07, 0xea, 0x41, 0x00, 0x80, 0x00, 0x00, 0x01],
            ),
            (
                0,
                0,
                10,
                vec![0, 0, 0x07, 0xeb, 0x41, 0x00, 0x80, 0x40, 0x00, 0x01],
            ),
        ],
    ));
    // 2. 0x7e8 PID 0x05 (sent to 0x7e0, response from 0x7e8)
    adapter.read_batches.push_back((
        0,
        vec![
            (RX_STATUS_TX_INDICATION, 0x40, 6, vec![0, 0, 0x07, 0xe0]),
            (0, 0, 7, vec![0, 0, 0x07, 0xe8, 0x41, 0x05, 130]),
        ],
    ));
    // 3. 0x7e8 PID 0x20 (sent to 0x7e0)
    adapter.read_batches.push_back((
        0,
        vec![
            (RX_STATUS_TX_INDICATION, 0x40, 6, vec![0, 0, 0x07, 0xe0]),
            (
                0,
                0,
                10,
                vec![0, 0, 0x07, 0xe8, 0x41, 0x20, 0x00, 0x00, 0x00, 0x01],
            ),
        ],
    ));
    // 4. 0x7ea PID 0x20 (sent to 0x7e2)
    adapter.read_batches.push_back((
        0,
        vec![
            (RX_STATUS_TX_INDICATION, 0x40, 6, vec![0, 0, 0x07, 0xe2]),
            (
                0,
                0,
                10,
                vec![0, 0, 0x07, 0xea, 0x41, 0x20, 0x00, 0x00, 0x00, 0x00],
            ),
        ],
    ));
    // 5. 0x7eb PID 0x20 (sent to 0x7e3)
    adapter.read_batches.push_back((
        0,
        vec![
            (RX_STATUS_TX_INDICATION, 0x40, 6, vec![0, 0, 0x07, 0xe3]),
            (
                0,
                0,
                10,
                vec![0, 0, 0x07, 0xeb, 0x41, 0x20, 0x00, 0x00, 0x00, 0x00],
            ),
        ],
    ));

    let mut driver = Driver::new(adapter);
    driver.open("fixture").unwrap();
    let ch = driver
        .connect(6, CAN_DEFAULT_CONNECT_FLAGS, 500_000, EXT)
        .unwrap();

    let pid00 = mode01_pid00_observed(&mut driver, ch, EXT).unwrap();
    let values = mode01_query_supported_pids(
        &mut driver,
        ch,
        EXT,
        &pid00.ecu_supported_pids,
        &[0x05, 0x20],
        Duration::from_millis(10),
    )
    .unwrap();
    driver.disconnect(ch).unwrap();
    assert!(driver.transport().disconnect_seen);

    // Strictly hardcoded literal wire bytes — never computed by production helpers.
    assert_eq!(
        driver.transport().tx_records,
        vec![
            vec![0, 0, 0x07, 0xdf, 0x01, 0x00],
            vec![0, 0, 0x07, 0xe0, 0x01, 0x05],
            vec![0, 0, 0x07, 0xe0, 0x01, 0x20],
            vec![0, 0, 0x07, 0xe2, 0x01, 0x20],
            vec![0, 0, 0x07, 0xe3, 0x01, 0x20],
        ]
    );
    assert_eq!(values.len(), 4);
    assert_eq!(
        values.get(&(0x7e8, 0x05)),
        Some(&Mode01Value::CoolantTemp(
            topscan_diagnostics::CoolantTemperature {
                celsius: 90,
                raw: vec![0x41, 0x05, 130],
            }
        ))
    );
}

#[test]
fn tx_indication_unrelated_ecu_wrong_pid_and_negative_handling() {
    let f_req = build_obd_request(6, ObdAddress::Functional, &[0x01, 0x00]);
    assert_eq!(f_req.data, vec![0, 0, 0x07, 0xdf, 0x01, 0x00]);
    assert_eq!(f_req.tx_flags, 0x40);
    let p_req = build_obd_request(
        6,
        ObdAddress::physical_for_response(0x07e8).unwrap(),
        &[0x01, 0x05],
    );
    assert_eq!(p_req.data, vec![0, 0, 0x07, 0xe0, 0x01, 0x05]);

    let mut adapter = ScriptedObdAdapter::default();
    // Physical 0x7e0 -> expect 0x7e8: give wrong TX indication (0x7e8 instead of 0x7e0),
    // unrelated ECU (0x7ea), wrong PID (0x0c instead of 0x05), and short malformed record.
    adapter.read_batches.push_back((
        0,
        vec![
            (RX_STATUS_TX_INDICATION, 0x40, 6, vec![0, 0, 0x07, 0xe8]), // wrong TX ind ID!
            (RX_STATUS_TX_INDICATION, 0x40, 6, vec![0, 0, 0x07, 0xe0]), // matching TX ind
            (0, 0, 7, vec![0, 0, 0x07, 0xea, 0x41, 0x05, 100]),         // unrelated ECU
            (0, 0, 3, vec![0, 0, 0x07]),                                // malformed short
            (0, 0, 8, vec![0, 0, 0x07, 0xe8, 0x41, 0x0c, 0x0b, 0xb8]),  // wrong PID
        ],
    ));
    let mut driver = Driver::new(adapter);
    driver.open("fixture").unwrap();
    let ch = driver
        .connect(6, CAN_DEFAULT_CONNECT_FLAGS, 500_000, EXT)
        .unwrap();
    let mut bitmaps = BTreeMap::new();
    bitmaps.insert(0x7e8, 0x0800_0000); // PID 0x05 supported
    let reports = mode01_query_supported_pids_with_reports(
        &mut driver,
        ch,
        EXT,
        &bitmaps,
        &[0x05],
        Duration::from_millis(10),
    )
    .unwrap();
    assert_eq!(reports.len(), 1);
    let r = &reports[0];
    assert_eq!(r.request_id, 0x7e0);
    assert_eq!(r.ecu_response_id, 0x7e8);
    assert_eq!(r.exchange.transmit_indications, 1);
    assert_eq!(r.exchange.unrelated_responses, 1);
    assert_eq!(r.exchange.malformed_records, 2);
    assert!(r.value.is_none()); // wrong PID 0x0c must NOT decode as PID 0x05!

    // Failed physical Mode 01 capture behavior: TX indication arrives, then ERR_BUFFER_EMPTY -> timeout.
    let mut adapter = ScriptedObdAdapter::default();
    adapter.read_batches.push_back((
        0,
        vec![(RX_STATUS_TX_INDICATION, 0x40, 6, vec![0, 0, 0x07, 0xe0])],
    ));
    let mut driver = Driver::new(adapter);
    driver.open("fixture").unwrap();
    let ch = driver
        .connect(6, CAN_DEFAULT_CONNECT_FLAGS, 500_000, EXT)
        .unwrap();
    let timed_out = mode01_query(
        &mut driver,
        ch,
        EXT,
        ObdAddress::physical_for_response(0x7e8).unwrap(),
        0x05,
        Duration::ZERO,
    )
    .unwrap();
    assert_eq!(timed_out.transmit_indications, 1);
    assert!(timed_out.timed_out);
    driver.disconnect(ch).unwrap();
    assert!(driver.transport().disconnect_seen);

    // Negative ECU response (0x7f)
    let mut adapter = ScriptedObdAdapter::default();
    adapter
        .read_batches
        .push_back((0, vec![(0, 0, 7, vec![0, 0, 0x07, 0xe8, 0x7f, 0x01, 0x12])]));
    let mut driver = Driver::new(adapter);
    driver.open("fixture").unwrap();
    let ch = driver
        .connect(6, CAN_DEFAULT_CONNECT_FLAGS, 500_000, EXT)
        .unwrap();
    let neg = obd_exchange(
        &mut driver,
        ch,
        EXT,
        ObdAddress::physical_for_response(0x7e8).unwrap(),
        &[0x01, 0x0c],
        Duration::from_millis(10),
        true,
    )
    .unwrap();
    assert_eq!(
        neg.negative_responses,
        vec![NegativeResponse {
            ecu_id: 0x07e8,
            service_id: 0x01,
            nrc: 0x12,
        }]
    );

    // NRC 0x78 (ResponsePending) must NOT terminate waiting before positive response arrives.
    let mut adapter = ScriptedObdAdapter::default();
    adapter
        .read_batches
        .push_back((0, vec![(0, 0, 7, vec![0, 0, 0x07, 0xe8, 0x7f, 0x01, 0x78])]));
    adapter
        .read_batches
        .push_back((0, vec![(0, 0, 7, vec![0, 0, 0x07, 0xe8, 0x41, 0x05, 130])]));
    let mut driver = Driver::new(adapter);
    driver.open("fixture").unwrap();
    let ch = driver
        .connect(6, CAN_DEFAULT_CONNECT_FLAGS, 500_000, EXT)
        .unwrap();
    let pending = mode01_query(
        &mut driver,
        ch,
        EXT,
        ObdAddress::physical_for_response(0x7e8).unwrap(),
        0x05,
        Duration::from_secs(2),
    )
    .unwrap();
    assert!(!pending.timed_out);
    assert!(pending.negative_responses.is_empty());
    assert_eq!(pending.responses, vec![(0x7e8, vec![0x41, 0x05, 130])]);
}

#[test]
fn official_shape_vin_three_record_fixture_decodes_cleanly() {
    let mut vin_data = vec![0, 0, 0x07, 0xe8, 0x49, 0x02, 0x01];
    vin_data.extend_from_slice(SYNTHETIC_VIN.as_bytes());
    assert_eq!(vin_data.len(), 24);

    let mut adapter = ScriptedObdAdapter::default();
    adapter.read_batches.push_back((
        0,
        vec![
            (RX_STATUS_TX_INDICATION, 0x40, 6, vec![0, 0, 0x07, 0xdf]),
            (RX_STATUS_START_OF_MESSAGE, 0x00, 24, vec![0, 0, 0x07, 0xe8]),
            (0x00, 0x00, 24, vin_data),
        ],
    ));
    let mut driver = Driver::new(adapter);
    driver.open("fixture").unwrap();
    let ch = driver
        .connect(6, CAN_DEFAULT_CONNECT_FLAGS, 500_000, EXT)
        .unwrap();

    let result = mode09_pid02_vin_observed(&mut driver, ch, EXT).unwrap();
    assert_eq!(result.accepted_messages, 1);
    assert_eq!(result.transmit_indications, 1);
    assert_eq!(result.start_of_message_indications, 1);
    assert_eq!(result.malformed_records, 0);
    assert!(!result.timed_out);
    assert_eq!(result.consensus_vin().unwrap(), SYNTHETIC_VIN);
    assert_eq!(
        driver.transport().tx_records,
        vec![vec![0, 0, 0x07, 0xdf, 0x09, 0x02]]
    );
    driver.disconnect(ch).unwrap();
}

#[test]
fn vin_validation_handles_duplicates_conflicts_and_malformed() {
    assert!(decode_vin_strict(&[0x49, 0x02, 0x01, b'A']).is_err());
    let mut zero_count = vec![0x49, 0x02, 0x00];
    zero_count.extend_from_slice(SYNTHETIC_VIN.as_bytes());
    assert!(decode_vin_strict(&zero_count).is_err());
    let mut bad_char = vec![0x49, 0x02, 0x01];
    bad_char.extend_from_slice(b"1HGCM82633A00435I");
    assert!(decode_vin_strict(&bad_char).is_err());
    let mut lower_char = vec![0x49, 0x02, 0x01];
    lower_char.extend_from_slice(b"1hgcm82633a004352");
    assert!(decode_vin_strict(&lower_char).is_err());
    let mut multi_item = vec![0x49, 0x02, 0x02];
    multi_item.extend_from_slice(SYNTHETIC_VIN.as_bytes());
    assert!(decode_vin_strict(&multi_item).is_err());

    let mut vin1 = vec![0, 0, 0x07, 0xe8, 0x49, 0x02, 0x01];
    vin1.extend_from_slice(SYNTHETIC_VIN.as_bytes());
    let mut vin2 = vec![0, 0, 0x07, 0xe8, 0x49, 0x02, 0x01];
    vin2.extend_from_slice(SYNTHETIC_VIN_ALT.as_bytes());

    let mut adapter = ScriptedObdAdapter::default();
    adapter
        .read_batches
        .push_back((0, vec![(0, 0, 24, vin1.clone()), (0, 0, 24, vin1.clone())]));
    let mut driver = Driver::new(adapter);
    driver.open("fixture").unwrap();
    let ch = driver
        .connect(6, CAN_DEFAULT_CONNECT_FLAGS, 500_000, EXT)
        .unwrap();
    let dup = mode09_pid02_vin_observed_until(&mut driver, ch, EXT, Duration::ZERO).unwrap();
    assert_eq!(dup.consensus_vin().unwrap(), SYNTHETIC_VIN);

    let mut adapter = ScriptedObdAdapter::default();
    adapter
        .read_batches
        .push_back((0, vec![(0, 0, 24, vin1), (0, 0, 24, vin2)]));
    let mut driver = Driver::new(adapter);
    driver.open("fixture").unwrap();
    let ch = driver
        .connect(6, CAN_DEFAULT_CONNECT_FLAGS, 500_000, EXT)
        .unwrap();
    assert!(mode09_pid02_vin_observed_until(&mut driver, ch, EXT, Duration::ZERO).is_err());
}
