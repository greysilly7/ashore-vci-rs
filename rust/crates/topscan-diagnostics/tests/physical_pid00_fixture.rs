// SPDX-FileCopyrightText: 2026 TopScan project contributors
// SPDX-License-Identifier: AGPL-3.0-only
//! Sanitized deterministic regression fixture derived from the first
//! successful physical ISO15765 Mode 01 PID 00 exchange (2026-12-30).
//!
//! Dynamic correlation tokens, session extension, and timestamps are synthetic.

use std::collections::BTreeMap;
use std::time::Duration;
use topscan_diagnostics::mode01_pid00_observed;
use topscan_j2534::Driver;
use topscan_protocol::{encode_frame, parse_frame, Frame, CAN_DEFAULT_CONNECT_FLAGS};
use topscan_transport::{Transport, TransportError};

const EXT: u32 = 0x1122_3344;

fn build_response(token: u32, ext: u32, status: u32, tail: &[u8]) -> Vec<u8> {
    let mut inner = Vec::with_capacity(16 + tail.len());
    let total_inner = (16 + tail.len()) as u32;
    inner.extend_from_slice(&total_inner.to_le_bytes());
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
    out.extend_from_slice(&6u32.to_le_bytes()); // ISO15765
    out.extend_from_slice(&rx_status.to_le_bytes());
    out.extend_from_slice(&tx_flags.to_le_bytes());
    out.extend_from_slice(&ts.to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out.extend_from_slice(&extra.to_le_bytes());
    out.extend_from_slice(data);
    out.resize(out.len() + (padded_data_len - data.len()), 0);
}

struct ScriptedPid00Adapter {
    connect_flags: Option<u32>,
    disconnect_seen: bool,
}

impl Transport for ScriptedPid00Adapter {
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
                // Connect: capture flags and return conserved pair (54536, 27000)
                let flags = u32::from_le_bytes(req.payload[24..28].try_into().unwrap());
                self.connect_flags = Some(flags);
                let mut tail = Vec::new();
                tail.extend_from_slice(&0u32.to_le_bytes());
                tail.extend_from_slice(&54_536u32.to_le_bytes());
                tail.extend_from_slice(&27_000u32.to_le_bytes());
                build_response(token, ext, 0, &tail)
            }
            (0, 5) => {
                // WriteMsgs accepted count = 1
                let mut tail = Vec::new();
                tail.extend_from_slice(&0u32.to_le_bytes());
                tail.extend_from_slice(&1u32.to_le_bytes());
                build_response(token, ext, 0, &tail)
            }
            (0, 4) => {
                // ReadMsgs: 1 TX indication + 3 ECU responses (176 inner bytes total)
                let mut tail = Vec::new();
                tail.extend_from_slice(&0u32.to_le_bytes()); // reserved
                tail.extend_from_slice(&4u32.to_le_bytes()); // num_records = 4
                push_msg_record(&mut tail, 0x09, 0x40, 1_000, 6, &[0, 0, 0x07, 0xdf]);
                push_msg_record(
                    &mut tail,
                    0x00,
                    0x00,
                    6_151,
                    10,
                    &[0, 0, 0x07, 0xe8, 0x41, 0x00, 0xbe, 0x7f, 0xb8, 0x13],
                );
                push_msg_record(
                    &mut tail,
                    0x00,
                    0x00,
                    6_270,
                    10,
                    &[0, 0, 0x07, 0xea, 0x41, 0x00, 0x80, 0x00, 0x00, 0x01],
                );
                push_msg_record(
                    &mut tail,
                    0x00,
                    0x00,
                    6_391,
                    10,
                    &[0, 0, 0x07, 0xeb, 0x41, 0x00, 0x80, 0x40, 0x00, 0x01],
                );
                assert_eq!(16 + tail.len(), 176);
                build_response(token, ext, 0, &tail)
            }
            (0, 3) => {
                // Session-addressed Disconnect: conserved pair (40688, 40848)
                assert_eq!(ext, EXT);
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
fn physical_pid00_multi_ecu_fixture_decodes_and_cleans_up() {
    let mut driver = Driver::new(ScriptedPid00Adapter {
        connect_flags: None,
        disconnect_seen: false,
    });
    driver.open("fixture").unwrap();
    let ch = driver
        .connect(6, CAN_DEFAULT_CONNECT_FLAGS, 500_000, EXT)
        .unwrap();
    assert_eq!(
        driver.transport().connect_flags,
        Some(CAN_DEFAULT_CONNECT_FLAGS)
    );

    let result = mode01_pid00_observed(&mut driver, ch, EXT).unwrap();
    assert_eq!(result.accepted_messages, 1);
    assert_eq!(result.transmit_indications, 1);
    assert!(!result.timed_out);

    let mut expected = BTreeMap::new();
    expected.insert(0x0000_07e8, 0xbe7f_b813);
    expected.insert(0x0000_07ea, 0x8000_0001);
    expected.insert(0x0000_07eb, 0x8040_0001);
    assert_eq!(result.ecu_supported_pids, expected);

    driver.disconnect(ch).unwrap();
    assert!(driver.transport().disconnect_seen);
}
