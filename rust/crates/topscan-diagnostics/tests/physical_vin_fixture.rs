// SPDX-FileCopyrightText: 2026 TopScan project contributors
// SPDX-License-Identifier: AGPL-3.0-only
//! Sanitized deterministic regression fixture derived from the first
//! successful physical ISO15765 Mode 09 PID 02 (VIN) exchange (2026-12-30).
//!
//! Dynamic correlation tokens, session extension, timestamps, and VIN bytes
//! are synthetic; the owner's real VIN is never committed.

use std::time::Duration;
use topscan_diagnostics::mode09_pid02_vin_observed;
use topscan_j2534::Driver;
use topscan_protocol::{encode_frame, parse_frame, Frame, CAN_DEFAULT_CONNECT_FLAGS};
use topscan_transport::{Transport, TransportError};

const EXT: u32 = 0x3344_5566;
// Public textbook example VIN — NOT the owner's vehicle VIN.
const SYNTHETIC_VIN: &str = "1HGCM82633A004352";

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
struct ScriptedVinAdapter {
    connect_flags: Option<u32>,
    tx_frame_data: Option<Vec<u8>>,
    disconnect_seen: bool,
}

impl Transport for ScriptedVinAdapter {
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
                self.connect_flags =
                    Some(u32::from_le_bytes(req.payload[24..28].try_into().unwrap()));
                let mut tail = Vec::new();
                tail.extend_from_slice(&0u32.to_le_bytes());
                tail.extend_from_slice(&54_536u32.to_le_bytes());
                tail.extend_from_slice(&27_000u32.to_le_bytes());
                build_response(token, ext, 0, &tail)
            }
            (0, 5) => {
                let dsz = u32::from_le_bytes(req.payload[48..52].try_into().unwrap()) as usize;
                self.tx_frame_data = Some(req.payload[56..56 + dsz].to_vec());
                let mut tail = Vec::new();
                tail.extend_from_slice(&0u32.to_le_bytes());
                tail.extend_from_slice(&1u32.to_le_bytes());
                build_response(token, ext, 0, &tail)
            }
            (0, 4) => {
                let mut vin_data = vec![0, 0, 0x07, 0xe8, 0x49, 0x02, 0x01];
                vin_data.extend_from_slice(SYNTHETIC_VIN.as_bytes());
                let mut tail = Vec::new();
                tail.extend_from_slice(&0u32.to_le_bytes());
                tail.extend_from_slice(&3u32.to_le_bytes());
                push_msg_record(&mut tail, 0x09, 0x40, 1_000, 6, &[0, 0, 0x07, 0xdf]);
                // Capture-exact START_OF_MESSAGE record is 40 bytes (8 zero pad bytes after CAN ID).
                let som_start = tail.len();
                push_msg_record(&mut tail, 0x02, 0x00, 2_333, 24, &[0, 0, 0x07, 0xe8]);
                tail[som_start..som_start + 4].copy_from_slice(&40u32.to_le_bytes());
                tail.resize(tail.len() + 8, 0);
                push_msg_record(&mut tail, 0x00, 0x00, 8_651, 24, &vin_data);
                assert_eq!(16 + tail.len(), 148);
                build_response(token, ext, 0, &tail)
            }
            (0, 3) => {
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
fn physical_vin_fixture_verifies_tx_id_multiframe_and_cleanup() {
    let mut driver = Driver::new(ScriptedVinAdapter::default());
    driver.open("fixture").unwrap();
    let ch = driver
        .connect(6, CAN_DEFAULT_CONNECT_FLAGS, 500_000, EXT)
        .unwrap();
    assert_eq!(
        driver.transport().connect_flags,
        Some(CAN_DEFAULT_CONNECT_FLAGS)
    );

    let result = mode09_pid02_vin_observed(&mut driver, ch, EXT).unwrap();
    assert_eq!(
        driver.transport().tx_frame_data.as_deref(),
        Some([0, 0, 0x07, 0xdf, 0x09, 0x02].as_slice())
    );
    assert_eq!(result.accepted_messages, 1);
    assert_eq!(result.transmit_indications, 1);
    assert_eq!(result.start_of_message_indications, 1);
    assert_eq!(result.malformed_records, 0);
    assert!(!result.timed_out);
    assert_eq!(result.consensus_vin().unwrap(), SYNTHETIC_VIN);

    driver.disconnect(ch).unwrap();
    assert!(driver.transport().disconnect_seen);
}
