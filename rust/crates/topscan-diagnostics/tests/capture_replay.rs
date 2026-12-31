// SPDX-FileCopyrightText: 2026 TopScan project contributors
// SPDX-License-Identifier: AGPL-3.0-only
//! Production-path capture replay tests exercising `topscan-diagnostics`
//! session setup, functional PID00, functional VIN, physical Mode 01 addressing,
//! and channel teardown through `ReplayTransport` with RX fragmentation.
//!
//! All tokens, extensions, timestamps, and VIN bytes are synthetic.
//! Dynamic outer fields normalized: token (8..12), header sum (12..16),
//! inner token (20..24), and trailing CRC32C (last 4 bytes checked via struct).

use std::collections::BTreeMap;
use std::time::Duration;
use topscan_diagnostics::{
    mode01_pid00_observed, mode01_query_supported_pids_with_reports, mode09_pid02_vin_observed,
    open_iso15765_obd_session, pid00_flow_control_filters, ISO15765_POST_CONNECT_CONFIGS,
    ISO15765_PRECONNECT_OPS,
};
use topscan_j2534::{Driver, PassThruMsg};
use topscan_protocol::{
    channel_config_payload, channel_disconnect_payload, connect_payload, encode_frame,
    filter_payload, identification_payload, preconnect_config_payload, read_payload,
    version_payload, write_payload, Message, DEVICE_RESPONSE_EXTENSION,
};
use topscan_transport::{ReplayTransport, Transport};

const EXT: u32 = 0x5566_7788;
const SYNTHETIC_VIN: &str = "1HGCM82633A004352";

fn resp_frame(token: u32, ext: u32, status: u32, tail: &[u8]) -> Vec<u8> {
    let mut inner = Vec::with_capacity(16 + tail.len());
    inner.extend_from_slice(&((16 + tail.len()) as u32).to_le_bytes());
    inner.extend_from_slice(&token.to_le_bytes());
    inner.extend_from_slice(&ext.to_le_bytes());
    inner.extend_from_slice(&status.to_le_bytes());
    inner.extend_from_slice(tail);
    encode_frame(&inner).unwrap()
}

fn push_msg(out: &mut Vec<u8>, rx_status: u32, tx_flags: u32, ts: u32, extra: u32, data: &[u8]) {
    let padded = (data.len() + 3) & !3;
    out.extend_from_slice(&((28 + padded) as u32).to_le_bytes());
    out.extend_from_slice(&6u32.to_le_bytes());
    out.extend_from_slice(&rx_status.to_le_bytes());
    out.extend_from_slice(&tx_flags.to_le_bytes());
    out.extend_from_slice(&ts.to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out.extend_from_slice(&extra.to_le_bytes());
    out.extend_from_slice(data);
    out.resize(out.len() + (padded - data.len()), 0);
}

fn push_setup_pairs(expected: &mut Vec<Vec<u8>>, responses: &mut Vec<Vec<u8>>) {
    let mut tok = 1u32;
    // Identification (0x00) -> Firmware (0x0B)
    expected.push(encode_frame(&identification_payload(tok)).unwrap());
    responses.push(resp_frame(tok, DEVICE_RESPONSE_EXTENSION, 0, &[0; 4]));
    tok += 1;
    expected.push(encode_frame(&version_payload(tok)).unwrap());
    responses.push(resp_frame(tok, DEVICE_RESPONSE_EXTENSION, 0, &[0; 104]));
    tok += 1;
    // Pre-connect device ops (4)
    for &(id, val) in ISO15765_PRECONNECT_OPS {
        expected.push(
            encode_frame(&preconnect_config_payload(
                tok,
                DEVICE_RESPONSE_EXTENSION,
                id,
                val,
            ))
            .unwrap(),
        );
        responses.push(resp_frame(tok, DEVICE_RESPONSE_EXTENSION, 0, &[0; 4]));
        tok += 1;
    }
    // Connect ISO15765 with independent literal default flags 0x0000_0900 (NOT 0x3000_0900!)
    expected.push(encode_frame(&connect_payload(tok, EXT, 6, 0x0000_0900, 500_000)).unwrap());
    let mut conn_tail = vec![0u8; 4];
    conn_tail.extend_from_slice(&54_536u32.to_le_bytes());
    conn_tail.extend_from_slice(&27_000u32.to_le_bytes());
    responses.push(resp_frame(tok, EXT, 0, &conn_tail));
    tok += 1;
    // Post-connect configs (6)
    for &(id, val) in ISO15765_POST_CONNECT_CONFIGS {
        expected.push(encode_frame(&channel_config_payload(tok, EXT, id, val)).unwrap());
        responses.push(resp_frame(tok, EXT, 0, &[0; 4]));
        tok += 1;
    }
    // Flow-control filters (8)
    let conv = |m: PassThruMsg| Message {
        protocol_id: m.protocol_id,
        rx_status: m.rx_status,
        tx_flags: m.tx_flags,
        timestamp: m.timestamp,
        data: m.data,
        extra_data_index: m.extra_data_index,
    };
    for (i, (mask, pattern, flow)) in pid00_flow_control_filters().into_iter().enumerate() {
        expected.push(
            encode_frame(&filter_payload(
                tok,
                EXT,
                3,
                &[conv(mask), conv(pattern), conv(flow)],
            ))
            .unwrap(),
        );
        let mut ftail = vec![0u8; 4];
        ftail.extend_from_slice(&((i + 1) as u32).to_le_bytes());
        responses.push(resp_frame(tok, EXT, 0, &ftail));
        tok += 1;
    }
}

fn push_disconnect_pair(expected: &mut Vec<Vec<u8>>, responses: &mut Vec<Vec<u8>>) {
    expected.push(encode_frame(&channel_disconnect_payload(99, EXT)).unwrap());
    let mut dc_tail = vec![0u8; 4];
    dc_tail.extend_from_slice(&40_688u32.to_le_bytes());
    dc_tail.extend_from_slice(&40_848u32.to_le_bytes());
    responses.push(resp_frame(99, EXT, 0, &dc_tail));
}

#[test]
fn replay_full_pid00_and_vin_and_physical_mode01_with_fragmentation() {
    let mut expected = Vec::new();
    let mut responses = Vec::new();
    push_setup_pairs(&mut expected, &mut responses);

    // 1. Functional PID00 -> TX ind + 3 ECUs (exact physical PID00 capture shape)
    expected.push(
        encode_frame(&write_payload(
            21,
            EXT,
            &[Message {
                protocol_id: 6,
                rx_status: 0,
                tx_flags: 0x40,
                timestamp: 0,
                data: vec![0, 0, 0x07, 0xdf, 0x01, 0x00],
                extra_data_index: 0,
            }],
        ))
        .unwrap(),
    );
    responses.push(resp_frame(21, EXT, 0, &[0, 0, 0, 0, 1, 0, 0, 0]));
    expected.push(encode_frame(&read_payload(22, EXT, 100, 0)).unwrap());
    let mut pid_tail = vec![0u8; 4];
    pid_tail.extend_from_slice(&4u32.to_le_bytes());
    push_msg(&mut pid_tail, 0x09, 0x40, 1_000, 6, &[0, 0, 0x07, 0xdf]);
    push_msg(
        &mut pid_tail,
        0x00,
        0x00,
        6_151,
        10,
        &[0, 0, 0x07, 0xe8, 0x41, 0x00, 0xbe, 0x7f, 0xb8, 0x13],
    );
    push_msg(
        &mut pid_tail,
        0x00,
        0x00,
        6_270,
        10,
        &[0, 0, 0x07, 0xea, 0x41, 0x00, 0x80, 0x00, 0x00, 0x01],
    );
    push_msg(
        &mut pid_tail,
        0x00,
        0x00,
        6_391,
        10,
        &[0, 0, 0x07, 0xeb, 0x41, 0x00, 0x80, 0x40, 0x00, 0x01],
    );
    responses.push(resp_frame(22, EXT, 0, &pid_tail));

    // 2. Functional VIN -> TX ind + START_OF_MESSAGE (40B) + 24B VIN
    expected.push(
        encode_frame(&write_payload(
            23,
            EXT,
            &[Message {
                protocol_id: 6,
                rx_status: 0,
                tx_flags: 0x40,
                timestamp: 0,
                data: vec![0, 0, 0x07, 0xdf, 0x09, 0x02],
                extra_data_index: 0,
            }],
        ))
        .unwrap(),
    );
    responses.push(resp_frame(23, EXT, 0, &[0, 0, 0, 0, 1, 0, 0, 0]));
    expected.push(encode_frame(&read_payload(24, EXT, 100, 0)).unwrap());
    let mut vin_tail = vec![0u8; 4];
    vin_tail.extend_from_slice(&3u32.to_le_bytes());
    push_msg(&mut vin_tail, 0x09, 0x40, 7_000, 6, &[0, 0, 0x07, 0xdf]);
    let som_start = vin_tail.len();
    push_msg(&mut vin_tail, 0x02, 0x00, 8_000, 24, &[0, 0, 0x07, 0xe8]);
    vin_tail[som_start..som_start + 4].copy_from_slice(&40u32.to_le_bytes());
    vin_tail.resize(vin_tail.len() + 8, 0);
    let mut vin_data = vec![0, 0, 0x07, 0xe8, 0x49, 0x02, 0x01];
    vin_data.extend_from_slice(SYNTHETIC_VIN.as_bytes());
    push_msg(&mut vin_tail, 0x00, 0x00, 9_000, 24, &vin_data);
    responses.push(resp_frame(24, EXT, 0, &vin_tail));

    // 3. Physical Mode 01 PID 05 to 0x7E0 (NOT 0x7E8!) -> 0x7E8 reply 90C
    expected.push(
        encode_frame(&write_payload(
            25,
            EXT,
            &[Message {
                protocol_id: 6,
                rx_status: 0,
                tx_flags: 0x40,
                timestamp: 0,
                data: vec![0, 0, 0x07, 0xe0, 0x01, 0x05],
                extra_data_index: 0,
            }],
        ))
        .unwrap(),
    );
    responses.push(resp_frame(25, EXT, 0, &[0, 0, 0, 0, 1, 0, 0, 0]));
    expected.push(encode_frame(&read_payload(26, EXT, 100, 0)).unwrap());
    let mut cool_tail = vec![0u8; 4];
    cool_tail.extend_from_slice(&2u32.to_le_bytes());
    push_msg(&mut cool_tail, 0x09, 0x40, 10_000, 6, &[0, 0, 0x07, 0xe0]);
    push_msg(
        &mut cool_tail,
        0x00,
        0x00,
        11_000,
        7,
        &[0, 0, 0x07, 0xe8, 0x41, 0x05, 130],
    );
    responses.push(resp_frame(26, EXT, 0, &cool_tail));

    push_disconnect_pair(&mut expected, &mut responses);

    // Normalize ONLY dynamic correlation token, header sum, inner token, and CRC32C.
    let expected_norm: Vec<Vec<u8>> = expected
        .into_iter()
        .map(|mut f| {
            let n = f.len();
            f[8..16].fill(0);
            f[20..24].fill(0);
            f[n - 4..].fill(0);
            f
        })
        .collect();
    // Wrap ReplayTransport to normalize only those exact ranges on actual requests too.
    struct NormalizingReplay(ReplayTransport);
    impl Transport for NormalizingReplay {
        fn open(&mut self, ep: &str) -> Result<(), topscan_transport::TransportError> {
            self.0.open(ep)
        }
        fn exchange(
            &mut self,
            req: &[u8],
            t: Duration,
        ) -> Result<topscan_protocol::Frame, topscan_transport::TransportError> {
            let mut nreq = req.to_vec();
            let n = nreq.len();
            nreq[8..16].fill(0);
            nreq[20..24].fill(0);
            nreq[n - 4..].fill(0);
            self.0.exchange(&nreq, t)
        }
        fn close(&mut self) -> Result<(), topscan_transport::TransportError> {
            self.0.close()
        }
    }

    let replay = NormalizingReplay(
        ReplayTransport::new(expected_norm, responses, vec![]).with_rx_fragmentation(7),
    );
    let mut driver = Driver::new(replay);
    driver.open("replay").unwrap();
    driver.read_identification().unwrap();
    driver.read_version().unwrap();
    let ch = open_iso15765_obd_session(&mut driver, EXT).unwrap();

    let pid00 = mode01_pid00_observed(&mut driver, ch, EXT).unwrap();
    assert_eq!(pid00.ecu_supported_pids.len(), 3);
    assert_eq!(pid00.ecu_supported_pids.get(&0x7e8), Some(&0xbe7f_b813));
    assert_eq!(pid00.transmit_indications, 1);

    let vin = mode09_pid02_vin_observed(&mut driver, ch, EXT).unwrap();
    assert_eq!(vin.start_of_message_indications, 1);
    assert_eq!(vin.consensus_vin().unwrap(), SYNTHETIC_VIN);

    let mut target = BTreeMap::new();
    target.insert(0x7e8, 0xbe7f_b813);
    let reports = mode01_query_supported_pids_with_reports(
        &mut driver,
        ch,
        EXT,
        &target,
        &[0x05],
        Duration::from_secs(1),
    )
    .unwrap();
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0].request_id, 0x7e0);
    assert_eq!(reports[0].ecu_response_id, 0x7e8);
    assert!(reports[0].value.is_some());

    driver.disconnect(ch).unwrap();
    // close() fails if ANY expected TX/RX pair was omitted!
    driver.close().unwrap();
}
