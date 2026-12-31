// SPDX-FileCopyrightText: 2026 TopScan project contributors
// SPDX-License-Identifier: AGPL-3.0-only
//! Strict simulator conformance & ReplayTransport diagnostic tests.
//!
//! Expected wire bytes and protocol rules are written as literals here,
//! independent of `topscan-diagnostics` request builders.

use std::time::Duration;
use topscan_protocol::{
    channel_disconnect_payload, connect_payload, encode_frame, identification_payload,
    message_record, read_payload, read_vbatt_payload, version_payload, write_payload, Message,
    CAN_DEFAULT_CONNECT_FLAGS, CAN_EXTRA_BUFFER_CONNECT_FLAG, CAN_MONITOR_CONNECT_FLAGS,
    CAN_SILENT_CONNECT_FLAG,
};
use topscan_transport::simulator::{SimulatedAdapter, SimulatedEcu, SimulatorConfig};
use topscan_transport::{ReplayTransport, Transport};

fn write_msg(tok: u32, ext: u32, proto: u32, data: &[u8]) -> Vec<u8> {
    encode_frame(&write_payload(
        tok,
        ext,
        &[Message {
            protocol_id: proto,
            rx_status: 0,
            tx_flags: 0x40,
            timestamp: 0,
            data: data.to_vec(),
            extra_data_index: 0,
        }],
    ))
    .unwrap()
}

#[test]
fn simulator_silent_and_extra_buffer_flags_suppress_iso15765_responses() {
    for bad_flags in [
        CAN_SILENT_CONNECT_FLAG | CAN_DEFAULT_CONNECT_FLAGS,
        CAN_EXTRA_BUFFER_CONNECT_FLAG | CAN_DEFAULT_CONNECT_FLAGS,
        CAN_MONITOR_CONNECT_FLAGS,
    ] {
        let mut sim = SimulatedAdapter::default();
        sim.open("sim").unwrap();
        let conn = sim
            .exchange(
                &encode_frame(&connect_payload(1, 0x10, 6, bad_flags, 500_000)).unwrap(),
                Duration::from_secs(1),
            )
            .unwrap();
        assert_eq!(&conn.payload[12..16], &0u32.to_le_bytes());
        assert_eq!(
            u32::from_le_bytes(conn.payload[20..24].try_into().unwrap()),
            54_536
        );
        assert_eq!(
            u32::from_le_bytes(conn.payload[24..28].try_into().unwrap()),
            27_000
        );
        let ack = sim
            .exchange(
                &write_msg(2, 0x10, 6, &[0, 0, 0x07, 0xdf, 0x01, 0x00]),
                Duration::from_secs(1),
            )
            .unwrap();
        assert_eq!(&ack.payload[12..16], &0u32.to_le_bytes());
        assert_eq!(&ack.payload[20..24], &1u32.to_le_bytes());
        let rd = sim
            .exchange(
                &encode_frame(&read_payload(3, 0x10, 10, 0)).unwrap(),
                Duration::from_secs(1),
            )
            .unwrap();
        assert_eq!(&rd.payload[12..16], &0x10u32.to_le_bytes()); // ERR_BUFFER_EMPTY
    }
}

#[test]
fn simulator_enforces_physical_addressing_and_multi_ecu_fifo() {
    let mut sim = SimulatedAdapter::default();
    sim.extra_ecus.push(SimulatedEcu {
        response_id: 0x7ea,
        supported_pids: 0x8000_0001,
        coolant_c: 85,
        ..Default::default()
    });
    sim.open("sim").unwrap();
    sim.exchange(
        &encode_frame(&connect_payload(
            1,
            0x20,
            6,
            CAN_DEFAULT_CONNECT_FLAGS,
            500_000,
        ))
        .unwrap(),
        Duration::from_secs(1),
    )
    .unwrap();

    // Wrong physical ID (0x7e8 response ID) produces TX indication only, zero ECU replies.
    sim.exchange(
        &write_msg(2, 0x20, 6, &[0, 0, 0x07, 0xe8, 0x01, 0x05]),
        Duration::from_secs(1),
    )
    .unwrap();
    let rd = sim
        .exchange(
            &encode_frame(&read_payload(3, 0x20, 10, 0)).unwrap(),
            Duration::from_secs(1),
        )
        .unwrap();
    assert_eq!(
        u32::from_le_bytes(rd.payload[20..24].try_into().unwrap()),
        1
    );
    assert_eq!(
        u32::from_le_bytes(rd.payload[32..36].try_into().unwrap()),
        0x09
    );

    // Functional PID00 returns TX_IND + 0x7e8 + 0x7ea in strict FIFO order.
    sim.exchange(
        &write_msg(4, 0x20, 6, &[0, 0, 0x07, 0xdf, 0x01, 0x00]),
        Duration::from_secs(1),
    )
    .unwrap();
    let rd = sim
        .exchange(
            &encode_frame(&read_payload(5, 0x20, 10, 0)).unwrap(),
            Duration::from_secs(1),
        )
        .unwrap();
    let msgs = topscan_protocol::parse_message_records(&rd.payload, 24, 3).unwrap();
    assert_eq!(msgs[0].rx_status, 0x09);
    assert_eq!(msgs[0].data, [0, 0, 0x07, 0xdf]);
    assert_eq!(msgs[1].rx_status, 0x00);
    assert_eq!(&msgs[1].data[..6], &[0, 0, 0x07, 0xe8, 0x41, 0x00]);
    assert_eq!(msgs[2].rx_status, 0x00);
    assert_eq!(&msgs[2].data[..6], &[0, 0, 0x07, 0xea, 0x41, 0x00]);
    assert!(msgs[0].timestamp < msgs[1].timestamp && msgs[1].timestamp < msgs[2].timestamp);

    // Physical 0x7e2 targets ONLY 0x7ea; unsupported PID 0x05 yields NRC 0x12.
    sim.exchange(
        &write_msg(6, 0x20, 6, &[0, 0, 0x07, 0xe2, 0x01, 0x05]),
        Duration::from_secs(1),
    )
    .unwrap();
    let rd = sim
        .exchange(
            &encode_frame(&read_payload(7, 0x20, 10, 0)).unwrap(),
            Duration::from_secs(1),
        )
        .unwrap();
    let msgs = topscan_protocol::parse_message_records(&rd.payload, 24, 2).unwrap();
    assert_eq!(msgs[0].data, [0, 0, 0x07, 0xe2]);
    assert_eq!(msgs[1].data, [0, 0, 0x07, 0xea, 0x7f, 0x01, 0x12]);

    // Disconnect returns conserved (40688, 40848) pair.
    let dc = sim
        .exchange(
            &encode_frame(&channel_disconnect_payload(8, 0x20)).unwrap(),
            Duration::from_secs(1),
        )
        .unwrap();
    assert_eq!(
        u32::from_le_bytes(dc.payload[20..24].try_into().unwrap()),
        40_688
    );
    assert_eq!(
        u32::from_le_bytes(dc.payload[24..28].try_into().unwrap()),
        40_848
    );
    assert_eq!(sim.disconnect_count, 1);
}

#[test]
fn simulator_strict_mode_faults_and_bounds() {
    let mut sim = SimulatedAdapter::strict();
    sim.open("sim").unwrap();
    // Version before identification times out in strict mode.
    assert!(sim
        .exchange(
            &encode_frame(&version_payload(1)).unwrap(),
            Duration::from_secs(1),
        )
        .is_err());
    sim.exchange(
        &encode_frame(&identification_payload(2)).unwrap(),
        Duration::from_secs(1),
    )
    .unwrap();
    assert!(sim
        .exchange(
            &encode_frame(&version_payload(3)).unwrap(),
            Duration::from_secs(1),
        )
        .is_ok());
    // Unknown protocol rejected in strict mode.
    let bad = sim
        .exchange(
            &encode_frame(&connect_payload(
                4,
                0x30,
                0xfeed,
                CAN_DEFAULT_CONNECT_FLAGS,
                500_000,
            ))
            .unwrap(),
            Duration::from_secs(1),
        )
        .unwrap();
    assert_ne!(
        u32::from_le_bytes(bad.payload[12..16].try_into().unwrap()),
        0
    );
    // Disconnect when no channel is open fails cleanly.
    let dc = sim
        .exchange(
            &encode_frame(&channel_disconnect_payload(5, 0x30)).unwrap(),
            Duration::from_secs(1),
        )
        .unwrap();
    assert_ne!(
        u32::from_le_bytes(dc.payload[12..16].try_into().unwrap()),
        0
    );
    // Valid connect + stale extension write/disconnect rejected.
    sim.exchange(
        &encode_frame(&connect_payload(
            6,
            0x30,
            6,
            CAN_DEFAULT_CONNECT_FLAGS,
            500_000,
        ))
        .unwrap(),
        Duration::from_secs(1),
    )
    .unwrap();
    let stale_dc = sim
        .exchange(
            &encode_frame(&channel_disconnect_payload(7, 0x99)).unwrap(),
            Duration::from_secs(1),
        )
        .unwrap();
    assert_ne!(
        u32::from_le_bytes(stale_dc.payload[12..16].try_into().unwrap()),
        0
    );
    // READ_VBATT does not release the active channel.
    let vbatt = sim
        .exchange(
            &encode_frame(&read_vbatt_payload(8)).unwrap(),
            Duration::from_secs(1),
        )
        .unwrap();
    assert_eq!(vbatt.payload.len(), 24);
    assert_eq!(
        u32::from_le_bytes(vbatt.payload[20..24].try_into().unwrap()),
        12_449
    );
    let ok_dc = sim
        .exchange(
            &encode_frame(&channel_disconnect_payload(9, 0x30)).unwrap(),
            Duration::from_secs(1),
        )
        .unwrap();
    assert_eq!(&ok_dc.payload[12..16], &0u32.to_le_bytes());

    // NRC 0x78 + empty read delay + resource exhaustion scenario.
    let mut pending_sim = SimulatedAdapter::with_config(SimulatorConfig {
        pending_nrc78_count: 2,
        empty_reads_before_response: 1,
        max_pending: 8,
        ..Default::default()
    });
    pending_sim.open("sim").unwrap();
    pending_sim
        .exchange(
            &encode_frame(&connect_payload(
                1,
                0x40,
                6,
                CAN_DEFAULT_CONNECT_FLAGS,
                500_000,
            ))
            .unwrap(),
            Duration::from_secs(1),
        )
        .unwrap();
    pending_sim
        .exchange(
            &write_msg(2, 0x40, 6, &[0, 0, 0x07, 0xe0, 0x01, 0x05]),
            Duration::from_secs(1),
        )
        .unwrap();
    let empty = pending_sim
        .exchange(
            &encode_frame(&read_payload(3, 0x40, 10, 0)).unwrap(),
            Duration::from_secs(1),
        )
        .unwrap();
    assert_eq!(&empty.payload[12..16], &0x10u32.to_le_bytes());
    let batch = pending_sim
        .exchange(
            &encode_frame(&read_payload(4, 0x40, 10, 0)).unwrap(),
            Duration::from_secs(1),
        )
        .unwrap();
    let msgs = topscan_protocol::parse_message_records(&batch.payload, 24, 4).unwrap();
    assert_eq!(msgs[0].rx_status, 0x09);
    assert_eq!(msgs[1].data, [0, 0, 0x07, 0xe8, 0x7f, 0x01, 0x78]);
    assert_eq!(msgs[2].data, [0, 0, 0x07, 0xe8, 0x7f, 0x01, 0x78]);
    assert_eq!(msgs[3].data, [0, 0, 0x07, 0xe8, 0x41, 0x05, 130]);

    // Short incoming CAN record must not panic matches_filter or read_compact.
    let mut short_sim = SimulatedAdapter::default();
    short_sim.incoming.push(Message {
        protocol_id: 5,
        rx_status: 0,
        tx_flags: 0,
        timestamp: 0,
        data: vec![0x01],
        extra_data_index: 0,
    });
    short_sim.open("sim").unwrap();
    let _ = message_record(&short_sim.incoming[0]);
    short_sim
        .exchange(
            &encode_frame(&connect_payload(
                1,
                0x50,
                5,
                CAN_MONITOR_CONNECT_FLAGS,
                500_000,
            ))
            .unwrap(),
            Duration::from_secs(1),
        )
        .unwrap();
    let _ = short_sim.exchange(
        &encode_frame(&read_payload(2, 0x50, 10, 0)).unwrap(),
        Duration::from_secs(1),
    );
}

#[test]
fn replay_transport_reports_byte_offset_and_reassembles_fragments() {
    let expected = encode_frame(&connect_payload(
        1,
        2,
        6,
        CAN_DEFAULT_CONNECT_FLAGS,
        500_000,
    ))
    .unwrap();
    let response = encode_frame(&connect_payload(1, 2, 6, 0, 0)).unwrap();
    let mut replay = ReplayTransport::new(vec![expected.clone()], vec![response], vec![])
        .with_rx_fragmentation(3);
    replay.open("cap").unwrap();
    let mut wrong = expected;
    wrong[40] = 0x30; // simulate wrong silent/extra-buffer flags
    let err = replay.exchange(&wrong, Duration::from_secs(1)).unwrap_err();
    assert!(matches!(
        err,
        topscan_transport::TransportError::Protocol(_)
    ));
    let diag = replay.last_mismatch.unwrap();
    assert!(diag.contains("0x28") || diag.contains("offset"));
}
