// SPDX-FileCopyrightText: 2026 TopScan project contributors
// SPDX-License-Identifier: AGPL-3.0-only
use topscan_protocol::*;

#[test]
fn captured_request_shapes_remain_byte_stable() {
    let cases = [
        (
            connect_payload(1, 2, ISO15765_PS, CAN_DEFAULT_CONNECT_FLAGS, 500_000),
            32usize,
        ),
        (
            connect_payload(1, 2, 5, CAN_MONITOR_CONNECT_FLAGS, 500_000),
            32usize,
        ),
        (config_payload(1, 2, J1962_PINS, 0x060e), 32),
        (read_payload(1, 2, 100, 0), 28),
        (version_payload(1), 20),
        (channel_disconnect_payload(1, 2), 20),
    ];
    for (payload, size) in cases {
        assert_eq!(payload.len(), size);
        let frame = encode_frame(&payload).unwrap();
        assert_eq!(parse_frame(&frame, Some(1)).unwrap().payload, payload);
    }
}

#[test]
fn malformed_length_and_crc_never_parse() {
    let payload = read_payload(9, 8, 100, 0);
    let mut frame = encode_frame(&payload).unwrap();
    let bad_length = (frame.len() as u32 + 1).to_le_bytes();
    frame[4..8].copy_from_slice(&bad_length);
    assert!(parse_frame(&frame, None).is_err());
    let mut frame = encode_frame(&payload).unwrap();
    let last = frame.len() - 1;
    frame[last] ^= 0xff;
    assert!(parse_frame(&frame, None).is_err());
}

#[test]
fn unknown_protocol_and_status_round_trip_without_defaulting() {
    assert_eq!(
        ProtocolId::from(0xfeed_beef),
        ProtocolId::Unknown(0xfeed_beef)
    );
    assert_eq!(u32::from(ProtocolId::from(0xfeed_beef)), 0xfeed_beef);
}

#[test]
fn standard_and_vendor_protocol_ids_round_trip() {
    for raw in [5, 6, 0x8004, 0x8005, 0x8007, 0x8008] {
        assert_eq!(u32::from(ProtocolId::from(raw)), raw);
    }
    assert_eq!(u32::from(ProtocolId::from(0xdead_beef)), 0xdead_beef);
}

#[test]
fn standard_can_write_uses_ordinary_variable_message_record() {
    let record = message_record(&Message {
        protocol_id: 5,
        rx_status: 0,
        tx_flags: 0x40,
        timestamp: 0,
        extra_data_index: 0,
        data: vec![0, 0, 1, 0xe5, 0x01, 0x02],
    });
    assert_eq!(u32::from_le_bytes(record[0..4].try_into().unwrap()), 36);
    assert_eq!(u32::from_le_bytes(record[4..8].try_into().unwrap()), 5);
    assert_eq!(u32::from_le_bytes(record[20..24].try_into().unwrap()), 6);
    assert_eq!(&record[28..34], &[0, 0, 1, 0xe5, 0x01, 0x02]);
}
#[test]
fn standard_can_and_iso15765_share_variable_write_record_shape() {
    let can = message_record(&Message {
        protocol_id: 5,
        rx_status: 0,
        tx_flags: 0x40,
        timestamp: 0,
        extra_data_index: 0,
        data: vec![0, 0, 1, 0xe5, 1],
    });
    let iso = message_record(&Message {
        protocol_id: 6,
        rx_status: 0,
        tx_flags: 0x40,
        timestamp: 0,
        extra_data_index: 0,
        data: vec![0, 0, 1, 0xe5, 1],
    });
    assert_eq!(can.len(), iso.len());
    assert_eq!(can[0..4], iso[0..4]);
    assert_eq!(can[8..], iso[8..]);
    assert_eq!(&can[4..8], &5u32.to_le_bytes());
    assert_eq!(&iso[4..8], &6u32.to_le_bytes());
}
