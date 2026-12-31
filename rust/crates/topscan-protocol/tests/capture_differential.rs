// SPDX-FileCopyrightText: 2026 TopScan project contributors
// SPDX-License-Identifier: AGPL-3.0-only
use topscan_protocol::{
    connect_payload, encode_frame, parse_frame, CAN_DEFAULT_CONNECT_FLAGS,
    CAN_MONITOR_CONNECT_FLAGS, ISO15765_PS,
};

#[test]
fn captured_connect_fixed_fields_are_stable() {
    let diag = connect_payload(
        0x11223344,
        0x55667788,
        ISO15765_PS,
        CAN_DEFAULT_CONNECT_FLAGS,
        500_000,
    );
    let frame = parse_frame(&encode_frame(&diag).unwrap(), Some(0x11223344)).unwrap();
    assert_eq!(&frame.payload[20..24], &ISO15765_PS.to_le_bytes());
    assert_eq!(&frame.payload[24..28], &0x0000_0900u32.to_le_bytes());
    assert_eq!(&frame.payload[28..32], &500_000u32.to_le_bytes());

    let mon = connect_payload(
        0x11223344,
        0x55667788,
        5,
        CAN_MONITOR_CONNECT_FLAGS,
        500_000,
    );
    let mframe = parse_frame(&encode_frame(&mon).unwrap(), Some(0x11223344)).unwrap();
    assert_eq!(&mframe.payload[20..24], &5u32.to_le_bytes());
    assert_eq!(&mframe.payload[24..28], &0x3000_0900u32.to_le_bytes());
    assert_eq!(&mframe.payload[28..32], &500_000u32.to_le_bytes());
}
