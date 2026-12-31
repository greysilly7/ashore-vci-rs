// SPDX-FileCopyrightText: 2026 TopScan project contributors
// SPDX-License-Identifier: AGPL-3.0-only
use topscan_protocol::{parse_operation_response, DEVICE_RESPONSE_EXTENSION};

#[test]
fn successful_device_config_preserves_sentinel_extension() {
    let payload = [
        20, 0, 0, 0, 0x61, 0xcc, 0x8a, 0x84, 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0, 0, 0, 0, 0,
    ];
    let response = parse_operation_response(&payload).unwrap();
    assert_eq!(response.extension, DEVICE_RESPONSE_EXTENSION);
    assert_eq!(response.status, 0);
}

#[test]
fn rejected_device_config_preserves_echoed_request_extension() {
    let payload = [
        20, 0, 0, 0, 3, 0, 0, 0, 0x18, 0x8b, 0xbf, 0xb3, 1, 0, 0, 0, 0, 0, 0, 0,
    ];
    let response = parse_operation_response(&payload).unwrap();
    assert_eq!(response.extension, 0xb3bf8b18);
    assert_eq!(response.status, 1);
}

#[test]
fn preconnect_fixture_preserves_device_and_generated_extensions() {
    let device = topscan_protocol::preconnect_config_payload(3, 0xffff_ffff, 0x10020, 8);
    let generated = topscan_protocol::preconnect_config_payload(3, 0xb3bf_8b18, 0x10020, 8);
    assert_eq!(
        u32::from_le_bytes(device[8..12].try_into().unwrap()),
        DEVICE_RESPONSE_EXTENSION
    );
    assert_eq!(
        u32::from_le_bytes(generated[8..12].try_into().unwrap()),
        0xb3bf_8b18
    );
    assert_eq!(&device[12..], &generated[12..]);
}
