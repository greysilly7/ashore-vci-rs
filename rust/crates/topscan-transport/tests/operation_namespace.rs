// SPDX-FileCopyrightText: 2026 TopScan project contributors
// SPDX-License-Identifier: AGPL-3.0-only
use std::time::Duration;
use topscan_protocol::{channel_disconnect_payload, encode_frame, read_vbatt_payload};
use topscan_transport::simulator::SimulatedAdapter;
use topscan_transport::Transport;

#[test]
fn device_voltage_read_does_not_release_simulated_channel() {
    let mut adapter = SimulatedAdapter::default();
    adapter.open("sim").unwrap();
    let voltage = adapter
        .exchange(
            &encode_frame(&read_vbatt_payload(1)).unwrap(),
            Duration::from_secs(1),
        )
        .unwrap();
    assert_eq!(voltage.payload.len(), 24);
    assert_eq!(
        u32::from_le_bytes(voltage.payload[20..24].try_into().unwrap()),
        12449
    );
    let disconnect = adapter
        .exchange(
            &encode_frame(&channel_disconnect_payload(2, 0x1234_5678)).unwrap(),
            Duration::from_secs(1),
        )
        .unwrap();
    assert_eq!(disconnect.payload[12..16], 0u32.to_le_bytes());
}

#[test]
fn device_voltage_namespace_rejects_session_control_one() {
    let mut adapter = SimulatedAdapter::default();
    adapter.open("sim").unwrap();
    let mut invalid = channel_disconnect_payload(1, 0x1234_5678);
    invalid[12..16].copy_from_slice(&1u32.to_le_bytes());
    assert!(adapter
        .exchange(&encode_frame(&invalid).unwrap(), Duration::from_secs(1))
        .is_err());
}
