// SPDX-FileCopyrightText: 2026 TopScan project contributors
// SPDX-License-Identifier: AGPL-3.0-only
use topscan_protocol::{
    config_payload, message_record, native_can_fd_tx_flags, Message, CAN_FD_CONNECT_FLAGS,
    CAN_FD_DATA_PHASE_RATE, CAN_FD_DEFAULT_ARBITRATION_RATE, CAN_FD_STANDARD_TX_FLAG,
    CAN_FD_TERMINATION, CAN_FD_TYPE, FD_CAN_DATA_PHASE_RATE, FD_CAN_PS, FD_ISO15765_PS,
    FD_ISO15765_TX_DATA_LENGTH, HS_CAN_TERMINATION, MDI2_CAN_FD_PS, NATIVE_MESSAGE_DATA_CAPACITY,
    NATIVE_MESSAGE_SLOT_SIZE,
};

#[test]
fn native_topscan_can_fd_config_ids_are_stable() {
    assert_eq!(FD_CAN_DATA_PHASE_RATE, 0x805c);
    assert_eq!(FD_ISO15765_TX_DATA_LENGTH, 0x805d);
    assert_eq!(HS_CAN_TERMINATION, 0x805e);
    assert_eq!(CAN_FD_DATA_PHASE_RATE, 0x10010);
    assert_eq!(CAN_FD_TERMINATION, 0x10012);
    assert_eq!(CAN_FD_TYPE, 0x10013);
    assert_eq!(FD_CAN_PS, 0x8011);
    assert_eq!(FD_ISO15765_PS, 0x8012);
    let payload = config_payload(7, 0x1122_3344, CAN_FD_DATA_PHASE_RATE, 2_000_000);
    assert_eq!(u32::from_le_bytes(payload[4..8].try_into().unwrap()), 7);
    assert_eq!(
        u32::from_le_bytes(payload[8..12].try_into().unwrap()),
        0x1122_3344
    );
    assert_eq!(
        u32::from_le_bytes(payload[16..20].try_into().unwrap()),
        CAN_FD_DATA_PHASE_RATE
    );
    let standard = config_payload(7, 0x1122_3344, FD_CAN_DATA_PHASE_RATE, 2_000_000);
    assert_eq!(
        u32::from_le_bytes(standard[16..20].try_into().unwrap()),
        FD_CAN_DATA_PHASE_RATE
    );
    assert_eq!(
        u32::from_le_bytes(payload[20..24].try_into().unwrap()),
        2_000_000
    );
}

#[test]
fn native_message_slot_matches_variable_record_layout() {
    assert_eq!(NATIVE_MESSAGE_SLOT_SIZE, 0x1038);
    assert_eq!(NATIVE_MESSAGE_DATA_CAPACITY, 4124);
    let record = message_record(&Message {
        protocol_id: FD_CAN_PS,
        rx_status: 0,
        tx_flags: 0,
        timestamp: 0,
        data: vec![0xaa; 64],
        extra_data_index: 0,
    });

    assert_eq!(u32::from_le_bytes(record[20..24].try_into().unwrap()), 64);
    assert_eq!(record.len(), 28 + 64);
}
#[test]
fn native_can_fd_constructor_and_rate_boundaries() {
    assert_eq!(CAN_FD_DEFAULT_ARBITRATION_RATE, 500_000);
    assert_eq!(CAN_FD_CONNECT_FLAGS, 0x900);
    assert_eq!(MDI2_CAN_FD_PS, 0x1000d);
    assert_eq!(native_can_fd_tx_flags(0x40, 500_000, false), 0x40);
    assert_eq!(
        native_can_fd_tx_flags(0x40, 500_001, false),
        0x40 | CAN_FD_STANDARD_TX_FLAG
    );
    assert_eq!(
        native_can_fd_tx_flags(0x40, 500_001, true),
        0x40 | 0x0300_0000
    );
}
