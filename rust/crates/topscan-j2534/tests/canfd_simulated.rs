// SPDX-FileCopyrightText: 2026 TopScan project contributors
// SPDX-License-Identifier: AGPL-3.0-only
use topscan_j2534::{Driver, PassThruMsg};
use topscan_protocol::{ConfigId, Message, FD_CAN_DATA_PHASE_RATE, FD_CAN_PS, HS_CAN_TERMINATION};
use topscan_transport::simulator::SimulatedAdapter;

#[test]
fn simulated_topscan_can_fd_session_round_trips_64_byte_frame() {
    let mut sim = SimulatedAdapter::default();
    sim.incoming.push(Message {
        protocol_id: FD_CAN_PS,
        rx_status: 0,
        tx_flags: 0,
        timestamp: 7,
        data: vec![0xaa; 64],
        extra_data_index: 0,
    });
    let mut driver = Driver::new(sim);
    driver.open("simulator").unwrap();
    driver.read_version().unwrap();
    let channel = driver
        .connect(FD_CAN_PS, 0x900, 500_000, 0x1122_3344)
        .unwrap();
    driver
        .configure(channel, ConfigId(1), 500_000, 0x1122_3344)
        .unwrap();
    driver
        .configure(
            channel,
            ConfigId(FD_CAN_DATA_PHASE_RATE),
            2_000_000,
            0x1122_3344,
        )
        .unwrap();
    driver
        .configure(channel, ConfigId(HS_CAN_TERMINATION), 3, 0x1122_3344)
        .unwrap();

    let filter = PassThruMsg {
        protocol_id: FD_CAN_PS,
        rx_status: 0,
        tx_flags: 0,
        timestamp: 0,
        data: vec![0; 4],
        extra_data_index: 0,
    };
    let filter_id = driver
        .start_filter(channel, filter.clone(), filter, 0x1122_3344)
        .unwrap();

    let tx = PassThruMsg {
        protocol_id: FD_CAN_PS,
        rx_status: 0,
        tx_flags: 0x180000,
        timestamp: 0,
        data: (0..64).map(|v| v as u8).collect(),
        extra_data_index: 0,
    };
    assert_eq!(
        driver
            .write(channel, std::slice::from_ref(&tx), 0x1122_3344)
            .unwrap(),
        1
    );
    let rx = driver.read(channel, 1, 0, 0x1122_3344).unwrap();
    assert_eq!(rx[0].data, vec![0xaa; 64]);
    let rx = driver.read(channel, 1, 0, 0x1122_3344).unwrap();
    assert_eq!(rx.len(), 1);
    assert_eq!(rx[0].protocol_id, FD_CAN_PS);
    assert_eq!(rx[0].data, tx.data);
    assert_eq!(rx[0].tx_flags, 0x180000);

    driver.stop_filter(channel, filter_id).unwrap();
    driver.disconnect(channel).unwrap();
    driver.close().unwrap();
}
