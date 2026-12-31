// SPDX-FileCopyrightText: 2026 TopScan project contributors
// SPDX-License-Identifier: AGPL-3.0-only
use topscan_diagnostics::decode_isotp;
use topscan_j2534::{Driver, PassThruMsg};
use topscan_transport::simulator::SimulatedAdapter;

#[test]
fn standard_can_obd_services_round_trip_through_production_driver() {
    let mut driver = Driver::new(SimulatedAdapter::default());
    driver.open("simulator").unwrap();
    let channel = driver
        .connect(5, 0x3000_0900, 500_000, 0x1122_3344)
        .unwrap();
    for request in [
        [0x01, 0x00, 0, 0, 0, 0],
        [3, 0, 0, 0, 0, 0],
        [0x01, 0x0c, 0, 0, 0, 0],
        [0x01, 0x05, 0, 0, 0, 0],
        [0x01, 0x0d, 0, 0, 0, 0],
        [0x09, 0x02, 0, 0, 0, 0],
        [0x01, 0x03, 0, 0, 0, 0],
    ] {
        let message = PassThruMsg {
            protocol_id: 5,
            data: [vec![0, 0, 7, 0xdf], request.to_vec()].concat(),
            rx_status: 0,
            tx_flags: 0,
            timestamp: 0,
            extra_data_index: 0,
        };
        assert_eq!(driver.write(channel, &[message], 0).unwrap(), 1);
        let mut frames = Vec::new();
        for _ in 0..4 {
            let response = driver.read(channel, 8, 0, 0).unwrap();
            if response.is_empty() {
                break;
            }
            let first = response[0].data[4..].to_vec();
            let multi = first.first().is_some_and(|byte| byte >> 4 == 1);
            frames.extend(
                response
                    .into_iter()
                    .map(|message| message.data[4..].to_vec()),
            );
            if multi {
                let flow_control = PassThruMsg {
                    protocol_id: 5,
                    data: vec![0, 0, 7, 0xdf, 0x30, 0, 0],
                    rx_status: 0,
                    tx_flags: 0,
                    timestamp: 0,
                    extra_data_index: 0,
                };
                assert_eq!(driver.write(channel, &[flow_control], 0).unwrap(), 1);
            }
            if let Ok(payload) = decode_isotp(&frames) {
                assert!(!payload.is_empty());
                break;
            }
        }
        assert!(decode_isotp(&frames).is_ok());
    }
    driver.disconnect(channel).unwrap();
    driver.close().unwrap();
}
