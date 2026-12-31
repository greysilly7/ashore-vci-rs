// SPDX-FileCopyrightText: 2026 TopScan project contributors
// SPDX-License-Identifier: AGPL-3.0-only
use topscan_diagnostics::{decode_isotp, decode_obd_dtcs, decode_vin_strict, DtcCategory};
use topscan_j2534::{Driver, PassThruMsg};
use topscan_protocol::{ConfigId, CAN_DEFAULT_CONNECT_FLAGS};
use topscan_transport::simulator::SimulatedAdapter;

#[test]
fn complete_read_only_session() {
    let mut d = Driver::new(SimulatedAdapter::default());
    let dev = d.open("simulator").unwrap();
    assert_eq!(d.read_version().unwrap().len(), 120);
    let ch = d.connect(6, CAN_DEFAULT_CONNECT_FLAGS, 500_000, 7).unwrap();
    d.configure(ch, ConfigId(0x8001), 0x060e, 7).unwrap();
    let filter = PassThruMsg {
        protocol_id: 0x8005,
        data: vec![0, 0, 0, 0],
        rx_status: 0,
        tx_flags: 0,
        timestamp: 0,
        extra_data_index: 0,
    };
    assert!(d.start_filter(ch, filter.clone(), filter, 7).unwrap() > 0);
    let req = |service: Vec<u8>| {
        let mut data = vec![0, 0, 0x07, 0xdf];
        data.extend(service);
        PassThruMsg {
            protocol_id: 0x8005,
            data,
            rx_status: 0,
            tx_flags: 0x40,
            timestamp: 0,
            extra_data_index: 0,
        }
    };
    for data in [vec![1, 0], vec![1, 0x0c], vec![1, 5], vec![3], vec![9, 2]] {
        d.write(ch, &[req(data)], 7).unwrap();
        let batch = d.read(ch, 10, 1000, 7).unwrap();
        // First record is always TX indication (rx_status=0x09)
        assert_eq!(batch[0].rx_status, 0x09);
        let msg = batch.last().unwrap();
        assert_eq!(msg.rx_status, 0x00);
        let payload = &msg.data[4..];
        if payload.starts_with(&[0x49, 2]) {
            assert_eq!(decode_vin_strict(payload).unwrap().len(), 17);
        }
        if payload.starts_with(&[0x43]) {
            assert_eq!(
                decode_obd_dtcs(DtcCategory::Stored, payload).unwrap().len(),
                1
            );
        }
        let _ = decode_isotp(&[payload.to_vec()]);
    }
    d.disconnect(ch).unwrap();
    d.close().unwrap();
    assert_eq!(dev, 1);
}

#[test]
fn sequential_discovery_then_pid00_reuses_transport() {
    let mut d = Driver::new(SimulatedAdapter::default());
    d.open("simulator").unwrap();
    let result =
        topscan_diagnostics::sequential_discovery_pid00(&mut d, 0x1111_0001, 0x2222_0002).unwrap();
    assert_eq!(result.diagnostic.accepted_messages, 1);
    assert_eq!(
        result.diagnostic.ecu_supported_pids.get(&0x7e8),
        Some(&0xbe7f_b813)
    );
    assert!(result.discovery_cleanup && result.diagnostic_cleanup);
    d.close().unwrap();
}

#[test]
fn pid00_observed_protocol_six_simulator() {
    let mut d = Driver::new(SimulatedAdapter::default());
    d.open("simulator").unwrap();
    let ch = d.connect(6, CAN_DEFAULT_CONNECT_FLAGS, 500_000, 7).unwrap();
    let result = topscan_diagnostics::mode01_pid00_observed(&mut d, ch, 7).unwrap();
    assert!(!result.timed_out);
    assert_eq!(result.transmit_indications, 1);
    assert_eq!(result.ecu_supported_pids.get(&0x7e8), Some(&0xbe7f_b813));
    d.disconnect(ch).unwrap();
    d.close().unwrap();
}

#[test]
fn set_config_ioctl_delegates_to_canonical_configuration() {
    let mut d = Driver::new(SimulatedAdapter::default());
    d.open("simulator").unwrap();
    let ch = d
        .connect(6, CAN_DEFAULT_CONNECT_FLAGS, 500_000, 0x1234_5678)
        .unwrap();
    d.ioctl(
        ch,
        topscan_j2534::IOCTL_SET_CONFIG,
        &[0x8001, 0x060e, 0x805c, 2_000_000],
    )
    .unwrap();
    d.disconnect(ch).unwrap();
    d.close().unwrap();
}
