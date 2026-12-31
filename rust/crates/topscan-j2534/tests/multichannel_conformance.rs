// SPDX-FileCopyrightText: 2026 TopScan project contributors
// SPDX-License-Identifier: AGPL-3.0-only
//! Multi-channel SDK & simulator conformance tests (`CV`/`SV` only).

use std::time::Duration;
use topscan_j2534::{Driver, PassThruMsg};
use topscan_protocol::{
    encode_frame, parse_frame, read_payload, Frame, CAN_DEFAULT_CONNECT_FLAGS, ISO15765_PS,
    SW_ISO15765_PS,
};
use topscan_transport::simulator::{SimulatedAdapter, SimulatedEcu};
use topscan_transport::{Transport, TransportError};

#[test]
fn dual_concurrent_channels_isolate_queues_filters_and_resources() {
    let mut sim = SimulatedAdapter::default();
    sim.extra_ecus.push(SimulatedEcu {
        response_id: 0x7ea,
        supported_pids: 0x8000_0001,
        ..Default::default()
    });
    let mut d = Driver::new(sim);
    d.open("sim").unwrap();

    // Open primary HS-CAN ISO15765 (0x0006) -> (54536, 27000)
    let ch_hs = d
        .connect(6, CAN_DEFAULT_CONNECT_FLAGS, 500_000, 0x1111_0001)
        .unwrap();
    let r1 = d.channel_resources(ch_hs).unwrap();
    assert_eq!((r1.first, r1.second, r1.sum()), (54_536, 27_000, 81_536));

    // Duplicate active extension rejected cleanly!
    assert!(d
        .connect(
            SW_ISO15765_PS,
            CAN_DEFAULT_CONNECT_FLAGS,
            33_333,
            0x1111_0001
        )
        .is_err());

    // Open secondary SW-ISO15765 (0x8007) -> (64192, 17344), exact V1.63 sum!
    let ch_sw = d
        .connect(
            SW_ISO15765_PS,
            CAN_DEFAULT_CONNECT_FLAGS,
            33_333,
            0x2222_0002,
        )
        .unwrap();
    let r2 = d.channel_resources(ch_sw).unwrap();
    assert_eq!((r2.first, r2.second, r2.sum()), (64_192, 17_344, 81_536));
    assert_eq!(d.active_channels(), vec![ch_hs, ch_sw]);

    // Third concurrent channel fails cleanly (max_concurrent_channels = 2).
    assert!(d
        .connect(ISO15765_PS, CAN_DEFAULT_CONNECT_FLAGS, 500_000, 0x3333_0003)
        .is_err());

    // Independent queues: write physical 0x7e0 on ch_hs and 0x7e2 on ch_sw.
    let msg_hs = PassThruMsg {
        protocol_id: 6,
        data: vec![0, 0, 0x07, 0xe0, 0x01, 0x05],
        rx_status: 0,
        tx_flags: 0x40,
        timestamp: 0,
        extra_data_index: 0,
    };
    let msg_sw = PassThruMsg {
        protocol_id: SW_ISO15765_PS,
        data: vec![0, 0, 0x07, 0xe2, 0x01, 0x00],
        rx_status: 0,
        tx_flags: 0x40,
        timestamp: 0,
        extra_data_index: 0,
    };
    d.write(ch_hs, &[msg_hs], 0).unwrap();
    d.write(ch_sw, &[msg_sw], 0).unwrap();

    // Reading ch_sw returns ONLY 0x7e2/0x7ea (never ch_hs's 0x7e0/0x7e8!).
    let sw_rx = d.read(ch_sw, 10, 0, 0).unwrap();
    assert_eq!(sw_rx.len(), 2);
    assert_eq!(sw_rx[0].data, [0, 0, 0x07, 0xe2]);
    assert_eq!(&sw_rx[1].data[..6], &[0, 0, 0x07, 0xea, 0x41, 0x00]);

    // Close ch_sw; ch_hs MUST remain intact with its queued 0x7e8 coolant reply!
    let dc_sw = d.disconnect_with_resources(ch_sw).unwrap();
    assert_eq!(
        (dc_sw.first, dc_sw.second, dc_sw.sum()),
        (54_536, 27_000, 81_536)
    );
    assert_eq!(d.active_channels(), vec![ch_hs]);

    let hs_rx = d.read(ch_hs, 10, 0, 0).unwrap();
    assert_eq!(hs_rx.len(), 2);
    assert_eq!(hs_rx[0].data, [0, 0, 0x07, 0xe0]);
    assert_eq!(hs_rx[1].data, [0, 0, 0x07, 0xe8, 0x41, 0x05, 130]);

    // Disconnect ch_hs -> back to baseline (40688, 40848), sum = 81536.
    let dc_hs = d.disconnect_with_resources(ch_hs).unwrap();
    assert_eq!(
        (dc_hs.first, dc_hs.second, dc_hs.sum()),
        (40_688, 40_848, 81_536)
    );
    assert!(d.active_channels().is_empty());
    d.close().unwrap();
}

#[test]
fn driver_rejects_cross_channel_response_extension_mismatch() {
    struct MisroutingTransport(SimulatedAdapter);
    impl Transport for MisroutingTransport {
        fn open(&mut self, ep: &str) -> Result<(), TransportError> {
            self.0.open(ep)
        }
        fn exchange(&mut self, req: &[u8], t: Duration) -> Result<Frame, TransportError> {
            let mut frame = self.0.exchange(req, t)?;
            let parsed = parse_frame(req, None).unwrap();
            let op = u32::from_le_bytes(parsed.payload[16..20].try_into().unwrap());
            if op == 4 {
                // Corrupt extension on ReadMsgs response to simulate cross-channel mixup!
                frame.payload[8..12].copy_from_slice(&0x9999_9999u32.to_le_bytes());
            }
            Ok(frame)
        }
        fn close(&mut self) -> Result<(), TransportError> {
            self.0.close()
        }
    }

    let mut d = Driver::new(MisroutingTransport(SimulatedAdapter::default()));
    d.open("sim").unwrap();
    let ch = d
        .connect(6, CAN_DEFAULT_CONNECT_FLAGS, 500_000, 0x1234_5678)
        .unwrap();
    let _ = encode_frame(&read_payload(1, 0x1234_5678, 10, 0)).unwrap();
    assert!(d.read(ch, 10, 0, 0).is_err());
    d.disconnect(ch).unwrap();
    d.close().unwrap();
}

#[test]
fn driver_alone_rejects_duplicate_extension_even_on_permissive_transport() {
    use topscan_transport::MemoryTransport;
    let mut mem = MemoryTransport::default();
    let mut conn = Vec::new();
    for v in [28u32, 1, 0xaaaa_1111, 0, 0, 54_536, 27_000] {
        conn.extend_from_slice(&v.to_le_bytes());
    }
    mem.queue_response(encode_frame(&conn).unwrap());
    mem.queue_response(encode_frame(&conn).unwrap());
    let mut d = Driver::new(mem);
    d.open("mem").unwrap();
    d.connect(6, CAN_DEFAULT_CONNECT_FLAGS, 500_000, 0xaaaa_1111)
        .unwrap();
    assert!(d
        .connect(
            SW_ISO15765_PS,
            CAN_DEFAULT_CONNECT_FLAGS,
            33_333,
            0xaaaa_1111
        )
        .is_err());
}
