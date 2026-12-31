// SPDX-FileCopyrightText: 2026 TopScan project contributors
// SPDX-License-Identifier: AGPL-3.0-only
use topscan_j2534::Driver;
use topscan_protocol::encode_frame;
use topscan_transport::MemoryTransport;

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn production_driver_decodes_genuine_compact_can_response() {
    let response = hex(
        "5555aaaa7400000008000000d155aaaa6000000008000000181f568900000000000000000300000018000000050000876c890300000001f30000000000000000180000000500008c068e0300000003c90766000000000000180000000500008c55920300000000c12000000020000000c09f0d10",
    );
    let mut transport = MemoryTransport {
        opened: true,
        ..MemoryTransport::default()
    };
    let mut connect = Vec::new();
    for value in [28u32, 1, 0x8956_1f18, 0, 0, 0, 0] {
        connect.extend_from_slice(&value.to_le_bytes());
    }
    transport.queue_response(encode_frame(&connect).unwrap());
    transport.queue_response(response);
    let mut driver = Driver::new(transport);
    driver.open("capture").unwrap();
    let channel = driver
        .connect(5, 0x3000_0900, 500_000, 0x8956_1f18)
        .unwrap();
    let records = driver.read_typed(channel, 3, 0).unwrap();
    assert_eq!(records.len(), 3);
    let ids: Vec<_> = records
        .iter()
        .filter_map(|record| match record {
            topscan_j2534::ReceivedRecord::Can(record) => record.identifier,
            _ => None,
        })
        .collect();
    assert_eq!(ids, [0x1f3, 0x3c9, 0x0c1]);
}
