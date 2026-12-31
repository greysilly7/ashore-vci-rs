// SPDX-FileCopyrightText: 2026 TopScan project contributors
// SPDX-License-Identifier: AGPL-3.0-only
//! Independent golden-wire tests derived directly from genuine official
//! captures (`sanitized reference trace`) plus deterministic property/fuzz tests.

use topscan_protocol::{
    channel_disconnect_payload, connect_payload, crc32c, encode_frame, parse_compact_can_records,
    parse_device_config_batch, parse_frame, parse_message_records, parse_operation_response,
    read_payload, reassemble, segment, write_payload, Error, FlowControl, FrameStream, Message,
    TxWindow, CAN_DEFAULT_CONNECT_FLAGS, CAN_MONITOR_CONNECT_FLAGS,
};

struct XorShift64(u64);
impl XorShift64 {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| (self.next() & 0xff) as u8).collect()
    }
}

fn norm_inner(raw: &[u8]) -> Vec<u8> {
    let mut b = raw.to_vec();
    b[4..12].fill(0); // dynamic token + session extension only
    b
}

#[test]
fn golden_wire_matches_sanitized_reference_literals() {
    // sanitized reference trace [85] ISO15765 Connect (proto=6, flags=0x00000900, baud=500000)
    let official_iso_connect: [u8; 32] = [
        0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x02, 0x00, 0x00, 0x00, 0x06, 0x00, 0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x20, 0xa1,
        0x07, 0x00,
    ];
    let actual_iso = connect_payload(0x1234, 0x5678, 6, CAN_DEFAULT_CONNECT_FLAGS, 500_000);
    assert_eq!(norm_inner(&actual_iso), official_iso_connect);

    // sanitized reference trace [66] passive standard-CAN monitor Connect (proto=5, flags=0x30000900)
    let mut official_mon_connect = official_iso_connect;
    official_mon_connect[20] = 0x05;
    official_mon_connect[27] = 0x30;
    let actual_mon = connect_payload(0x1234, 0x5678, 5, CAN_MONITOR_CONNECT_FLAGS, 500_000);
    assert_eq!(norm_inner(&actual_mon), official_mon_connect);

    // sanitized reference trace [100] Mode 01 PID 00 WriteMsgs
    let official_pid00_write: [u8; 64] = [
        0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x05, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x24, 0x00,
        0x00, 0x00, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07, 0xdf,
        0x01, 0x00, 0x00, 0x00,
    ];
    let pid00_msg = Message {
        protocol_id: 6,
        rx_status: 0,
        tx_flags: 0x40,
        timestamp: 0,
        data: vec![0x00, 0x00, 0x07, 0xdf, 0x01, 0x00],
        extra_data_index: 0,
    };
    assert_eq!(
        norm_inner(&write_payload(0x1111, 0x2222, &[pid00_msg])),
        official_pid00_write
    );

    // sanitized reference trace [111] Mode 09 PID 02 VIN WriteMsgs
    let mut official_vin_write = official_pid00_write;
    official_vin_write[60] = 0x09;
    official_vin_write[61] = 0x02;
    let vin_msg = Message {
        protocol_id: 6,
        rx_status: 0,
        tx_flags: 0x40,
        timestamp: 0,
        data: vec![0x00, 0x00, 0x07, 0xdf, 0x09, 0x02],
        extra_data_index: 0,
    };
    assert_eq!(
        norm_inner(&write_payload(0x1111, 0x2222, &[vin_msg])),
        official_vin_write
    );

    // sanitized reference trace [101] ReadMsgs(count=100, timeout=0)
    let official_read: [u8; 28] = [
        0x1c, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x04, 0x00, 0x00, 0x00, 0x64, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    assert_eq!(
        norm_inner(&read_payload(0x1111, 0x2222, 100, 0)),
        official_read
    );

    // Exact verbatim 48-byte outer frame from sanitized reference trace [101] (header sum + CRC32C).
    let verbatim_read_frame: [u8; 48] = [
        0x55, 0x55, 0xaa, 0xaa, 0x30, 0x00, 0x00, 0x00, 0x0d, 0x03, 0xdd, 0xb5, 0x92, 0x58, 0x87,
        0x60, 0x1c, 0x00, 0x00, 0x00, 0x0d, 0x03, 0xdd, 0xb5, 0x8b, 0x82, 0x8d, 0x97, 0x00, 0x00,
        0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x64, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x1e,
        0x50, 0x18, 0x53,
    ];
    let encoded_verbatim = encode_frame(&read_payload(0xb5dd_030d, 0x978d_828b, 100, 0)).unwrap();
    assert_eq!(encoded_verbatim, verbatim_read_frame);
    assert_eq!(crc32c(&verbatim_read_frame[16..44]), 0x5318_501e);
    assert_eq!(
        parse_frame(&verbatim_read_frame, Some(0xb5dd_030d))
            .unwrap()
            .payload,
        verbatim_read_frame[16..44]
    );

    // sanitized reference trace [80] session-addressed Disconnect (ctrl=0, op=0x03)
    let official_disc: [u8; 20] = [
        0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x03, 0x00, 0x00, 0x00,
    ];
    assert_eq!(
        norm_inner(&channel_disconnect_payload(0x1111, 0x2222)),
        official_disc
    );
}

#[test]
fn hostile_counts_never_oom_or_panic() {
    let small = vec![0u8; 64];
    assert_eq!(
        parse_message_records(&small, 24, usize::MAX),
        Err(Error::Truncated)
    );
    assert_eq!(
        parse_message_records(&small, 24, u32::MAX as usize),
        Err(Error::Truncated)
    );
    assert!(parse_compact_can_records(&small, 24, usize::MAX).is_err());
    assert!(parse_compact_can_records(&small, 24, u32::MAX as usize).is_err());
    let mut bad_batch = vec![0u8; 24];
    bad_batch[0..4].copy_from_slice(&24u32.to_le_bytes());
    bad_batch[20..24].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(parse_device_config_batch(&bad_batch).is_err());

    // FrameStream enforces max_frame buffer cap against runaway memory growth.
    let mut stream = FrameStream::new(128);
    assert_eq!(stream.feed(&vec![0xaa; 512]), Err(Error::FrameTooLarge));
}

#[test]
fn deterministic_property_and_fuzz_parsers_never_panic() {
    let mut rng = XorShift64(0xfeed_face_cafe_babe);
    for _ in 0..2000 {
        let len = (rng.next() % 160) as usize;
        let data = rng.bytes(len);
        let _ = parse_frame(&data, None);
        let _ = parse_operation_response(&data);
        let _ = parse_device_config_batch(&data);
        let _ = parse_message_records(&data, 0, (rng.next() % 16) as usize);
        let _ = parse_compact_can_records(&data, 0, (rng.next() % 16) as usize);
        // Verify no panic on valid frame round-trip and bad CRC/magic/length rejection.
        assert_eq!(crc32c(&[]), 0);
    }

    // Valid frame round-trip + single-bit corruption rejection
    for _ in 0..256 {
        let body_len = 8 + (rng.next() % 200) as usize;
        let mut payload = rng.bytes(body_len);
        payload[0..4].copy_from_slice(&(body_len as u32).to_le_bytes());
        let frame = encode_frame(&payload).unwrap();
        let parsed = parse_frame(&frame, None).unwrap();
        assert_eq!(parsed.payload, payload);
        let flip_at = (rng.next() as usize) % frame.len();
        let mut corrupt = frame.clone();
        corrupt[flip_at] ^= 1 << (rng.next() % 8);
        assert!(parse_frame(&corrupt, None).is_err());
    }

    // ISO-TP segment/reassemble round-trip across classical & CAN-FD sizes 1..=200
    for n in 1..=200 {
        let payload = rng.bytes(n);
        for can_fd in [false, true] {
            let segs = segment(&payload, can_fd, None).unwrap();
            let max_frame_len = if can_fd { 64 } else { 8 };
            for seg in &segs {
                assert!(
                    seg.len() <= max_frame_len,
                    "ISO-TP frame exceeded {max_frame_len} bytes: len={} (n={n}, fd={can_fd})",
                    seg.len()
                );
            }
            let refs: Vec<&[u8]> = segs.iter().map(Vec::as_slice).collect();
            assert_eq!(reassemble(&refs).unwrap(), payload);
        }
    }

    // Verify TX window sequence wraps cleanly 15 -> 0
    let mut win = TxWindow::new(
        200,
        FlowControl {
            status: 0,
            block_size: 0,
            st_min: 0,
        },
    )
    .unwrap();
    let mut seen = Vec::new();
    for _ in 0..17 {
        seen.push(win.next_sequence);
        let _ = win.accept_consecutive(7).unwrap();
    }
    assert_eq!(seen[14], 15);
    assert_eq!(seen[15], 0);
    assert_eq!(seen[16], 1);
}
