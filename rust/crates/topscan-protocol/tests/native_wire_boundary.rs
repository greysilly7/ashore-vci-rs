// SPDX-FileCopyrightText: 2026 TopScan project contributors
// SPDX-License-Identifier: AGPL-3.0-only
use topscan_protocol::{crc32c, encode_frame, MAGIC};

#[test]
fn frame_matches_cinterfacebase_write_layout() {
    let payload = vec![
        0x14, 0x00, 0x00, 0x00, // inner length
        0x78, 0x56, 0x34, 0x12, // correlation
        0x01, 0x00, 0x00, 0x00, // operation-specific body
        0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    let frame = encode_frame(&payload).unwrap();

    // CInterfaceBase::write constructs: magic, total length, token,
    // magic + total length + token, payload, CRC32C(payload).
    assert_eq!(&frame[0..4], &MAGIC.to_le_bytes());
    assert_eq!(u32::from_le_bytes(frame[4..8].try_into().unwrap()), 40);
    assert_eq!(
        u32::from_le_bytes(frame[8..12].try_into().unwrap()),
        0x12345678
    );
    assert_eq!(
        u32::from_le_bytes(frame[12..16].try_into().unwrap()),
        MAGIC.wrapping_add(40).wrapping_add(0x12345678)
    );
    assert_eq!(&frame[16..36], payload.as_slice());
    assert_eq!(
        u32::from_le_bytes(frame[36..40].try_into().unwrap()),
        crc32c(&payload)
    );
}
