// SPDX-FileCopyrightText: 2026 TopScan project contributors
// SPDX-License-Identifier: AGPL-3.0-only
use std::process::Command;
use topscan_protocol::{
    channel_disconnect_payload, config_payload, connect_payload, encode_frame, filter_payload,
    identification_payload, read_payload, version_payload, write_payload, Message,
};
#[test]
fn python_and_rust_wire_vectors_match() {
    let manifest_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let default_root = manifest_dir.join("../../..");
    let root = std::env::var("TOPSCAN_PYTHON_ROOT").unwrap_or_else(|_| {
        default_root
            .canonicalize()
            .expect("repository root should exist")
            .to_string_lossy()
            .into_owned()
    });
    let script = manifest_dir.join("../../../tools/python_vectors.py");
    let out = Command::new("python3")
        .args([script.to_str().unwrap(), &root])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let s = String::from_utf8(out.stdout).unwrap();
    let get = |k: &str| -> Vec<u8> {
        let needle = format!("\"{}\": \"", k);
        let a = s
            .find(&needle)
            .unwrap_or_else(|| panic!("missing {k}; python output={s}"))
            + needle.len();
        let b = s[a..].find('\"').unwrap() + a;
        hex(&s[a..b])
    };
    assert_eq!(
        encode_frame(&connect_payload(
            0x11223344, 0x55667788, 0x8005, 0x20000900, 500000
        ))
        .unwrap(),
        get("connect")
    );
    assert_eq!(
        encode_frame(&channel_disconnect_payload(0x11223344, 0x55667788)).unwrap(),
        get("disconnect")
    );
    assert_eq!(
        encode_frame(&read_payload(0x11223344, 0x55667788, 100, 0)).unwrap(),
        get("read")
    );
    assert_eq!(
        encode_frame(&version_payload(0x11223344)).unwrap(),
        get("version")
    );
    assert_eq!(
        encode_frame(&identification_payload(0x11223344)).unwrap(),
        get("identification")
    );
    assert_eq!(
        encode_frame(&config_payload(0x11223344, 0x55667788, 0x8001, 0x060e)).unwrap(),
        get("config")
    );
    assert_eq!(
        encode_frame(&filter_payload(0x11223344, 0x55667788, 1, &[])).unwrap(),
        get("filter")
    );
    let msg = Message {
        protocol_id: 0x8004,
        rx_status: 0,
        tx_flags: 0,
        timestamp: 7,
        data: vec![1, 2],
        extra_data_index: 0,
    };
    assert_eq!(
        encode_frame(&write_payload(0x11223344, 0x55667788, &[msg])).unwrap(),
        get("write")
    );
}
fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}
