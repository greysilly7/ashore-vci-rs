// SPDX-FileCopyrightText: 2026 TopScan project contributors
// SPDX-License-Identifier: AGPL-3.0-only
use std::time::Duration;
use topscan_transport::simulator::{SimulatedAdapter, SimulatedEcu};
use topscan_transport::{MemoryTransport, SimulatedFailure, Transport};
#[test]
fn configurable_ecus_differ() {
    let a = SimulatedAdapter::with_ecu(SimulatedEcu {
        rpm: 2400,
        coolant_c: 70,
        vin: "2HGFA16598H000000".into(),
        ..Default::default()
    });
    assert_eq!(a.ecu.rpm, 2400);
    assert_eq!(a.ecu.coolant_c, 70);
}
#[test]
fn transport_failures_are_explicit() {
    let mut t = MemoryTransport::default();
    t.open("sim").unwrap();
    t.fail_next(SimulatedFailure::Timeout);
    assert!(t.exchange(&[], Duration::from_millis(1)).is_err());
}
#[test]
fn malformed_is_not_success() {
    let mut t = MemoryTransport::default();
    t.open("sim").unwrap();
    t.fail_next(SimulatedFailure::Malformed);
    assert!(t.exchange(&[], Duration::from_millis(1)).is_err());
}
