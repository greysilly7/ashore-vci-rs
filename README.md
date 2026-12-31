# TopScan Rust SDK

Independent, open-source Rust implementation of the TOPDON TopScan VCI communication protocol, J2534-style diagnostic layer, CLI, C FFI, and Python reference tooling.

> **Disclaimer:** This is an independent interoperability project and is **not** affiliated with, endorsed by, or sponsored by TOPDON Technology Co., Ltd. All product names, trademarks, and registered trademarks are the property of their respective owners.

## Project Status

- **Protocol & framing (`topscan-protocol`):** Implemented and unit-tested (envelope framing, header checksums, CRC32C, fragmented parsing, operation payloads, message/filter records, unknown vendor status preservation).
- **Transport (`topscan-transport`):** In-memory simulator, fragmented reader, native macOS IOBluetooth RFCOMM transport (channel 1), and USB serial transport scaffolding.
- **J2534 layer (`topscan-j2534`):** Ownership-aware J2534-style lifecycle over any `Transport`. **Not** claimed to be a complete J2534 implementation; unsupported operations (e.g., stop-filter, IOCTL, periodic messages) return explicit `NotSupported` errors.
- **Diagnostics (`topscan-diagnostics`):** Read-only OBD-II Mode 01/Mode 09 requests, PID decoding, VIN shape validation, and ISO-TP single/multi-frame reassembly.
- **Telemetry:** Decoded diagnostic values can be consumed by applications; `tools/generate_telemetry_report.py` turns sanitized CSV into a self-contained HTML report. The private drive logger is not included.
- **C FFI (`topscan-ffi`):** C ABI open/close and session entry points backed by the Rust J2534 driver.
- **CLI (`topscan-cli`):** Capability inspection and simulator lifecycle commands.
- **Python reference (`topscan/`):** Standalone Python reference implementation and offline vector/protocol test suite (`tools/`).

## Verified Hardware Communication vs. Experimental / Unsupported

### Physically verified (TopScan V1.63 hardware, macOS RFCOMM)
- Native Rust Bluetooth RFCOMM channel 1 connection, readiness, and callback delivery.
- Adapter identification and firmware version response (`TopVciV2.1 Aug 27 2026 V1.63`).
- Passive standard CAN monitoring configuration (`0x30000900` connect flags) and active ISO15765 diagnostic communication (`0x00000900` connect flags) verified in prior physical sessions.
- Read-only Mode 01 PID 00 discovery and Mode 09 PID 02 VIN retrieval on verified vehicle profiles.

### Experimental / unresolved
- **USB serial response reception:** Physical USB-only testing confirmed command reception via the adapter's acknowledgement beep, but **no USB application response bytes** have been recovered. USB response delivery remains unresolved.
- **Linux CH343 validation scripts:** Provided source-only under [`tools/linux-usb-validation/`](tools/linux-usb-validation/README.md) without bundled WCH driver source or compiled kernel modules.
- **CAN-FD & manufacturer-specific protocols:** Simulated/offline configuration tests exist; physical CAN-FD and manufacturer-specific support are not claimed.

### Explicitly unsupported
- Stop-filter, IOCTL, and periodic-message wire operations return `NotSupported`.
- ECU programming, flashing, coding, DTC clearing, actuator control, and security access are intentionally not implemented.
- Concurrent physical channels are not advertised.

## Platform Support

| Platform | Compilation | Transport Status |
|---|---|---|
| macOS | Supported | Native in-process IOBluetooth RFCOMM (channel 1) verified on hardware |
| Linux | Supported | Explicit unsupported RFCOMM backend type; USB serial/CH343 validation scripts are source-only |
| Windows | Supported | Explicit unsupported RFCOMM backend type |
| iOS | Not implemented | ExternalAccessory requires MFi protocol declaration; RFCOMM cannot be assumed |
| Android | Not implemented | No Android transport backend included |

*Compilation on a platform in CI does not imply physically verified hardware support.*

## Rust Workspace Architecture

```text
rust/
  crates/
    topscan-protocol/      # Wire framing, CRC32C, operation payloads, message/filter records
    topscan-transport/     # Transport trait, simulator, macOS RFCOMM, USB serial scaffolding
    topscan-j2534/         # Ownership-aware J2534-style lifecycle
    topscan-diagnostics/   # Read-only OBD-II requests, PID/VIN decoding, ISO-TP reassembly
    topscan-ffi/           # C ABI bindings (topscan_ffi.h)
    topscan-cli/           # CLI binary
topscan/                   # Python reference implementation
tools/                     # Offline tests, vector scripts, Linux USB validation scripts
include/ & native/         # J2534 C header and reference test harness
```

## Build & Installation

Requires a stable Rust toolchain (with `rustfmt` and `clippy`) and Python 3 for reference tests.

```bash
cd rust
cargo build --workspace --release
cargo doc --workspace --no-deps
```

## CLI Usage Examples

Inspect backend capabilities and run an offline simulator lifecycle:

```bash
cd rust
cargo run -p topscan-cli -- --help
```

## Testing

All workspace tests run offline without physical hardware, private captures, or environment variables:

```bash
# Rust checks & tests
cd rust
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# Python reference tests (from repository root)
cd ..
python3 -m unittest discover -s tools -p 'test_*.py'
```

## Documentation

- [`RELEASE_STATUS.md`](RELEASE_STATUS.md) — Current release and USB evidence boundary.
- [`rust/README.md`](rust/README.md) — Detailed Rust workspace and audit notes.
- [`CAN-FD-COMPATIBILITY.md`](CAN-FD-COMPATIBILITY.md) — CAN-FD compatibility notes.
- [`CONTRIBUTING.md`](CONTRIBUTING.md) — Contribution guidelines.
- [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md) — Third-party dependency notices.
- [`tools/linux-usb-validation/README.md`](tools/linux-usb-validation/README.md) — Source-only Linux CH343 USB validation scripts.

## License

Copyright (C) 2026 TopScan project contributors.

This project is licensed under **AGPL-3.0-only**. See [`LICENSE`](LICENSE) and [`COPYRIGHT`](COPYRIGHT) for details.
