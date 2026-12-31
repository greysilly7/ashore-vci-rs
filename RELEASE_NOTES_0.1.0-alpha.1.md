# TopScan Rust SDK v0.1.0-alpha.1

Initial public release candidate under AGPL-3.0-only.

## Included

- Rust protocol, transport, J2534-style lifecycle, diagnostics, C FFI, and CLI crates.
- Read-only OBD-II Mode 01/09 and VIN decoding.
- ISO-TP handling and offline simulator fixtures.
- Python reference implementation and differential checks.
- Source-only Linux CH343 validation utilities.
- Sanitized protocol documentation and regression fixtures.

## Safety boundary

This release excludes ECU programming, coding, DTC clearing, actuator tests,
security access, firmware updates, and private research assets. USB command
reception has been physically verified; USB application response reception is
unresolved. Bluetooth read-only diagnostics are physically verified separately.

## Status

Alpha API. Review `RELEASE_STATUS.md`, `DEPENDENCY_AUDIT.md`, and
`EXCLUDED_FUNCTIONALITY.md` before integrating.
