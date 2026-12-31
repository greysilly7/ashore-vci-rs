# Third-party notices

Copyright (C) 2026 TopScan project contributors.

The project code is AGPL-3.0-only. Dependencies below are separate works and
retain their own licenses. Their license text and notices are supplied by
Cargo package sources and are not relicensed by this repository.

## Rust dependencies

The locked dependency graph was audited from `rust/Cargo.lock` using Cargo
package metadata. The direct and transitive dependencies currently report:

- `serialport`: MPL-2.0.
- `objc2`, `objc2-foundation`, `objc2-io-bluetooth`, `block2`, and related
  Apple support crates: MIT, Apache-2.0, or Zlib alternatives as reported by
  each package.
- `parking_lot`, `nix`, `libc`, `libudev`, `libudev-sys`, and related system
  crates: MIT or MIT/Apache-2.0 alternatives.
- `thiserror`, `syn`, `quote`, `proc-macro2`, `smallvec`, `windows-*`, and
  related support crates: MIT or Apache-2.0 alternatives.
- `unescaper`: MIT or GPL-3.0-only. This project relies on the MIT option;
  the GPL-3.0-only option is not incorporated as a project licensing choice.

These are compatibility observations, not legal advice. Before distributing
binaries, regenerate the audit from the locked graph and preserve each
upstream notice required by its license. Do not replace third-party notices
with the project AGPL notice.

## Excluded research artifacts

Vendor firmware, APKs, decompilation exports, private packet captures, USB
logs, telemetry, downloaded WCH driver source, and compiled kernel modules are
not part of the public release. The private research repository retains them
under its existing ownership and history.
