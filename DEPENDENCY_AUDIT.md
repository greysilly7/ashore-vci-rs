# Dependency audit

Audit date: 2026-12-30.

The workspace lockfile is committed and the dependency graph is available with `cargo tree`. Cargo package metadata reports all six project crates as `AGPL-3.0-only`. Direct third-party dependencies retain their upstream licenses; see `THIRD_PARTY_NOTICES.md`.

Known direct license obligations include `serialport` (MPL-2.0), `objc2`, `objc2-foundation`, and `objc2-io-bluetooth` (permissive upstream licenses), `parking_lot` (MIT/Apache-2.0), and `unescaper` (MIT/GPL-3.0-only; the MIT option is used). The project does not relicense these dependencies.

`cargo-deny` and `cargo-audit` were not installed on the release host, so an advisory database scan was not available locally. Run both in CI or before publication and record the dated output. No dependency is vendored.
