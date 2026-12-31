## Summary

## Verification

- [ ] `cargo fmt --all -- --check`
- [ ] `cargo clippy --workspace --all-targets -- -D warnings`
- [ ] `cargo test --workspace`
- [ ] Python offline tests, if applicable

## Safety and provenance

- [ ] No private captures, VINs, credentials, firmware, or decompilation artifacts included.
- [ ] No ECU write, programming, coding, clearing, actuator, or security-access behavior added.
- [ ] Third-party and AI-assisted contributions are identified in the change description.
