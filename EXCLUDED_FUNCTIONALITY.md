# Excluded functionality

The public candidate intentionally excludes the following private or unreviewed material:

- Raw packet captures, physical drive logs, VINs, device addresses, and telemetry datasets.
- Firmware images, APKs, decoded firmware, decompilation databases, and vendor source.
- Private reverse-engineering utilities and one-off physical telemetry logger orchestration.
- ECU programming, flashing, coding, DTC clearing, actuator tests, security access, and undocumented writes.
- A claim of USB application response reception; USB command reception is the only physically verified USB boundary.
- A bundled iOS application; the initial app repository is separate and private.

The public SDK retains generic diagnostic decoding and the HTML report generator,
but callers must provide their own consent, safety, logging, and vehicle-profile
policy.
