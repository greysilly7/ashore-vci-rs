# Public release status

Copyright (C) 2026 TopScan project contributors.

This sanitized repository contains independently authored SDK source and
reproducible offline tests under AGPL-3.0-only. The private reverse-engineering
repository is preserved separately and is not rewritten by public-release
preparation.

## USB evidence boundary

Physical USB-only testing established that a verified command reaches the
adapter application: the dongle emitted its command acknowledgement beep.
That is command-reception evidence only. No USB application response bytes
were recovered, so USB response reception remains unresolved.

The Linux CH343 validation package is retained at
`tools/linux-usb-validation/`. It is source-only and does not include
downloaded WCH source or compiled kernel modules. It performs reversible,
device-specific binding and does not require global `cdc_acm` blacklisting or
security-setting changes.

## Sanitization boundary

The public tree excludes proprietary firmware, APKs, decompilation databases,
private packet captures, raw physical logs, telemetry, downloaded driver
sources, compiled modules, personal device identifiers, and workstation paths.
The `.gitignore` rules continue to reject these artifact classes.

Physical claims in this document are limited to the USB command-reception
observation above. They do not claim USB response delivery, vehicle safety, or
complete electrical protection.
