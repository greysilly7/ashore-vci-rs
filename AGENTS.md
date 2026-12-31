# TopScan-first engineering rules

TopDON TopScan stock firmware is the primary target. Maximize its reliable protocol coverage before considering generic adapter portability.

Priorities: TOPDON wire protocol, J2534 semantics, classical CAN, CAN-FD, ISO15765/ISO-TP, single-wire and manufacturer networks, hardware filtering, supported concurrency, capability discovery, batching, and cross-platform TopScan transports.

Use standards and other CAN implementations as references/tests only. Do not implement SocketCAN, ELM327, unrelated adapters, or hypothetical portability layers ahead of verified TopScan behavior.

Keep protocol, transport, J2534, simulation and diagnostics modular, but avoid abstractions without current TopScan value. Preserve unknown wire values and return explicit unsupported errors. Never claim physical capability from simulation or captures alone. Never commit sensitive captures, APKs, firmware or logs.
