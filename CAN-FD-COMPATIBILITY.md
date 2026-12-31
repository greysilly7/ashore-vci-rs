# TopScan CAN-FD compatibility

| Capability | Status | Evidence |
|---|---|---|
| Typed CAN-FD frames | Supported in simulation | Rust unit tests |
| DLC mapping 0..15 | Supported in simulation | `fd_dlc_length` tests |
| ISO-TP over CAN-FD segmentation | Supported in simulation | ISO-TP tests |
| TOPDON CAN-FD protocol ID | Unverified | repository captures/native strings contain no conclusive mapping |
| TOPDON CAN-FD wire record | Unverified | no genuine >8-byte TopScan record used |
| TOPDON CAN-FD physical reception | Unsupported/unverified | no hardware test in this session |
| arbitration/data phase configuration | Unverified | no authoritative TopScan wire evidence |
| bitrate switching | Unverified | no authoritative TopScan wire evidence |

The generic CAN-FD model is standards-oriented and deliberately separate from TOPDON proprietary serialization. No physical TopScan CAN-FD capability is claimed.
