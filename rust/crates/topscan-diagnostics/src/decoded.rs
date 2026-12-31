// SPDX-FileCopyrightText: 2026 TopScan project contributors
// SPDX-License-Identifier: AGPL-3.0-only
#[derive(Debug, Clone, PartialEq)]
pub struct SupportedPidResult {
    pub bitmap: u32,
    pub supported: Vec<u8>,
    pub raw: Vec<u8>,
}
#[derive(Debug, Clone, PartialEq)]
pub struct EngineRpm {
    pub rpm: f32,
    pub raw: Vec<u8>,
}
#[derive(Debug, Clone, PartialEq)]
pub struct CoolantTemperature {
    pub celsius: i16,
    pub raw: Vec<u8>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StandardDtc {
    pub code: String,
    pub raw: u16,
}
pub fn decode_supported(p: &[u8]) -> Result<SupportedPidResult, &'static str> {
    decode_supported_range(p, 0x00)
}
/// Decode any Mode 01 supported-PID bitmap response (`0x00`, `0x20`, `0x40`, ...).
pub fn decode_supported_range(p: &[u8], base_pid: u8) -> Result<SupportedPidResult, &'static str> {
    if p.len() != 6 || p[0] != 0x41 || p[1] != base_pid {
        return Err("supported PID response");
    }
    let bitmap = u32::from_be_bytes(p[2..6].try_into().unwrap());
    let supported = (0..32u8)
        .filter(|i| bitmap & (1u32 << (31 - i)) != 0)
        .filter_map(|i| base_pid.checked_add(i + 1))
        .collect();
    Ok(SupportedPidResult {
        bitmap,
        supported,
        raw: p.to_vec(),
    })
}
/// Returns whether `pid` is marked supported inside a Mode 01 bitmap covering
/// `base_pid + 1 ..= base_pid + 32`.
pub fn is_pid_supported(bitmap: u32, base_pid: u8, pid: u8) -> bool {
    match pid.checked_sub(base_pid) {
        Some(delta) if (1..=32).contains(&delta) => (bitmap & (1u32 << (32 - delta))) != 0,
        _ => false,
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MonitorStatus {
    pub mil_on: bool,
    pub dtc_count: u8,
    pub raw: [u8; 4],
}
pub fn decode_monitor_status(p: &[u8]) -> Result<MonitorStatus, &'static str> {
    if p.len() != 6 || p[..2] != [0x41, 0x01] {
        return Err("monitor status response");
    }
    Ok(MonitorStatus {
        mil_on: (p[2] & 0x80) != 0,
        dtc_count: p[2] & 0x7f,
        raw: [p[2], p[3], p[4], p[5]],
    })
}
pub fn decode_rpm(p: &[u8]) -> Result<EngineRpm, &'static str> {
    if p.len() != 4 || p[0] != 0x41 || p[1] != 0x0c {
        return Err("RPM response");
    };
    Ok(EngineRpm {
        rpm: ((u16::from(p[2]) << 8 | u16::from(p[3])) as f32) / 4.0,
        raw: p.to_vec(),
    })
}
pub fn decode_coolant(p: &[u8]) -> Result<CoolantTemperature, &'static str> {
    if p.len() != 3 || p[0] != 0x41 || p[1] != 5 {
        return Err("coolant response");
    };
    Ok(CoolantTemperature {
        celsius: i16::from(p[2]) - 40,
        raw: p.to_vec(),
    })
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntakeAirTemperature {
    pub celsius: i16,
    pub raw: Vec<u8>,
}
pub fn decode_intake_air_temp(p: &[u8]) -> Result<IntakeAirTemperature, &'static str> {
    if p.len() != 3 || p[..2] != [0x41, 0x0f] {
        return Err("intake air temperature response");
    }
    Ok(IntakeAirTemperature {
        celsius: i16::from(p[2]) - 40,
        raw: p.to_vec(),
    })
}
#[derive(Debug, Clone, PartialEq)]
pub struct ThrottlePosition {
    pub percent: f32,
    pub raw: Vec<u8>,
}
pub fn decode_throttle_position(p: &[u8]) -> Result<ThrottlePosition, &'static str> {
    if p.len() != 3 || p[..2] != [0x41, 0x11] {
        return Err("throttle position response");
    }
    Ok(ThrottlePosition {
        percent: (f32::from(p[2]) * 100.0) / 255.0,
        raw: p.to_vec(),
    })
}
/// Decoded value for the prioritized read-only Mode 01 PID set.
#[derive(Debug, Clone, PartialEq)]
pub enum Mode01Value {
    Supported00(SupportedPidResult),
    MonitorStatus(MonitorStatus),
    CoolantTemp(CoolantTemperature),
    EngineRpm(EngineRpm),
    VehicleSpeed(VehicleSpeed),
    IntakeAirTemp(IntakeAirTemperature),
    ThrottlePosition(ThrottlePosition),
    Supported20(SupportedPidResult),
}
/// Decode a Mode 01 response payload (starting at service byte `0x41`) for
/// PIDs `00`, `01`, `05`, `0C`, `0D`, `0F`, `11`, and `20`.
pub fn decode_mode01_pid(pid: u8, payload: &[u8]) -> Result<Mode01Value, &'static str> {
    match pid {
        0x00 => decode_supported_range(payload, 0x00).map(Mode01Value::Supported00),
        0x01 => decode_monitor_status(payload).map(Mode01Value::MonitorStatus),
        0x05 => decode_coolant(payload).map(Mode01Value::CoolantTemp),
        0x0c => decode_rpm(payload).map(Mode01Value::EngineRpm),
        0x0d => decode_vehicle_speed(payload).map(Mode01Value::VehicleSpeed),
        0x0f => decode_intake_air_temp(payload).map(Mode01Value::IntakeAirTemp),
        0x11 => decode_throttle_position(payload).map(Mode01Value::ThrottlePosition),
        0x20 => decode_supported_range(payload, 0x20).map(Mode01Value::Supported20),
        _ => Err("unsupported Mode 01 PID"),
    }
}
/// Validate a single-item Mode 09 PID 02 response payload (`49 02 01 <17 uppercase ISO 3779 VIN chars>`).
pub fn decode_vin_strict(payload: &[u8]) -> Result<String, &'static str> {
    if payload.len() < 3 {
        return Err("VIN payload truncated");
    }
    if payload[0] != 0x49 || payload[1] != 0x02 {
        return Err("unexpected Mode 09 PID 02 response header");
    }
    if payload[2] == 0 {
        return Err("VIN item count is zero");
    }
    if payload[2] > 1 {
        return Err("multi-item VIN response is unsupported by single-VIN decoder");
    }
    if payload.len() != 20 {
        return Err("VIN payload must be 20 bytes (49 02 01 + 17 ASCII)");
    }
    let vin_bytes = &payload[3..20];
    if !vin_bytes
        .iter()
        .all(|b| (b.is_ascii_uppercase() || b.is_ascii_digit()) && !matches!(b, b'I' | b'O' | b'Q'))
    {
        return Err("VIN contains invalid characters");
    }
    String::from_utf8(vin_bytes.to_vec()).map_err(|_| "VIN is not UTF-8")
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FuelSystemStatus {
    pub raw: [u8; 2],
}
pub fn decode_fuel_system(p: &[u8]) -> Result<FuelSystemStatus, &'static str> {
    if p.len() != 4 || p[..2] != [0x41, 3] {
        return Err("fuel system response");
    }
    Ok(FuelSystemStatus { raw: [p[2], p[3]] })
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VehicleSpeed {
    pub kmh: u8,
}
pub fn decode_vehicle_speed(p: &[u8]) -> Result<VehicleSpeed, &'static str> {
    if p.len() != 3 || p[..2] != [0x41, 0x0d] {
        return Err("vehicle speed response");
    }
    Ok(VehicleSpeed { kmh: p[2] })
}
pub fn decode_dtc_strings(p: &[u8]) -> Result<Vec<StandardDtc>, &'static str> {
    crate::services::decode_dtcs(p)
        .map(|xs| {
            xs.into_iter()
                .map(|x| {
                    let n = x.raw;
                    let prefix = ["P", "C", "B", "U"][((n >> 14) & 3) as usize];
                    StandardDtc {
                        code: format!("{}{:04X}", prefix, n & 0x3fff),
                        raw: n,
                    }
                })
                .collect()
        })
        .map_err(|_| "DTC response")
}

/// Read-only SAE J1979 OBD-II DTC service categories. Mode `0x04` (clearing)
/// is intentionally unsupported.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DtcCategory {
    Stored,
    Pending,
    Permanent,
}

impl DtcCategory {
    pub const fn request_service(self) -> u8 {
        match self {
            Self::Stored => 0x03,
            Self::Pending => 0x07,
            Self::Permanent => 0x0a,
        }
    }

    pub const fn response_service(self) -> u8 {
        self.request_service() + 0x40
    }
}

/// Strictly decode an ISO15765 SAE J1979 read-only DTC response
/// (`[0x43|0x47|0x4A, count, hi, lo, ...]`). Standard-reference offline helper;
/// not yet physically verified on TopScan hardware.
pub fn decode_obd_dtcs(category: DtcCategory, p: &[u8]) -> Result<Vec<StandardDtc>, &'static str> {
    if p.len() < 2 || p[0] != category.response_service() {
        return Err("unexpected OBD-II DTC response header");
    }
    let count = p[1] as usize;
    if p.len() != 2 + count * 2 {
        return Err("OBD-II DTC count does not match payload length");
    }
    let mut out = Vec::with_capacity(count);
    for &chunk in p[2..].as_chunks::<2>().0 {
        let raw = u16::from_be_bytes(chunk);
        if raw == 0 {
            continue;
        }
        let prefix = ["P", "C", "B", "U"][((raw >> 14) & 3) as usize];
        out.push(StandardDtc {
            code: format!("{prefix}{:04X}", raw & 0x3fff),
            raw,
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_fuel_and_speed_and_rejects_malformed() {
        assert_eq!(decode_fuel_system(&[0x41, 3, 1, 2]).unwrap().raw, [1, 2]);
        assert_eq!(decode_vehicle_speed(&[0x41, 0x0d, 42]).unwrap().kmh, 42);
        assert!(decode_vehicle_speed(&[0x41, 0x0d]).is_err());
    }

    #[test]
    fn decodes_readonly_obd_dtcs_and_rejects_malformed() {
        assert_eq!(DtcCategory::Stored.request_service(), 0x03);
        assert_eq!(DtcCategory::Pending.request_service(), 0x07);
        assert_eq!(DtcCategory::Permanent.request_service(), 0x0a);

        // Stored empty
        assert!(decode_obd_dtcs(DtcCategory::Stored, &[0x43, 0x00])
            .unwrap()
            .is_empty());

        // Stored P0300 + C0123 + zero pad
        let stored = decode_obd_dtcs(
            DtcCategory::Stored,
            &[0x43, 0x03, 0x03, 0x00, 0x41, 0x23, 0x00, 0x00],
        )
        .unwrap();
        assert_eq!(
            stored.iter().map(|d| d.code.as_str()).collect::<Vec<_>>(),
            vec!["P0300", "C0123"]
        );

        // Pending B0010
        let pending = decode_obd_dtcs(DtcCategory::Pending, &[0x47, 0x01, 0x80, 0x10]).unwrap();
        assert_eq!(pending[0].code, "B0010");

        // Permanent U0100
        let perm = decode_obd_dtcs(DtcCategory::Permanent, &[0x4a, 0x01, 0xc1, 0x00]).unwrap();
        assert_eq!(perm[0].code, "U0100");

        // Reject wrong service byte and count/length mismatch
        assert!(decode_obd_dtcs(DtcCategory::Stored, &[0x47, 0x00]).is_err());
        assert!(decode_obd_dtcs(DtcCategory::Stored, &[0x43, 0x02, 0x03, 0x00]).is_err());
        assert!(decode_obd_dtcs(DtcCategory::Stored, &[0x43]).is_err());
    }
}
