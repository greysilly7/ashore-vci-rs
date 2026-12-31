// SPDX-FileCopyrightText: 2026 TopScan project contributors
// SPDX-License-Identifier: AGPL-3.0-only
//! Standard diagnostic services independent of vehicle databases.
pub mod decoded;
pub mod profiles;
mod services;
pub use decoded::{
    decode_coolant, decode_dtc_strings, decode_fuel_system, decode_intake_air_temp,
    decode_mode01_pid, decode_monitor_status, decode_obd_dtcs, decode_rpm, decode_supported,
    decode_supported_range, decode_throttle_position, decode_vehicle_speed, decode_vin_strict,
    is_pid_supported, CoolantTemperature, DtcCategory, EngineRpm, FuelSystemStatus,
    IntakeAirTemperature, Mode01Value, MonitorStatus, StandardDtc, SupportedPidResult,
    ThrottlePosition, VehicleSpeed,
};
pub use profiles::{Profile, ProfileError, ProfileRegistry};
pub use services::{
    build_obd_request, decode_dtcs, decode_isotp, decode_vin, mode01_pid00, mode01_pid00_observed,
    mode01_query, mode01_query_supported_pids, mode01_query_supported_pids_with_reports,
    mode09_pid02_vin_observed, mode09_pid02_vin_observed_until, obd_exchange,
    obd_physical_request_id, open_iso15765_obd_session, pid00_flow_control_filters,
    pid00_preconnect_config, query_readonly_dtcs, sequential_discovery_pid00,
    standard_can_discovery_profile, DiagnosticError, DiagnosticProfile, DtcCode, Mode01PidReport,
    ModuleQueryOutcome, NegativeResponse, ObdAddress, ObdExchangeResult, ObdPhysicalPair,
    ObdRequestId, ObdResponseId, Pid00ExchangeResult, Pid00InitializationProfile,
    SequentialDiagnosticResult, StandardCanDiscoveryProfile, SupportedPids, VinExchangeResult,
    FUNCTIONAL_REQUEST_ID, ISO15765_POST_CONNECT_CONFIGS, ISO15765_PRECONNECT_OPS,
    ISO15765_TX_FLAGS_PAD, MODE_01_CURRENT_DATA, MODE_09_VEHICLE_INFO, OBD_PHYSICAL_REQUEST_BASE,
    OBD_PHYSICAL_RESPONSE_BASE, PID_SUPPORTED_00, PID_SUPPORTED_20, PID_VIN,
    RX_STATUS_START_OF_MESSAGE, RX_STATUS_TX_INDICATION,
};
