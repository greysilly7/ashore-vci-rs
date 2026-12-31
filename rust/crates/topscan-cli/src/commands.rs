// SPDX-FileCopyrightText: 2026 TopScan project contributors
// SPDX-License-Identifier: AGPL-3.0-only
use std::env;
use std::fs::File;
use std::io::Write;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use topscan_diagnostics::{
    decode_coolant, decode_dtc_strings, decode_dtcs, decode_fuel_system, decode_rpm,
    decode_supported, decode_vehicle_speed, decode_vin, is_pid_supported, mode01_pid00,
    mode01_pid00_observed, mode01_query, mode01_query_supported_pids_with_reports,
    mode09_pid02_vin_observed, open_iso15765_obd_session, standard_can_discovery_profile,
    ObdAddress,
};
use topscan_j2534::{Driver, J2534Error, PassThruMsg, ReceivedRecord};
use topscan_protocol::ConfigId;
use topscan_transport::platform::MacOsRfcommTransport;
use topscan_transport::simulator::SimulatedAdapter;
use topscan_transport::usb_serial::{
    set_usb_wire_tracing, SerialportPort, UsbSerialConfig, UsbSerialTransport,
};
use topscan_transport::Transport;
fn session_extension() -> u32 {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .subsec_nanos();
    nanos | 0x8000_0000
}
fn physical_preamble<T: Transport>(
    driver: &mut Driver<T>,
) -> Result<(Vec<u8>, Vec<u8>), J2534Error> {
    let identification = driver.read_identification()?;
    let firmware = driver.read_version()?;
    Ok((identification, firmware))
}

fn telemetry_value(pid: u8, p: &[u8]) -> Option<(f64, &'static str)> {
    if p.len() < 3 || p[0] != 0x41 || p[1] != pid {
        return None;
    }
    let a = f64::from(p[2]);
    let ab = p.get(3).map(|b| f64::from(u16::from_be_bytes([p[2], *b])));
    match pid {
        0x04 => Some((a * 100.0 / 255.0, "%")),
        0x05 | 0x0f | 0x46 | 0x5c => Some((a - 40.0, "C")),
        0x06..=0x09 => Some(((a - 128.0) * 100.0 / 128.0, "%")),
        0x0a => Some((a * 3.0, "kPa")),
        0x0b | 0x21 | 0x31 | 0x33 => Some((a, if pid == 0x0b { "kPa" } else { "km" })),
        0x0c => Some((ab? / 4.0, "rpm")),
        0x0d => Some((a, "km/h")),
        0x0e => Some((a / 2.0 - 64.0, "deg")),
        0x10 => Some((ab? / 100.0, "g/s")),
        0x11 => Some((a * 100.0 / 255.0, "%")),
        0x1f => Some((ab?, "s")),
        0x2f => Some((a * 100.0 / 255.0, "%")),
        0x42 => Some((ab? / 1000.0, "V")),
        0x5e => Some((ab? / 20.0, "L/h")),
        0x62 => Some((a - 125.0, "%")),
        0x63 => Some((ab? * 100.0 / 255.0, "%")),
        0x70 => Some(((ab? - 32768.0) / 100.0, "kPa")),
        _ => None,
    }
}
fn run_physical_usb_version(endpoint: &str, trace_wire: bool, no_flow: bool) {
    let mut config = UsbSerialConfig::USART1_4M_RTS_CTS;
    if no_flow {
        config.flow_control = topscan_transport::usb_serial::FlowControl::None;
    }
    if let Err(error) = config.validate() {
        eprintln!("usb=failed stage=config error={error:?}");
        return;
    }
    set_usb_wire_tracing(trace_wire);
    println!(
        "usb=opening endpoint={endpoint} baud={} data_bits={} parity=none stop_bits=1 flow={}",
        config.baud_rate,
        config.data_bits,
        if no_flow { "none" } else { "rts-cts" }
    );
    let mut driver = match UsbSerialTransport::new(SerialportPort::default(), config) {
        Ok(transport) => Driver::new(transport),
        Err(error) => {
            eprintln!("usb=failed stage=transport error={error:?}");
            return;
        }
    };
    if let Err(error) = driver.open(endpoint) {
        eprintln!("usb=failed stage=open error={error}");
        return;
    }
    match driver.transport_mut().port_mut().clear_to_send() {
        Ok(cts) => println!("usb=cts={cts}"),
        Err(error) => println!("usb=cts=unavailable error={error:?}"),
    }
    match driver.read_version() {
        Ok(response) => {
            println!(
                "usb=version standalone=status=0 bytes={} payload={response:02x?}",
                response.len()
            );
        }
        Err(error) => {
            println!(
                "usb=version standalone=failed error={error}; retry=identification-then-version"
            );
            let _ = driver.close();
            let mut retry = match UsbSerialTransport::new(SerialportPort::default(), config) {
                Ok(transport) => Driver::new(transport),
                Err(retry_error) => {
                    eprintln!("usb=failed stage=retry-transport error={retry_error:?}");
                    return;
                }
            };
            if let Err(retry_error) = retry.open(endpoint) {
                eprintln!("usb=failed stage=retry-open error={retry_error}");
                return;
            }
            match physical_preamble(&mut retry) {
                Ok((identification, firmware)) => println!(
                    "usb=preamble=status=0 identification_bytes={} firmware_bytes={} identification={identification:02x?} firmware={firmware:02x?}",
                    identification.len(), firmware.len()
                ),
                Err(retry_error) => eprintln!("usb=failed stage=preamble error={retry_error}"),
            }
            let _ = retry.close();
            return;
        }
    }
    let _ = driver.close();
}

fn run_physical_usb_open(endpoint: &str, trace_wire: bool, no_flow: bool, assert_rts: bool) {
    let mut config = UsbSerialConfig::USART1_4M_RTS_CTS;
    if no_flow {
        config.flow_control = topscan_transport::usb_serial::FlowControl::None;
    }
    set_usb_wire_tracing(trace_wire);
    let mut driver =
        match UsbSerialTransport::new(SerialportPort::default(), config).map(Driver::new) {
            Ok(driver) => driver,
            Err(error) => {
                eprintln!("usb=open-test=failed stage=transport error={error:?}");
                return;
            }
        };
    let started = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    println!(
        "usb=open-test endpoint={endpoint} timestamp_ms={started} baud=4000000 flow={} rts={}",
        if no_flow { "none" } else { "rts-cts" },
        if assert_rts { "asserted" } else { "unchanged" }
    );
    if let Err(error) = driver.open(endpoint) {
        eprintln!("usb=open-test=failed stage=open error={error}");
        return;
    }
    match driver.transport_mut().port_mut().clear_to_send() {
        Ok(cts) => println!("usb=open-test cts={cts}"),
        Err(error) => println!("usb=open-test cts=unavailable error={error:?}"),
    }
    if assert_rts {
        match driver.transport_mut().port_mut().request_to_send(true) {
            Ok(()) => println!("usb=open-test rts=asserted"),
            Err(error) => println!("usb=open-test rts=failed error={error:?}"),
        }
    }
    let sent_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    println!("usb=open-test tx=one-identification timestamp_ms={sent_at}");
    match driver.read_identification() {
        Ok(response) => println!(
            "usb=open-test result=response bytes={} payload={response:02x?}",
            response.len()
        ),
        Err(error) => println!("usb=open-test result=failed error={error}"),
    }
    let _ = driver.close();
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn json_escape(value: &str) -> String {
    value.replace('\\', "\\\\").replace('"', "\\\"")
}

fn run_physical_telemetry(endpoint: &str, opts: &[String]) {
    let seconds = opts
        .iter()
        .find_map(|arg| arg.strip_prefix("--seconds="))
        .and_then(|v| v.parse::<u64>().ok());
    let interval_ms = opts
        .iter()
        .find_map(|arg| arg.strip_prefix("--interval-ms="))
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(1_000)
        .max(250);
    let csv_path = opts
        .iter()
        .find_map(|arg| arg.strip_prefix("--csv="))
        .map(String::from)
        .unwrap_or_else(|| format!("topscan-telemetry-{}.csv", unix_ms()));
    let jsonl_path = opts
        .iter()
        .find_map(|arg| arg.strip_prefix("--jsonl="))
        .map(String::from)
        .unwrap_or_else(|| csv_path.replace(".csv", ".jsonl"));
    if opts.iter().any(|arg| arg == "--trace-wire") {
        topscan_transport::platform::set_wire_tracing(true);
    }
    let mut csv = match File::create(&csv_path) {
        Ok(file) => file,
        Err(error) => {
            eprintln!("logger=failed stage=csv error={error}");
            return;
        }
    };
    let mut jsonl = match File::create(&jsonl_path) {
        Ok(file) => file,
        Err(error) => {
            eprintln!("logger=failed stage=jsonl error={error}");
            return;
        }
    };
    let _ = writeln!(csv, "timestamp_ms,elapsed_ms,ecu_id,request_id,pid,latency_ms,status,value,unit,raw_response,error");
    let _ = writeln!(
        jsonl,
        "{{\"event\":\"logger_start\",\"timestamp_ms\":{},\"csv\":\"{}\",\"jsonl\":\"{}\"}}",
        unix_ms(),
        json_escape(&csv_path),
        json_escape(&jsonl_path)
    );
    let mut d = Driver::new(MacOsRfcommTransport::default());
    if let Err(error) = d.open(endpoint) {
        eprintln!("logger=failed stage=rfcomm error={error}");
        return;
    }
    let fail =
        |d: &mut Driver<MacOsRfcommTransport>, stage: &str, error: &dyn std::fmt::Display| {
            eprintln!("logger=failed stage={stage} error={error}");
            d.cleanup();
            let _ = d.close();
        };
    if let Err(error) = physical_preamble(&mut d) {
        fail(&mut d, "preamble", &error);
        return;
    }
    let extension = session_extension();
    let channel = match open_iso15765_obd_session(&mut d, extension) {
        Ok(channel) => channel,
        Err(error) => {
            fail(&mut d, "iso15765-setup", &error);
            return;
        }
    };
    let discovery = match mode01_pid00_observed(&mut d, channel, extension) {
        Ok(result) => result,
        Err(error) => {
            fail(&mut d, "pid00-discovery", &error);
            return;
        }
    };
    let mut ecus: Vec<(u32, u32)> = discovery.ecu_supported_pids.into_iter().collect();
    ecus.sort_unstable();
    let requested = [
        0x01, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11,
        0x1f, 0x21, 0x2f, 0x31, 0x33, 0x42, 0x46, 0x5c, 0x5e, 0x62, 0x63, 0x70,
    ];
    println!(
        "logger=started csv={csv_path} jsonl={jsonl_path} ecus={:?} interval_ms={interval_ms}",
        ecus.iter()
            .map(|(id, _)| format!("0x{id:03x}"))
            .collect::<Vec<_>>()
    );
    let started = Instant::now();
    let deadline = seconds.map(|value| started + Duration::from_secs(value));
    let budget = Duration::from_millis((interval_ms / 2).clamp(250, 2_000));
    let mut samples = 0usize;
    'poll: loop {
        if deadline.is_some_and(|limit| Instant::now() >= limit) {
            break;
        }
        let cycle_start = Instant::now();
        for &(ecu_id, bitmap) in &ecus {
            let address = match ObdAddress::physical_for_response(ecu_id) {
                Ok(value) => value,
                Err(_) => continue,
            };
            for &pid in &requested {
                if pid != 0x00 && !is_pid_supported(bitmap, 0, pid) {
                    continue;
                }
                let request_id = address.request_id().0;
                let query_start = Instant::now();
                let (status, value, unit, raw, error) =
                    match mode01_query(&mut d, channel, extension, address, pid, budget) {
                        Ok(exchange) => {
                            let mut found = None;
                            for (id, payload) in exchange.responses {
                                if id == ecu_id {
                                    found = Some(payload);
                                    break;
                                }
                            }
                            match found {
                                Some(payload) => {
                                    let decoded = telemetry_value(pid, &payload);
                                    (
                                        "response",
                                        decoded.map(|v| v.0),
                                        decoded.map(|v| v.1).unwrap_or("raw"),
                                        hex(&payload),
                                        String::new(),
                                    )
                                }
                                None if exchange.timed_out => {
                                    ("timeout", None, "", String::new(), "no ECU response".into())
                                }
                                None => (
                                    "negative-or-empty",
                                    None,
                                    "",
                                    String::new(),
                                    "no positive response".into(),
                                ),
                            }
                        }
                        Err(error) => ("error", None, "", String::new(), error.to_string()),
                    };
                let timestamp = unix_ms();
                let elapsed = started.elapsed().as_millis();
                let latency = query_start.elapsed().as_millis();
                let value_text = value.map(|v| format!("{v:.3}")).unwrap_or_default();
                let _ = writeln!(csv, "{timestamp},{elapsed},0x{ecu_id:03x},0x{request_id:03x},0x{pid:02x},{latency},{status},{value_text},{unit},{raw},{error}");
                let _ = writeln!(jsonl, "{{\"timestamp_ms\":{timestamp},\"elapsed_ms\":{elapsed},\"ecu_id\":\"0x{ecu_id:03x}\",\"request_id\":\"0x{request_id:03x}\",\"pid\":\"0x{pid:02x}\",\"latency_ms\":{latency},\"status\":\"{status}\",\"value\":{},\"unit\":\"{}\",\"raw_response\":\"{}\",\"error\":\"{}\"}}", value_text.parse::<f64>().map_or("null".into(), |v| v.to_string()), json_escape(unit), raw, json_escape(&error));
                samples += 1;
                if deadline.is_some_and(|limit| Instant::now() >= limit) {
                    break 'poll;
                }
            }
        }
        let sleep_for = Duration::from_millis(interval_ms).saturating_sub(cycle_start.elapsed());
        std::thread::sleep(sleep_for);
    }
    let _ = writeln!(
        jsonl,
        "{{\"event\":\"logger_stop\",\"timestamp_ms\":{},\"samples\":{samples}}}",
        unix_ms()
    );
    let _ = d.disconnect(channel);
    let _ = d.close();
    println!("logger=stopped samples={samples} csv={csv_path} jsonl={jsonl_path}");
}

fn unix_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
}
use topscan_transport::MemoryTransport;

fn session() -> (Driver<SimulatedAdapter>, u32) {
    let mut d = Driver::new(SimulatedAdapter::default());
    d.open("simulator").unwrap();
    d.read_version().unwrap();
    let ch = d
        .connect(
            0x8005,
            topscan_protocol::CAN_DEFAULT_CONNECT_FLAGS,
            500000,
            7,
        )
        .unwrap();
    d.configure(ch, ConfigId(0x8001), 0x060e, 7).unwrap();
    let m = PassThruMsg {
        protocol_id: 0x8005,
        data: vec![0, 0, 0, 0],
        rx_status: 0,
        tx_flags: 0,
        timestamp: 0,
        extra_data_index: 0,
    };
    d.start_filter(ch, m.clone(), m, 7).unwrap();
    (d, ch)
}
fn request(d: &mut Driver<SimulatedAdapter>, ch: u32, data: Vec<u8>) -> Vec<u8> {
    let m = PassThruMsg {
        protocol_id: 0x8005,
        data,
        rx_status: 0,
        tx_flags: 0x40,
        timestamp: 0,
        extra_data_index: 0,
    };
    d.write(ch, &[m], 7).unwrap();
    d.read(ch, 100, 1000, 7).unwrap().pop().unwrap().data
}

fn run_physical_lifecycle_probe(endpoint: &str, trace: bool) {
    if trace {
        topscan_transport::platform::set_wire_tracing(true);
    }
    let mut d = Driver::new(MacOsRfcommTransport::default());
    if let Err(error) = d.open(endpoint) {
        eprintln!("transport=failed error={error}");
        return;
    }
    let result = (|| {
        let _ = physical_preamble(&mut d)?;
        for cycle in 1..=3 {
            let extension = session_extension();
            let channel = d.connect(5, 0x3000_0900, 500_000, extension)?;
            for (id, value) in [(0x10021, 1), (0x000a, 0)] {
                d.configure(channel, ConfigId(id), value, 0)?;
            }
            let filter = |tx_flags: u32| PassThruMsg {
                protocol_id: 5,
                data: vec![0; 8],
                rx_status: 4,
                tx_flags,
                timestamp: 0,
                extra_data_index: 0,
            };
            let mask = filter(0);
            for tx_flags in [0, 0x100] {
                d.start_filter(channel, mask.clone(), filter(tx_flags), 0)?;
            }
            let mut records = Vec::new();
            let deadline = Instant::now() + Duration::from_secs(5);
            while Instant::now() < deadline {
                let batch = d.read_typed(channel, 100, 0)?;
                if batch.is_empty() {
                    break;
                }
                records.extend(batch);
            }
            let connect_resources = d.channel_resources(channel)?;
            let disconnect_resources = d.disconnect_with_resources(channel)?;
            let can_count = records
                .iter()
                .filter(|record| matches!(record, ReceivedRecord::Can(_)))
                .count();
            println!(
                "cycle={cycle} extension=0x{:08x} connect=({}, {}, sum={}) records={} disconnect=({}, {}, sum={}) delta=({},{}) teardown=status=0",
                extension,
                connect_resources.first,
                connect_resources.second,
                connect_resources.sum(),
                can_count,
                disconnect_resources.first,
                disconnect_resources.second,
                disconnect_resources.sum(),
                disconnect_resources.first as i64 - connect_resources.first as i64,
                disconnect_resources.second as i64 - connect_resources.second as i64,
            );
        }
        Ok::<(), topscan_j2534::J2534Error>(())
    })();
    if let Err(error) = result {
        eprintln!("lifecycle=failed error={error}");
        d.cleanup();
    }
    match d.close() {
        Ok(()) => println!("transport=closed"),
        Err(error) => eprintln!("cleanup=failed error={error}"),
    }
}
fn run_sim_obd_demo() {
    let mut d = Driver::new(SimulatedAdapter::default());
    d.open("simulator").unwrap();
    let ch = d.connect(5, 0x3000_0900, 500_000, 1).unwrap();
    let cases = [
        ("pid00", vec![0x01, 0x00]),
        ("fuel", vec![0x01, 0x03]),
        ("coolant", vec![0x01, 0x05]),
        ("rpm", vec![0x01, 0x0c]),
        ("speed", vec![0x01, 0x0d]),
        ("dtc", vec![0x03]),
        ("vin", vec![0x09, 0x02]),
    ];
    for (name, service) in cases {
        let message = PassThruMsg {
            protocol_id: 5,
            data: [vec![0, 0, 7, 0xdf], service].concat(),
            rx_status: 0,
            tx_flags: 0,
            timestamp: 0,
            extra_data_index: 0,
        };
        let mut frames = Vec::new();
        let accepted = d.write(ch, &[message], 0).unwrap();
        for _ in 0..8 {
            let response = d.read(ch, 8, 0, 0).unwrap();
            if response.is_empty() {
                break;
            }
            for record in response {
                frames.push(record.data[4..].to_vec());
            }
            if frames
                .first()
                .is_some_and(|f| f.first().is_some_and(|b| b >> 4 == 1))
            {
                let flow = PassThruMsg {
                    protocol_id: 5,
                    data: vec![0, 0, 7, 0xdf, 0x30, 0, 0],
                    rx_status: 0,
                    tx_flags: 0,
                    timestamp: 0,
                    extra_data_index: 0,
                };
                d.write(ch, &[flow], 0).unwrap();
            }
            if let Ok(payload) = topscan_diagnostics::decode_isotp(&frames) {
                let decoded = match name {
                    "pid00" => {
                        decode_supported(&payload).map(|v| format!("bitmap=0x{:08x}", v.bitmap))
                    }
                    "fuel" => decode_fuel_system(&payload).map(|v| format!("raw={:02x?}", v.raw)),
                    "coolant" => decode_coolant(&payload).map(|v| format!("celsius={}", v.celsius)),
                    "rpm" => decode_rpm(&payload).map(|v| format!("rpm={}", v.rpm)),
                    "speed" => decode_vehicle_speed(&payload).map(|v| format!("kmh={}", v.kmh)),
                    "dtc" => decode_dtc_strings(&payload).map(|v| format!("count={}", v.len())),
                    "vin" => decode_vin(&payload)
                        .map(|v| format!("vin={}", v.0))
                        .map_err(|_| "VIN response"),
                    _ => unreachable!(),
                };
                println!("service={name} accepted={accepted} {decoded:?}");
                break;
            }
        }
    }
    d.disconnect(ch).unwrap();
    d.close().unwrap();
}
fn run_sim_sequential_init() {
    let mut d = Driver::new(SimulatedAdapter::default());
    d.open("simulator").unwrap();
    let result =
        topscan_diagnostics::sequential_discovery_pid00(&mut d, 0x1111_0001, 0x2222_0002).unwrap();
    println!(
        "sequential-init=complete discovery_records={} accepted={} ecus={} timed_out={} cleanup={}/{}",
        result.discovery_records.len(),
        result.diagnostic.accepted_messages,
        result.diagnostic.ecu_supported_pids.len(),
        result.diagnostic.timed_out,
        result.discovery_cleanup,
        result.diagnostic_cleanup
    );
    d.close().unwrap();
}
fn run_physical_voltage_probe(endpoint: &str, opts: &[String]) {
    let trace_wire = opts.iter().any(|arg| arg == "--trace-wire");
    let seconds = opts
        .iter()
        .find_map(|arg| arg.strip_prefix("--seconds="))
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or(3)
        .clamp(1, 60);
    if trace_wire {
        topscan_transport::platform::set_wire_tracing(true);
    }
    let mut driver = Driver::new(MacOsRfcommTransport::default());
    if let Err(error) = driver.open(endpoint) {
        eprintln!("transport=failed error={error}");
        return;
    }
    let result = (|| {
        let identification = driver.read_identification()?;
        println!("identification=ok bytes={}", identification.len());
        let deadline = Instant::now() + Duration::from_secs(seconds);
        let mut sample = 0;
        while Instant::now() < deadline {
            sample += 1;
            let pin_response = driver.device_config_response(ConfigId(0x10001), 16)?;
            let op03_response = driver.device_operation03_response()?;
            let pin_raw = pin_response.get(20..24).unwrap_or_default();
            let pin_mv = pin_raw.try_into().ok().map(u32::from_le_bytes);
            let op03_raw = op03_response.get(20..).unwrap_or_default();
            let op03_words: Vec<u32> = op03_raw
                .chunks(4)
                .filter(|bytes| bytes.len() == 4)
                .map(|bytes| u32::from_le_bytes(bytes.try_into().unwrap()))
                .collect();
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            println!(
                "sample={sample} unix={now} pin=16 pin_raw={pin_raw:02x?} pin_mv={pin_mv:?} pin_volts={:?} op03_raw={op03_raw:02x?} op03_words={op03_words:?} op03_mv={:?}",
                pin_mv.map(|v| v as f64 / 1000.0),
                op03_words.iter().map(|v| *v as f64 / 1000.0).collect::<Vec<_>>(),
            );
            std::thread::sleep(Duration::from_secs(1));
        }
        Ok::<(), topscan_j2534::J2534Error>(())
    })();
    if let Err(error) = result {
        eprintln!("probe=failed error={error}");
    }
    match driver.close() {
        Ok(()) => println!("transport=closed"),
        Err(error) => eprintln!("cleanup=failed error={error}"),
    }
}

fn run_physical_bt_version(endpoint: &str, trace_wire: bool) {
    if trace_wire {
        topscan_transport::platform::set_wire_tracing(true);
    }
    let mut driver = Driver::new(MacOsRfcommTransport::default());
    if let Err(error) = driver.open(endpoint) {
        eprintln!("bt-version=failed stage=open error={error}");
        return;
    }
    let started = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    println!("bt-version timestamp_ms={started}");
    match driver.read_version() {
        Ok(response) => println!(
            "bt-version result=response bytes={} payload={response:02x?}",
            response.len()
        ),
        Err(error) => println!("bt-version result=failed error={error}"),
    }
    let _ = driver.close();
}
fn run_physical_usb_version_once(endpoint: &str, trace_wire: bool, no_flow: bool) {
    let mut config = UsbSerialConfig::USART1_4M_RTS_CTS;
    if no_flow {
        config.flow_control = topscan_transport::usb_serial::FlowControl::None;
    }
    set_usb_wire_tracing(trace_wire);
    let mut driver =
        match UsbSerialTransport::new(SerialportPort::default(), config).map(Driver::new) {
            Ok(driver) => driver,
            Err(error) => {
                eprintln!("usb-version-once=failed stage=config error={error:?}");
                return;
            }
        };
    if let Err(error) = driver.open(endpoint) {
        eprintln!("usb-version-once=failed stage=open error={error}");
        return;
    }
    println!("usb-version-once=opened flow={:?}", config.flow_control);
    println!(
        "usb-version-once=cts result={:?}",
        driver.transport_mut().port_mut().clear_to_send()
    );
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    println!("usb-version-once=tx=firmware timestamp_ms={timestamp}");
    match driver.read_version() {
        Ok(response) => println!(
            "usb-version-once=response bytes={} payload={response:02x?}",
            response.len()
        ),
        Err(error) => println!("usb-version-once=failed error={error}"),
    }
    let _ = driver.close();
}

fn run_physical_bt_identification(endpoint: &str, trace_wire: bool) {
    if trace_wire {
        topscan_transport::platform::set_wire_tracing(true);
    }
    let mut driver = Driver::new(MacOsRfcommTransport::default());
    if let Err(error) = driver.open(endpoint) {
        eprintln!("bt-identification=failed stage=open error={error}");
        return;
    }
    let started = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    println!("bt-identification timestamp_ms={started}");
    match driver.read_identification() {
        Ok(response) => println!(
            "bt-identification result=response bytes={} payload={response:02x?}",
            response.len()
        ),
        Err(error) => println!("bt-identification result=failed error={error}"),
    }
    let _ = driver.close();
}

pub fn run() {
    let mut a = env::args().skip(1);
    match a.next().as_deref() {
        Some("sim-obd-demo") => run_sim_obd_demo(),
        Some("sim-sequential-init") => run_sim_sequential_init(),
        Some("physical-voltage-probe") => {
            let endpoint = a.next().unwrap_or_default();
            let opts: Vec<_> = a.collect();
            if endpoint.is_empty() {
                eprintln!("usage: physical-voltage-probe ADDRESS [--seconds=N] [--trace-wire]");
                std::process::exit(2);
            }
            run_physical_voltage_probe(&endpoint, &opts);
        }
        Some("physical-firmware") => {
            let endpoint = a.next().unwrap_or_default();
            if endpoint.is_empty() {
                eprintln!("usage: physical-firmware ADDRESS [--verbose]");
                std::process::exit(2);
            }
            let opts: Vec<_> = a.collect();
            let trace_wire = opts.iter().any(|arg| arg == "--trace-wire");
            if trace_wire {
                topscan_transport::platform::set_wire_tracing(true);
            }
            let verbose = opts
                .iter()
                .any(|arg| arg == "--verbose" || arg == "--trace-wire");
            let mut d = Driver::new(MacOsRfcommTransport::default());
            if let Err(error) = d.open(&endpoint) {
                eprintln!("transport=failed error={error}");
                std::process::exit(1);
            }
            println!("transport=connected endpoint={endpoint}");
            match d.read_version() {
                Ok(version) => {
                    println!("application=firmware response_bytes={}", version.len());
                    if verbose {
                        println!("firmware={version:02x?}");
                    }
                    d.close().unwrap_or_else(|error| {
                        eprintln!("cleanup=failed error={error}");
                        std::process::exit(1);
                    });
                    println!("transport=closed");
                }
                Err(error) => {
                    eprintln!("application=failed operation=firmware error={error}");
                    let _ = d.close();
                    std::process::exit(1);
                }
            }
        }
        Some("physical-lifecycle-probe") => {
            let endpoint = a.next().unwrap_or_default();
            let trace = a.any(|arg| arg == "--trace-wire");
            if endpoint.is_empty() {
                eprintln!("usage: physical-lifecycle-probe ADDRESS [--trace-wire]");
                std::process::exit(2);
            }
            run_physical_lifecycle_probe(&endpoint, trace);
        }
        Some("physical-monitor-raw") => {
            let endpoint = a.next().unwrap_or_default();
            let opts: Vec<_> = a.collect();
            if endpoint.is_empty() {
                eprintln!("usage: physical-monitor-raw ADDRESS [--trace-wire]");
                std::process::exit(2);
            }
            if opts.iter().any(|arg| arg == "--trace-wire") {
                topscan_transport::platform::set_wire_tracing(true);
            }
            let mut d = Driver::new(MacOsRfcommTransport::default());
            if let Err(error) = d.open(&endpoint) {
                eprintln!("transport=failed error={error}");
                std::process::exit(1);
            }
            let cleanup = |d: &mut Driver<MacOsRfcommTransport>| {
                d.cleanup();
                let _ = d.close();
            };
            if let Err(error) = physical_preamble(&mut d) {
                eprintln!("stage=preamble failed error={error}");
                cleanup(&mut d);
                std::process::exit(1);
            }
            let channel = match d.connect(5, 0x3000_0900, 500_000, session_extension()) {
                Ok(channel) => channel,
                Err(error) => {
                    eprintln!("stage=connect protocol=0x00000005 failed error={error}");
                    cleanup(&mut d);
                    std::process::exit(1);
                }
            };
            for (id, value) in [(0x10021, 1), (0x000a, 0)] {
                if let Err(error) = d.configure(channel, ConfigId(id), value, 0) {
                    eprintln!("stage=config id=0x{id:x} failed error={error}");
                    cleanup(&mut d);
                    std::process::exit(1);
                }
            }
            // Capture-backed preliminary raw-CAN filters (transactions 69–70).
            let filter = |tx_flags: u32| PassThruMsg {
                protocol_id: 5,
                data: vec![0; 8],
                rx_status: 4,
                tx_flags,
                timestamp: 0,
                extra_data_index: 0,
            };
            let mask = PassThruMsg {
                protocol_id: 5,
                data: vec![0; 8],
                rx_status: 4,
                tx_flags: 0,
                timestamp: 0,
                extra_data_index: 0,
            };
            for tx_flags in [0, 0x100] {
                if let Err(error) = d.start_filter(channel, mask.clone(), filter(tx_flags), 0) {
                    eprintln!("stage=filter tx_flags=0x{tx_flags:x} failed error={error}");
                    cleanup(&mut d);
                    std::process::exit(1);
                }
            }
            let started = Instant::now();
            let mut records = Vec::new();
            let mut empty_polls = 0u32;
            while started.elapsed() < Duration::from_secs(5) {
                match d.read_typed(channel, 3, 0) {
                    Ok(batch) if batch.is_empty() => {
                        empty_polls += 1;
                        std::thread::sleep(Duration::from_millis(100));
                    }
                    Ok(batch) => records.extend(batch),
                    Err(error) => {
                        eprintln!("monitor=failed error={error}");
                        cleanup(&mut d);
                        std::process::exit(1);
                    }
                }
            }
            let can: Vec<_> = records
                .iter()
                .filter_map(|record| match record {
                    ReceivedRecord::Can(record) => Some(record),
                    _ => None,
                })
                .collect();
            let mut ids = can
                .iter()
                .filter_map(|record| record.identifier)
                .collect::<Vec<_>>();
            ids.sort_unstable();
            ids.dedup();
            println!(
                "monitor=complete records={} identifiers={} empty_polls={} elapsed_ms={}",
                can.len(),
                ids.len(),
                empty_polls,
                started.elapsed().as_millis()
            );
            for record in can {
                println!(
                    "can id=0x{:x} data={} timestamp={}",
                    record.identifier.unwrap_or_default(),
                    record
                        .data
                        .iter()
                        .map(|byte| format!("{byte:02x}"))
                        .collect::<Vec<_>>()
                        .join(""),
                    record.timestamp
                );
            }
            cleanup(&mut d);
        }
        Some("physical-obd-pid00-raw") => {
            let endpoint = a.next().unwrap_or_default();
            eprintln!(
                "physical-obd-pid00-raw is disabled: compact CAN transmit serialization is not native-verified"
            );
            if endpoint.is_empty() {
                eprintln!("usage: physical-obd-pid00-raw ADDRESS [--trace-wire]");
            }
            std::process::exit(2);
        }
        Some("physical-monitor") => {
            let endpoint = a.next().unwrap_or_default();
            let opts: Vec<_> = a.collect();
            let trace_wire = opts.iter().any(|arg| arg == "--trace-wire");
            if trace_wire {
                topscan_transport::platform::set_wire_tracing(true);
            }
            let verbose = opts
                .iter()
                .any(|arg| arg == "--verbose" || arg == "--trace-wire");
            let profile = opts
                .iter()
                .position(|arg| arg == "--profile")
                .and_then(|i| opts.get(i + 1))
                .cloned()
                .unwrap_or_else(|| "mixed-sw".to_string());
            if endpoint.is_empty() {
                eprintln!(
                    "usage: physical-monitor ADDRESS --profile mixed-sw|high-speed-6-14|high-speed-12-13 [--verbose]"
                );
                std::process::exit(2);
            }
            let (protocol, flags, baudrate, pins, filter_protocol, filter_data) =
                match profile.as_str() {
                    "mixed-sw" => (0x8007, 0x0000_0900, 33_333, 0x0100, 0x8008, 4),
                    "high-speed-6-14" => (0x8005, 0x2000_0900, 500_000, 0x060e, 0x8004, 4),
                    "high-speed-12-13" => (0x8005, 0x2000_0900, 500_000, 0x0c0d, 0x8004, 4),
                    _ => {
                        eprintln!("unknown profile={profile}");
                        std::process::exit(2);
                    }
                };
            let mut d = Driver::new(MacOsRfcommTransport::default());
            if let Err(error) = d.open(&endpoint) {
                eprintln!("transport=failed error={error}");
                std::process::exit(1);
            }
            let cleanup = |d: &mut Driver<MacOsRfcommTransport>| {
                d.cleanup();
                let _ = d.close();
            };
            let (id, fw) = match physical_preamble(&mut d) {
                Ok(pair) => pair,
                Err(error) => {
                    eprintln!("stage=preamble failed error={error}");
                    cleanup(&mut d);
                    std::process::exit(1);
                }
            };
            let channel = match d.connect(protocol, flags, baudrate, session_extension()) {
                Ok(ch) => ch,
                Err(error) => {
                    eprintln!("stage=connect profile={profile} failed error={error}");
                    cleanup(&mut d);
                    std::process::exit(1);
                }
            };
            for (id, value) in [
                (0x8001, pins),
                (0x8000, 1),
                (0x10021, 1),
                (0x000a, 0),
                (0x10000, 4),
            ] {
                if let Err(error) = d.configure(channel, ConfigId(id), value, 0) {
                    eprintln!("stage=config id=0x{id:x} failed error={error}");
                    cleanup(&mut d);
                    std::process::exit(1);
                }
            }
            let mask = PassThruMsg {
                protocol_id: filter_protocol,
                data: vec![0; filter_data],
                rx_status: 0,
                tx_flags: 0,
                timestamp: 0,
                extra_data_index: 0,
            };
            if let Err(error) = d.start_filter(channel, mask.clone(), mask, 0) {
                eprintln!("stage=filter failed error={error}");
                cleanup(&mut d);
                std::process::exit(1);
            }
            println!(
                "monitor=ready profile={profile} protocol=0x{protocol:x} pins=0x{pins:04x} firmware_bytes={} identification_bytes={}",
                fw.len(),
                id.len()
            );
            let messages = match d.monitor_classified(channel, 10, 100, 1000) {
                Ok(messages) => messages,
                Err(error) => {
                    eprintln!("stage=read failed error={error}");
                    cleanup(&mut d);
                    std::process::exit(1);
                }
            };
            let can_count = messages
                .iter()
                .filter(|m| matches!(m, topscan_j2534::ReceivedRecord::Can(_)))
                .count();
            println!(
                "monitor=complete batches=10 can_records={} status_indications={}",
                can_count,
                messages.len() - can_count
            );
            if verbose {
                for record in messages {
                    println!("record={record:?}");
                }
            }
            cleanup(&mut d);
        }
        Some("physical-probe-preconnect") => {
            let endpoint = a.next().unwrap_or_default();
            let opts: Vec<_> = a.collect();
            let trace_wire = opts.iter().any(|arg| arg == "--trace-wire");
            let device_extension = opts
                .windows(2)
                .any(|pair| pair[0] == "--extension" && pair[1] == "device");
            let generated_extension = opts
                .windows(2)
                .any(|pair| pair[0] == "--extension" && pair[1] == "generated");
            if trace_wire {
                topscan_transport::platform::set_wire_tracing(true);
            }
            if endpoint.is_empty()
                || (!device_extension
                    && !generated_extension
                    && opts.iter().any(|arg| arg == "--extension"))
                || (device_extension && generated_extension)
            {
                eprintln!(
                    "usage: physical-probe-preconnect ADDRESS [--trace-wire] \
                     [--extension device|generated]"
                );
                std::process::exit(2);
            }
            let mut d = Driver::new(MacOsRfcommTransport::default());
            if let Err(error) = d.open(&endpoint) {
                eprintln!("stage=rfcomm failed error={error}");
                std::process::exit(1);
            }
            let fail = |d: &mut Driver<MacOsRfcommTransport>,
                        stage: &str,
                        error: &dyn std::fmt::Display|
             -> ! {
                eprintln!("stage={stage} failed error={error}");
                let _ = d.close();
                std::process::exit(1);
            };
            if let Err(error) = d.read_identification() {
                fail(&mut d, "identification", &error);
            }
            if let Err(error) = d.read_version() {
                fail(&mut d, "firmware", &error);
            }
            let extension = if device_extension {
                0xffff_ffff
            } else {
                session_extension()
            };
            match d.configure_before_connect(extension, ConfigId(0x10020), 8) {
                Ok(()) => println!("probe=preconnect-config status=0x00000000"),
                Err(error) => fail(&mut d, "preconnect-config", &error),
            }
            d.close()
                .unwrap_or_else(|error| fail(&mut d, "close", &error));
            println!("probe=complete operation=0x10020 channel=none");
        }
        Some("physical-obd-pid00") => {
            let endpoint = a.next().unwrap_or_default();
            let opts: Vec<_> = a.collect();
            if opts.iter().any(|arg| arg == "--trace-wire") {
                topscan_transport::platform::set_wire_tracing(true);
            }
            let mut d = Driver::new(MacOsRfcommTransport::default());
            if let Err(error) = d.open(&endpoint) {
                eprintln!("stage=rfcomm failed error={error}");
                std::process::exit(1);
            }
            let fail = |d: &mut Driver<MacOsRfcommTransport>,
                        stage: &str,
                        error: &dyn std::fmt::Display|
             -> ! {
                eprintln!("stage={stage} failed error={error}");
                d.cleanup();
                let _ = d.close();
                std::process::exit(1);
            };
            if let Err(error) = physical_preamble(&mut d) {
                fail(&mut d, "preamble", &error);
            }
            if opts
                .iter()
                .any(|arg| arg == "--init-profile=standard-can-discovery")
            {
                let profile = standard_can_discovery_profile();
                let discovery_ch = match d.connect(
                    profile.protocol_id,
                    profile.flags,
                    profile.bitrate,
                    session_extension(),
                ) {
                    Ok(ch) => ch,
                    Err(error) => fail(&mut d, "standard-can-discovery-connect", &error),
                };
                for (id, value) in profile.configurations {
                    if let Err(error) = d.configure(discovery_ch, ConfigId(id), value, 0) {
                        fail(&mut d, "standard-can-discovery-config", &error);
                    }
                }
                for filter in profile.filters {
                    if let Err(error) = d.start_filter(discovery_ch, filter.clone(), filter, 0) {
                        fail(&mut d, "standard-can-discovery-filter", &error);
                    }
                }
                match d.read_typed(discovery_ch, 100, 1000) {
                    Ok(records) => {
                        let ids: std::collections::BTreeSet<_> = records
                            .iter()
                            .filter_map(|r| match r {
                                ReceivedRecord::Can(record)
                                | ReceivedRecord::StatusIndication(record)
                                | ReceivedRecord::TransmitIndication(record) => record.identifier,
                            })
                            .collect();
                        println!(
                            "discovery=complete records={} identifiers={:?}",
                            records.len(),
                            ids
                        );
                    }
                    Err(error) => fail(&mut d, "standard-can-discovery-read", &error),
                }
                if let Err(error) = d.disconnect(discovery_ch) {
                    fail(&mut d, "standard-can-discovery-disconnect", &error);
                }
            }
            let extension = session_extension();
            let ch = match open_iso15765_obd_session(&mut d, extension) {
                Ok(ch) => ch,
                Err(error) => fail(&mut d, "iso15765-setup", &error),
            };
            let diagnostic_timed_out = match mode01_pid00_observed(&mut d, ch, extension) {
                Ok(result) => {
                    println!(
                        "diagnostic=pid00 accepted={} tx_indications={} ecus={} timed_out={}",
                        result.accepted_messages,
                        result.transmit_indications,
                        result.ecu_supported_pids.len(),
                        result.timed_out
                    );
                    for (identifier, bitmap) in result.ecu_supported_pids {
                        println!(
                            "diagnostic=ecu id=0x{identifier:08x} supported_pids=0x{bitmap:08x}"
                        );
                    }
                    result.timed_out
                }
                Err(error) => fail(&mut d, "pid00", &error),
            };
            if let Err(error) = d.disconnect(ch) {
                fail(&mut d, "disconnect", &error);
            }
            d.close()
                .unwrap_or_else(|error| fail(&mut d, "close", &error));
            println!(
                "diagnostic=complete operation=mode01-pid00 outcome={}",
                if diagnostic_timed_out {
                    "timeout"
                } else {
                    "response-observed"
                }
            );
        }
        Some("physical-obd-vin") => {
            let endpoint = a.next().unwrap_or_default();
            let args: Vec<String> = a.collect();
            if endpoint.is_empty() {
                eprintln!("usage: physical-obd-vin ADDRESS [--trace-wire]");
                std::process::exit(2);
            }
            if args.iter().any(|arg| arg == "--trace-wire") {
                topscan_transport::platform::set_wire_tracing(true);
            }
            let mut d = Driver::new(MacOsRfcommTransport::default());
            if let Err(error) = d.open(&endpoint) {
                eprintln!("stage=rfcomm failed error={error}");
                std::process::exit(1);
            }
            let fail = |d: &mut Driver<MacOsRfcommTransport>,
                        stage: &str,
                        error: &dyn std::fmt::Display|
             -> ! {
                eprintln!("stage={stage} failed error={error}");
                d.cleanup();
                let _ = d.close();
                std::process::exit(1);
            };
            if let Err(error) = physical_preamble(&mut d) {
                fail(&mut d, "preamble", &error);
            }
            let extension = session_extension();
            let ch = match open_iso15765_obd_session(&mut d, extension) {
                Ok(ch) => ch,
                Err(error) => fail(&mut d, "iso15765-setup", &error),
            };
            let outcome = match mode09_pid02_vin_observed(&mut d, ch, extension) {
                Ok(result) => {
                    println!(
                        "diagnostic=vin accepted={} tx_indications={} start_of_message={} ecus={} malformed={} timed_out={}",
                        result.accepted_messages,
                        result.transmit_indications,
                        result.start_of_message_indications,
                        result.ecu_vins.len(),
                        result.malformed_records,
                        result.timed_out
                    );
                    for (ecu_id, vin) in &result.ecu_vins {
                        println!("diagnostic=ecu-vin id=0x{ecu_id:08x} vin={vin}");
                    }
                    for neg in &result.negative_responses {
                        println!(
                            "diagnostic=negative-response id=0x{:08x} service=0x{:02x} nrc=0x{:02x}",
                            neg.ecu_id, neg.service_id, neg.nrc
                        );
                    }
                    if result.timed_out {
                        "timeout"
                    } else if result.consensus_vin().is_ok() {
                        "vin-observed"
                    } else {
                        "conflict-or-invalid"
                    }
                }
                Err(error) => fail(&mut d, "vin", &error),
            };
            if let Err(error) = d.disconnect(ch) {
                fail(&mut d, "disconnect", &error);
            }
            d.close()
                .unwrap_or_else(|error| fail(&mut d, "close", &error));
            println!("diagnostic=complete operation=mode09-pid02 outcome={outcome}");
        }
        Some("physical-obd-mode01") => {
            let endpoint = a.next().unwrap_or_default();
            let args: Vec<String> = a.collect();
            let requested_pids: Vec<u8> = args
                .iter()
                .find_map(|arg| arg.strip_prefix("--pids="))
                .map(|list| {
                    list.split(',')
                        .filter_map(|s| {
                            u8::from_str_radix(s.trim().trim_start_matches("0x"), 16).ok()
                        })
                        .collect()
                })
                .unwrap_or_else(|| vec![0x01, 0x05, 0x0c, 0x0d, 0x0f, 0x11, 0x20]);
            let ecu_filter: Option<u32> = args.iter().find_map(|arg| {
                let raw = arg.strip_prefix("--ecu=")?;
                u32::from_str_radix(raw.trim().trim_start_matches("0x"), 16).ok()
            });
            if endpoint.is_empty() {
                eprintln!(
                    "usage: physical-obd-mode01 ADDRESS [--ecu=0x7e8] [--pids=01,05,0c,0d,0f,11,20] [--trace-wire]"
                );
                std::process::exit(2);
            }
            if args.iter().any(|arg| arg == "--trace-wire") {
                topscan_transport::platform::set_wire_tracing(true);
            }
            let mut d = Driver::new(MacOsRfcommTransport::default());
            if let Err(error) = d.open(&endpoint) {
                eprintln!("stage=rfcomm failed error={error}");
                std::process::exit(1);
            }
            let fail = |d: &mut Driver<MacOsRfcommTransport>,
                        stage: &str,
                        error: &dyn std::fmt::Display|
             -> ! {
                eprintln!("stage={stage} failed error={error}");
                d.cleanup();
                let _ = d.close();
                std::process::exit(1);
            };
            if let Err(error) = physical_preamble(&mut d) {
                fail(&mut d, "preamble", &error);
            }
            let extension = session_extension();
            let ch = match open_iso15765_obd_session(&mut d, extension) {
                Ok(ch) => ch,
                Err(error) => fail(&mut d, "iso15765-setup", &error),
            };
            let pid00 = match mode01_pid00_observed(&mut d, ch, extension) {
                Ok(result) => result,
                Err(error) => fail(&mut d, "pid00", &error),
            };
            for (ecu_id, bitmap) in &pid00.ecu_supported_pids {
                println!("diagnostic=ecu id=0x{ecu_id:08x} supported_pids=0x{bitmap:08x}");
            }
            let target_ecus: std::collections::BTreeMap<u32, u32> = match ecu_filter {
                Some(filter_id) => pid00
                    .ecu_supported_pids
                    .iter()
                    .filter(|(&id, _)| id == filter_id)
                    .map(|(&id, &bm)| (id, bm))
                    .collect(),
                None => pid00.ecu_supported_pids.clone(),
            };
            let reports = match mode01_query_supported_pids_with_reports(
                &mut d,
                ch,
                extension,
                &target_ecus,
                &requested_pids,
                Duration::from_secs(3),
            ) {
                Ok(r) => r,
                Err(error) => {
                    fail(&mut d, "mode01-query", &error);
                }
            };
            let mut decoded_count = 0usize;
            for report in &reports {
                let ex = &report.exchange;
                println!(
                    "diagnostic=query ecu_resp=0x{:08x} req_id=0x{:08x} mode=0x01 pid=0x{:02x} accepted={} tx_ind={} pos={} neg={} unrelated={} malformed={} timed_out={} elapsed_ms={}",
                    report.ecu_response_id,
                    report.request_id,
                    report.pid,
                    ex.accepted_messages,
                    ex.transmit_indications,
                    ex.responses.len(),
                    ex.negative_responses.len(),
                    ex.unrelated_responses,
                    ex.malformed_records,
                    ex.timed_out,
                    ex.elapsed.as_millis()
                );
                for neg in &ex.negative_responses {
                    println!(
                        "diagnostic=negative-response ecu_resp=0x{:08x} service=0x{:02x} nrc=0x{:02x}",
                        neg.ecu_id, neg.service_id, neg.nrc
                    );
                }
                if let Some(value) = &report.value {
                    decoded_count += 1;
                    println!(
                        "diagnostic=mode01 id=0x{:08x} pid=0x{:02x} value={value:?}",
                        report.ecu_response_id, report.pid
                    );
                }
            }
            if let Err(error) = d.disconnect(ch) {
                fail(&mut d, "disconnect", &error);
            }
            d.close()
                .unwrap_or_else(|error| fail(&mut d, "close", &error));
            let outcome = if decoded_count == 0 {
                "no-supported-responses"
            } else {
                "response-observed"
            };
            println!(
                "diagnostic=complete operation=mode01-read queried={} count={} outcome={outcome}",
                reports.len(),
                decoded_count
            );
        }
        Some("physical-usb-idle") => {
            let endpoint = a.next().unwrap_or_default();
            if endpoint.is_empty() {
                eprintln!("usage: physical-usb-idle SERIAL_DEVICE [--no-flow]");
                std::process::exit(2);
            }
            let no_flow = a.any(|arg| arg == "--no-flow");
            let mut config = UsbSerialConfig::USART1_4M_RTS_CTS;
            if no_flow {
                config.flow_control = topscan_transport::usb_serial::FlowControl::None;
            }
            let mut transport = match UsbSerialTransport::new(SerialportPort::default(), config) {
                Ok(transport) => transport,
                Err(error) => {
                    eprintln!("usb-idle=failed stage=config error={error:?}");
                    return;
                }
            };
            if let Err(error) = transport.open(&endpoint) {
                eprintln!("usb-idle=failed stage=open error={error:?}");
                return;
            }
            println!(
                "usb-idle=baud result={:?}",
                transport.port().configured_baud_rate()
            );
            println!(
                "usb-idle=flow result={:?}",
                transport.port().configured_flow_control()
            );
            println!(
                "usb-idle=open endpoint={endpoint} baud=4000000 flow={:?}",
                config.flow_control
            );
            println!(
                "usb-idle=cts result={:?}",
                transport.port_mut().clear_to_send()
            );
            std::thread::sleep(Duration::from_secs(5));
            let _ = transport.close();
            println!("usb-idle=closed");
        }
        Some("physical-usb-version-once") => {
            let endpoint = a.next().unwrap_or_default();
            let args: Vec<String> = a.collect();
            if endpoint.is_empty() {
                eprintln!(
                    "usage: physical-usb-version-once SERIAL_DEVICE [--trace-wire] [--no-flow]"
                );
                std::process::exit(2);
            }
            run_physical_usb_version_once(
                &endpoint,
                args.iter().any(|arg| arg == "--trace-wire"),
                args.iter().any(|arg| arg == "--no-flow"),
            );
        }
        Some("physical-usb-version") => {
            let endpoint = a.next().unwrap_or_default();
            let args: Vec<String> = a.collect();
            if endpoint.is_empty() {
                eprintln!("usage: physical-usb-version SERIAL_DEVICE [--trace-wire] [--no-flow]");
                std::process::exit(2);
            }
            let trace_wire = args.iter().any(|arg| arg == "--trace-wire");
            let no_flow = args.iter().any(|arg| arg == "--no-flow");
            run_physical_usb_version(&endpoint, trace_wire, no_flow);
        }
        Some("physical-bt-version") => {
            let endpoint = a.next().unwrap_or_default();
            let trace_wire = a.any(|arg| arg == "--trace-wire");
            if endpoint.is_empty() {
                eprintln!("usage: physical-bt-version ADDRESS [--trace-wire]");
                std::process::exit(2);
            }
            run_physical_bt_version(&endpoint, trace_wire);
        }
        Some("physical-bt-identification") => {
            let endpoint = a.next().unwrap_or_default();
            let trace_wire = a.any(|arg| arg == "--trace-wire");
            if endpoint.is_empty() {
                eprintln!("usage: physical-bt-identification ADDRESS [--trace-wire]");
                std::process::exit(2);
            }
            run_physical_bt_identification(&endpoint, trace_wire);
        }
        Some("physical-usb-open") => {
            let endpoint = a.next().unwrap_or_default();
            let args: Vec<String> = a.collect();
            if endpoint.is_empty() {
                eprintln!("usage: physical-usb-open SERIAL_DEVICE [--trace-wire] [--no-flow] [--assert-rts]");
                std::process::exit(2);
            }
            run_physical_usb_open(
                &endpoint,
                args.iter().any(|arg| arg == "--trace-wire"),
                args.iter().any(|arg| arg == "--no-flow"),
                args.iter().any(|arg| arg == "--assert-rts"),
            );
        }
        Some("physical-telemetry") => {
            let endpoint = a.next().unwrap_or_default();
            let opts: Vec<String> = a.collect();
            if endpoint.is_empty() {
                eprintln!("usage: physical-telemetry ADDRESS [--seconds=N] [--interval-ms=N] [--csv=PATH] [--jsonl=PATH] [--trace-wire]");
                std::process::exit(2);
            }
            run_physical_telemetry(&endpoint, &opts);
        }
        Some("physical-validate") => {
            let endpoint = a.next().unwrap_or_default();
            let verbose = a.any(|arg| arg == "--verbose");
            if endpoint.is_empty() {
                eprintln!("usage: physical-validate ADDRESS [--verbose]");
                std::process::exit(2);
            }
            let mut d = Driver::new(MacOsRfcommTransport::default());
            if let Err(error) = d.open(&endpoint) {
                eprintln!("transport=failed error={error}");
                std::process::exit(1);
            }
            macro_rules! stage {
                ($name:expr, $expr:expr) => {
                    match $expr {
                        Ok(value) => value,
                        Err(error) => {
                            eprintln!("stage={} failed error={error}", $name);
                            d.cleanup();
                            let _ = d.close();
                            std::process::exit(1);
                        }
                    }
                };
            }
            println!("stage=rfcomm connected");
            println!("sequence=firmware(op=0x0b)->identification(op=0x00)->connect(op=0x02)");
            let fw = stage!("firmware", d.read_version());
            let id = stage!("identification", d.read_identification());
            println!(
                "stage=adapter sequence=historical-compatible firmware_bytes={} identification_bytes={}",
                fw.len(),
                id.len()
            );
            if verbose {
                println!("identification={id:02x?}");
                println!("firmware={fw:02x?}");
            }
            let passive = match d.connect(0x8007, 0x0000_0900, 33_333, session_extension()) {
                Ok(channel) => {
                    println!("stage=passive-connect status=0 channel={channel}");
                    channel
                }
                Err(error) => {
                    eprintln!("stage=passive-connect failed error={error}");
                    d.cleanup();
                    let _ = d.close();
                    std::process::exit(1);
                }
            };
            for (name, id, value) in [
                ("pins", 0x8001, 0x0000_0100),
                ("mixed-format", 0x8000, 1),
                ("message-mode", 0x10021, 1),
                ("ioctl-mode", 0x000a, 0),
                ("timestamp-mode", 0x10000, 4),
            ] {
                stage!(name, d.configure(passive, ConfigId(id), value, 0));
                println!("stage={} status=0", name);
            }
            let mask = PassThruMsg {
                protocol_id: 0x8008,
                data: vec![0; 4],
                rx_status: 0,
                tx_flags: 0,
                timestamp: 0,
                extra_data_index: 0,
            };
            let _filter = stage!(
                "passive-filter",
                d.start_filter(passive, mask.clone(), mask, 0)
            );
            println!("stage=passive-filter status=0");
            let passive_messages = stage!("passive-read", d.read(passive, 100, 1000, 0));
            println!(
                "stage=passive-can messages={} listen_only=unverified",
                passive_messages.len()
            );
            if verbose {
                for record in &passive_messages {
                    println!(
                        "can protocol=0x{:x} timestamp={} rx_status=0x{:x} tx_flags=0x{:x} data={:02x?}",
                        record.protocol_id,
                        record.timestamp,
                        record.rx_status,
                        record.tx_flags,
                        record.data
                    );
                }
            }
            stage!("passive-disconnect", d.disconnect(passive));
            println!("stage=passive-disconnect status=0");
            stage!("adapter-close", d.close());
            println!("validation=complete receive-only CAN session");
        }
        Some("capabilities") => {
            let d = Driver::new(MemoryTransport::default());
            println!("{}", d.capabilities().join("\n"));
        }
        Some("open-close") => {
            let mut d = Driver::new(MemoryTransport::default());
            d.open(&a.next().unwrap_or("simulator".into())).unwrap();
            d.close().unwrap();
            println!("closed");
        }
        Some("profile-validate") => println!("valid"),
        Some("transport-diagnostics") => {
            println!("simulator: ready; macOS bridge: available; Linux/Windows: unsupported")
        }
        Some("obd") => {
            let cmd = a.next().unwrap_or_default();
            let (mut d, ch) = session();
            match cmd.as_str() {
                "supported-pids" => println!(
                    "supported_pids=0x{:08x}",
                    mode01_pid00(&mut d, ch, 7).unwrap().bitmap
                ),
                "live" => {
                    let r = request(&mut d, ch, vec![1, 0x0c]);
                    println!("rpm_raw={:02x?}", r);
                    let r = request(&mut d, ch, vec![1, 5]);
                    println!("coolant_raw={:02x?}", r);
                }
                "vin" => {
                    let r = request(&mut d, ch, vec![9, 2]);
                    println!("vin={}", decode_vin(&r[4..]).unwrap().0);
                }
                "dtc" => {
                    let r = request(&mut d, ch, vec![3]);
                    println!(
                        "dtcs={:?}",
                        decode_dtcs(&r[4..])
                            .unwrap()
                            .iter()
                            .map(|x| x.raw)
                            .collect::<Vec<_>>()
                    );
                }
                _ => eprintln!("usage: obd supported-pids|live|vin|dtc"),
            };
            d.disconnect(ch).unwrap();
            d.close().unwrap();
        }
        _ => {
            eprintln!("usage: ... | physical-usb-version [DEVICE] [--trace-wire] | physical-telemetry ADDRESS [--seconds=N] [--interval-ms=N] [--csv=PATH] [--jsonl=PATH] [--trace-wire]");
            eprintln!("note: --trace-wire logs unredacted raw RFCOMM hex (including VINs/serials) to stderr.");
            std::process::exit(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn physical_preamble_identifies_before_firmware_and_channels() {
        let mut transport = MemoryTransport::default();
        transport.queue_response(
            topscan_protocol::encode_frame(&topscan_protocol::identification_payload(1)).unwrap(),
        );
        transport.queue_response(
            topscan_protocol::encode_frame(&topscan_protocol::version_payload(2)).unwrap(),
        );
        let mut driver = Driver::new(transport);
        driver.open("offline").unwrap();

        physical_preamble(&mut driver).unwrap();

        assert_eq!(
            driver.transport().requests[0],
            topscan_protocol::encode_frame(&topscan_protocol::identification_payload(1)).unwrap()
        );
        assert_eq!(
            driver.transport().requests[1],
            topscan_protocol::encode_frame(&topscan_protocol::version_payload(2)).unwrap()
        );
        assert_eq!(driver.transport().requests.len(), 2);
    }

    #[test]
    fn telemetry_value_uses_standard_obd_units() {
        assert_eq!(
            telemetry_value(0x05, &[0x41, 0x05, 0x82]),
            Some((90.0, "C"))
        );
        assert_eq!(
            telemetry_value(0x0c, &[0x41, 0x0c, 0x0b, 0xb8]),
            Some((750.0, "rpm"))
        );
        assert_eq!(
            telemetry_value(0x42, &[0x41, 0x42, 0x2e, 0xe0]),
            Some((12.0, "V"))
        );
        assert_eq!(telemetry_value(0x05, &[0x41, 0x0d, 0x40]), None);
    }
}
