// SPDX-FileCopyrightText: 2026 TopScan project contributors
// SPDX-License-Identifier: AGPL-3.0-only
//! Evidence-backed USB serial (`USART1` / CH343-compatible) transport layer.
//!
//! N32G455 V1.63 firmware (`0x08032470..0x0803251c`) configures `USART1`
//! (`TransportB`, selected when `hw_rev >= 0x14`) at:
//! - 4,000,000 bps (`0x003d0900`), 8 data bits, no parity, 1 stop bit (8N1)
//! - Hardware RTS/CTS flow control (`0x300`) on `PA11`/`PA12`
//! - Circular 1,024-byte `DMA1_CH5` RX buffer + `USART1 IDLE` framing
//! - `DMA1_CH4` TX
//!
//! Both `TransportA` (native USB `a8a8:2534`), `TransportB` (`USART1`), and
//! `BtManager` (`USART2`, 115,200 bps) carry the identical TOPDON `0xaaaa5555`
//! + CRC32C framed protocol into `VciDispatch_HandlePacket` (`0x08054090`).
//!
//! This module implements the protocol framing, configuration, validation,
//! physical serialport-rs access, and offline simulation transport.

use crate::{Transport, TransportError};
use std::collections::VecDeque;
use std::time::Duration;
use topscan_protocol::{
    parse_frame, Error, Frame, FrameStream, USART1_DMA_RX_BUFFER_BYTES, USART1_HOST_BAUD_RATE,
    USART2_BT_BAUD_RATE,
};

static TRACE_USB_WIRE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub fn set_usb_wire_tracing(enabled: bool) {
    TRACE_USB_WIRE.store(enabled, std::sync::atomic::Ordering::Relaxed);
}

/// Physical cross-platform serialport-rs backend for CH343/CDC serial devices.
#[derive(Default)]
pub struct SerialportPort {
    port: Option<Box<dyn serialport::SerialPort>>,
}

impl SerialPort for SerialportPort {
    fn open(&mut self, endpoint: &str, config: UsbSerialConfig) -> Result<(), TransportError> {
        config.validate()?;
        let port = serialport::new(endpoint, config.baud_rate)
            .data_bits(serialport::DataBits::Eight)
            .parity(serialport::Parity::None)
            .stop_bits(serialport::StopBits::One)
            .flow_control(match config.flow_control {
                FlowControl::None => serialport::FlowControl::None,
                FlowControl::RtsCts => serialport::FlowControl::Hardware,
            })
            .timeout(Duration::from_millis(250))
            .open()
            .map_err(|error| TransportError::Io(format!("serial open {endpoint}: {error}")))?;
        self.port = Some(port);
        Ok(())
    }

    fn write_all(&mut self, bytes: &[u8]) -> Result<(), TransportError> {
        use std::io::Write;
        if TRACE_USB_WIRE.load(std::sync::atomic::Ordering::Relaxed) {
            eprintln!("usb-tx={bytes:02x?}");
        }
        self.port
            .as_mut()
            .ok_or(TransportError::Closed)?
            .write_all(bytes)
            .map_err(|error| TransportError::Io(format!("serial write: {error}")))
    }

    fn read_chunk(&mut self, buf: &mut [u8], timeout: Duration) -> Result<usize, TransportError> {
        use std::io::Read;
        let port = self.port.as_mut().ok_or(TransportError::Closed)?;
        port.set_timeout(timeout)
            .map_err(|error| TransportError::Io(format!("serial timeout: {error}")))?;
        match port.read(buf) {
            Ok(size) => {
                if TRACE_USB_WIRE.load(std::sync::atomic::Ordering::Relaxed) && size != 0 {
                    eprintln!("usb-rx={:02x?}", &buf[..size]);
                }
                Ok(size)
            }
            Err(error) if error.kind() == std::io::ErrorKind::TimedOut => Ok(0),
            Err(error) => Err(TransportError::Io(format!("serial read: {error}"))),
        }
    }

    fn flush(&mut self) -> Result<(), TransportError> {
        use std::io::Write;
        self.port
            .as_mut()
            .ok_or(TransportError::Closed)?
            .flush()
            .map_err(|error| TransportError::Io(format!("serial flush: {error}")))
    }

    fn close(&mut self) -> Result<(), TransportError> {
        self.port.take();
        Ok(())
    }
}

impl SerialportPort {
    pub fn clear_to_send(&mut self) -> Result<bool, TransportError> {
        self.port
            .as_mut()
            .ok_or(TransportError::Closed)?
            .read_clear_to_send()
            .map_err(|error| TransportError::Io(format!("serial CTS: {error}")))
    }
    pub fn request_to_send(&mut self, asserted: bool) -> Result<(), TransportError> {
        self.port
            .as_mut()
            .ok_or(TransportError::Closed)?
            .write_request_to_send(asserted)
            .map_err(|error| TransportError::Io(format!("serial RTS: {error}")))
    }
    pub fn configured_baud_rate(&self) -> Result<u32, TransportError> {
        self.port
            .as_ref()
            .ok_or(TransportError::Closed)?
            .baud_rate()
            .map_err(|error| TransportError::Io(format!("serial baud rate: {error}")))
    }

    pub fn configured_flow_control(&self) -> Result<serialport::FlowControl, TransportError> {
        self.port
            .as_ref()
            .ok_or(TransportError::Closed)?
            .flow_control()
            .map_err(|error| TransportError::Io(format!("serial flow control: {error}")))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Parity {
    None,
    Even,
    Odd,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopBits {
    One,
    Two,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlowControl {
    None,
    RtsCts,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UsbSerialConfig {
    pub baud_rate: u32,
    pub data_bits: u8,
    pub parity: Parity,
    pub stop_bits: StopBits,
    pub flow_control: FlowControl,
    pub dma_rx_chunk_bytes: usize,
    pub max_frame_bytes: usize,
}

impl UsbSerialConfig {
    /// Verified `TransportB` (`USART1`) settings from N32G455 V1.63 (`0x08032470`).
    pub const USART1_4M_RTS_CTS: Self = Self {
        baud_rate: USART1_HOST_BAUD_RATE,
        data_bits: 8,
        parity: Parity::None,
        stop_bits: StopBits::One,
        flow_control: FlowControl::RtsCts,
        dma_rx_chunk_bytes: USART1_DMA_RX_BUFFER_BYTES,
        max_frame_bytes: 0x10000,
    };

    /// Verified `BtManager` (`USART2`) baseline settings from N32G455 V1.63 (`0x0802eb08`).
    pub const BLUETOOTH_UART_115200: Self = Self {
        baud_rate: USART2_BT_BAUD_RATE,
        data_bits: 8,
        parity: Parity::None,
        stop_bits: StopBits::One,
        flow_control: FlowControl::None,
        dma_rx_chunk_bytes: USART1_DMA_RX_BUFFER_BYTES,
        max_frame_bytes: 0x10000,
    };

    /// Validates that serial parameters match a supported framed configuration.
    pub fn validate(&self) -> Result<(), TransportError> {
        if self.baud_rate == 0 {
            return Err(TransportError::Io("baud rate must be non-zero".into()));
        }
        if self.data_bits != 8 || self.parity != Parity::None || self.stop_bits != StopBits::One {
            return Err(TransportError::Io(
                "TOPDON framed serial transport requires 8N1".into(),
            ));
        }
        if self.dma_rx_chunk_bytes == 0 {
            return Err(TransportError::Io("chunk size must be non-zero".into()));
        }
        if self.max_frame_bytes < 20 {
            return Err(TransportError::Io("max_frame_bytes must be >= 20".into()));
        }
        Ok(())
    }
}

impl Default for UsbSerialConfig {
    fn default() -> Self {
        Self::USART1_4M_RTS_CTS
    }
}

/// Abstract byte-stream serial port backend (physical CDC-ACM/CH343 or offline sim).
pub trait SerialPort {
    fn open(&mut self, endpoint: &str, config: UsbSerialConfig) -> Result<(), TransportError>;
    fn write_all(&mut self, bytes: &[u8]) -> Result<(), TransportError>;
    fn read_chunk(&mut self, buf: &mut [u8], timeout: Duration) -> Result<usize, TransportError>;
    fn flush(&mut self) -> Result<(), TransportError>;
    fn close(&mut self) -> Result<(), TransportError>;
}

/// Framed TopScan transport over a `SerialPort` (CH343 / `USART1` compatible).
pub struct UsbSerialTransport<P: SerialPort> {
    port: P,
    config: UsbSerialConfig,
    opened: bool,
    stream: FrameStream,
    pending_frames: VecDeque<Frame>,
}

impl<P: SerialPort> UsbSerialTransport<P> {
    pub fn new(port: P, config: UsbSerialConfig) -> Result<Self, TransportError> {
        config.validate()?;
        Ok(Self {
            port,
            config,
            opened: false,
            stream: FrameStream::new(config.max_frame_bytes),
            pending_frames: VecDeque::new(),
        })
    }

    pub fn config(&self) -> UsbSerialConfig {
        self.config
    }

    pub fn port(&self) -> &P {
        &self.port
    }

    pub fn port_mut(&mut self) -> &mut P {
        &mut self.port
    }

    /// Reads until one valid framed response is reassembled from `FrameStream`.
    pub fn read_frame(&mut self, timeout: Duration) -> Result<Frame, TransportError> {
        if !self.opened {
            return Err(TransportError::Closed);
        }
        if let Some(frame) = self.pending_frames.pop_front() {
            return Ok(frame);
        }
        let mut buf = vec![0u8; self.config.dma_rx_chunk_bytes];
        loop {
            let n = self.port.read_chunk(&mut buf, timeout)?;
            if n == 0 {
                return Err(TransportError::Timeout);
            }
            let frames = self.stream.feed(&buf[..n])?;
            self.pending_frames.extend(frames);
            if let Some(frame) = self.pending_frames.pop_front() {
                return Ok(frame);
            }
        }
    }
}

impl<P: SerialPort> Transport for UsbSerialTransport<P> {
    fn open(&mut self, endpoint: &str) -> Result<(), TransportError> {
        self.config.validate()?;
        self.port.open(endpoint, self.config)?;
        self.stream = FrameStream::new(self.config.max_frame_bytes);
        self.pending_frames.clear();
        self.opened = true;
        Ok(())
    }

    fn exchange(&mut self, request: &[u8], timeout: Duration) -> Result<Frame, TransportError> {
        if !self.opened {
            return Err(TransportError::Closed);
        }
        // Validate outgoing frame before sending over the serial wire.
        let req_frame = parse_frame(request, None)?;
        if request.len() > self.config.max_frame_bytes {
            return Err(TransportError::Protocol(Error::FrameTooLarge));
        }
        self.port.write_all(request)?;
        self.port.flush()?;
        let resp = self.read_frame(timeout)?;
        if resp.token != req_frame.token {
            return Err(TransportError::Protocol(Error::Correlation {
                expected: req_frame.token,
                actual: resp.token,
            }));
        }
        Ok(resp)
    }

    fn close(&mut self) -> Result<(), TransportError> {
        self.opened = false;
        self.pending_frames.clear();
        self.stream = FrameStream::new(self.config.max_frame_bytes);
        self.port.close()
    }
}

/// Offline simulated serial port supporting arbitrary chunk fragmentation.
#[derive(Debug, Default)]
pub struct SimulatedSerialPort {
    pub opened: bool,
    pub endpoint: Option<String>,
    pub applied_config: Option<UsbSerialConfig>,
    pub tx_bytes: Vec<u8>,
    pub rx_queue: VecDeque<u8>,
    pub max_read_chunk: Option<usize>,
}

impl SimulatedSerialPort {
    pub fn queue_rx_bytes(&mut self, bytes: &[u8]) {
        self.rx_queue.extend(bytes.iter().copied());
    }

    pub fn with_max_read_chunk(mut self, max_chunk: usize) -> Self {
        self.max_read_chunk = Some(max_chunk.max(1));
        self
    }
}

impl SerialPort for SimulatedSerialPort {
    fn open(&mut self, endpoint: &str, config: UsbSerialConfig) -> Result<(), TransportError> {
        self.opened = true;
        self.endpoint = Some(endpoint.to_string());
        self.applied_config = Some(config);
        Ok(())
    }

    fn write_all(&mut self, bytes: &[u8]) -> Result<(), TransportError> {
        if !self.opened {
            return Err(TransportError::Closed);
        }
        self.tx_bytes.extend_from_slice(bytes);
        Ok(())
    }

    fn read_chunk(&mut self, buf: &mut [u8], _timeout: Duration) -> Result<usize, TransportError> {
        if !self.opened {
            return Err(TransportError::Closed);
        }
        let cap = self
            .max_read_chunk
            .map_or(buf.len(), |limit| limit.min(buf.len()));
        let n = cap.min(self.rx_queue.len());
        for slot in &mut buf[..n] {
            *slot = self.rx_queue.pop_front().unwrap();
        }
        Ok(n)
    }

    fn flush(&mut self) -> Result<(), TransportError> {
        Ok(())
    }

    fn close(&mut self) -> Result<(), TransportError> {
        self.opened = false;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use topscan_protocol::encode_frame;

    fn version_req(token: u32) -> Vec<u8> {
        let mut p = Vec::with_capacity(20);
        p.extend_from_slice(&20u32.to_le_bytes());
        p.extend_from_slice(&token.to_le_bytes());
        p.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
        p.extend_from_slice(&0u32.to_le_bytes());
        p.extend_from_slice(&0x0bu32.to_le_bytes());
        encode_frame(&p).unwrap()
    }

    #[test]
    fn default_config_matches_n32g455_usart1() {
        let cfg = UsbSerialConfig::default();
        assert_eq!(cfg.baud_rate, 4_000_000);
        assert_eq!(cfg.data_bits, 8);
        assert_eq!(cfg.parity, Parity::None);
        assert_eq!(cfg.stop_bits, StopBits::One);
        assert_eq!(cfg.flow_control, FlowControl::RtsCts);
        assert_eq!(cfg.dma_rx_chunk_bytes, 1024);
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn rejects_invalid_serial_framing() {
        let cfg = UsbSerialConfig {
            data_bits: 7,
            ..UsbSerialConfig::default()
        };
        assert!(UsbSerialTransport::new(SimulatedSerialPort::default(), cfg).is_err());

        let cfg2 = UsbSerialConfig {
            baud_rate: 0,
            ..UsbSerialConfig::default()
        };
        assert!(UsbSerialTransport::new(SimulatedSerialPort::default(), cfg2).is_err());
    }

    #[test]
    fn fragmented_serial_exchange_round_trips() {
        let req = version_req(2);
        let resp = encode_frame(&[
            0x14, 0, 0, 0, 2, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0, 0, 0, 0, 0,
        ])
        .unwrap();
        let mut sim = SimulatedSerialPort::default().with_max_read_chunk(7);
        sim.queue_rx_bytes(&resp);
        let mut transport =
            UsbSerialTransport::new(sim, UsbSerialConfig::USART1_4M_RTS_CTS).unwrap();
        transport.open("/dev/tty.usbmodem-sim").unwrap();
        assert_eq!(
            transport.port().applied_config,
            Some(UsbSerialConfig::USART1_4M_RTS_CTS)
        );
        let frame = transport.exchange(&req, Duration::from_secs(1)).unwrap();
        assert_eq!(transport.port().tx_bytes, req);
        assert_eq!(frame.token, 2);
        assert_eq!(frame.payload.len(), 20);
        transport.close().unwrap();
    }

    #[test]
    fn timeout_when_no_bytes_received_and_closed_guard() {
        let req = version_req(1);
        let mut transport =
            UsbSerialTransport::new(SimulatedSerialPort::default(), UsbSerialConfig::default())
                .unwrap();
        assert!(matches!(
            transport.exchange(&req, Duration::from_millis(50)),
            Err(TransportError::Closed)
        ));
        transport.open("sim://ch343").unwrap();
        assert!(matches!(
            transport.exchange(&req, Duration::from_millis(50)),
            Err(TransportError::Timeout)
        ));
    }

    #[test]
    fn rejects_corrupted_crc_over_serial() {
        let req = version_req(3);
        let mut bad_resp = encode_frame(&[
            0x14, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ])
        .unwrap();
        let last = bad_resp.len() - 1;
        bad_resp[last] ^= 0xff;
        let mut sim = SimulatedSerialPort::default();
        sim.queue_rx_bytes(&bad_resp);
        let mut transport =
            UsbSerialTransport::new(sim, UsbSerialConfig::USART1_4M_RTS_CTS).unwrap();
        transport.open("sim://ch343").unwrap();
        assert!(matches!(
            transport.exchange(&req, Duration::from_millis(50)),
            Err(TransportError::Protocol(_))
        ));
    }
}
