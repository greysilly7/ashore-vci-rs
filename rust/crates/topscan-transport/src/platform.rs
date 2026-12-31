// SPDX-FileCopyrightText: 2026 TopScan project contributors
// SPDX-License-Identifier: AGPL-3.0-only
use crate::{Transport, TransportError};
use std::io::{Read, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::time::Duration;
use topscan_protocol::{parse_frame, Frame};

#[derive(Debug)]
pub struct MacOsBridgeTransport {
    command: String,
    child: Option<Child>,
    stdin: Option<ChildStdin>,
    stdout: Option<ChildStdout>,
}
impl MacOsBridgeTransport {
    pub fn new(command: impl Into<String>) -> Self {
        Self {
            command: command.into(),
            child: None,
            stdin: None,
            stdout: None,
        }
    }
    fn exact(reader: &mut ChildStdout, len: usize) -> Result<Vec<u8>, TransportError> {
        let mut out = vec![0; len];
        reader
            .read_exact(&mut out)
            .map_err(|e| TransportError::Io(e.to_string()))?;
        Ok(out)
    }
}
impl Transport for MacOsBridgeTransport {
    fn open(&mut self, endpoint: &str) -> Result<(), TransportError> {
        let mut child = Command::new(&self.command)
            .arg(endpoint)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| TransportError::Io(e.to_string()))?;
        let mut stdout = child
            .stdout
            .take()
            .ok_or_else(|| TransportError::Io("bridge stdout unavailable".into()))?;
        let ready = Self::exact(&mut stdout, 4)?;
        if ready != [0, 0, 0, 0] {
            let _ = child.kill();
            return Err(TransportError::Io("RFCOMM bridge rejected open".into()));
        }
        self.stdin = child.stdin.take();
        self.stdout = Some(stdout);
        self.child = Some(child);
        Ok(())
    }
    fn exchange(&mut self, request: &[u8], timeout: Duration) -> Result<Frame, TransportError> {
        let _ = timeout;
        let stdin = self.stdin.as_mut().ok_or(TransportError::Closed)?;
        let stdout = self.stdout.as_mut().ok_or(TransportError::Closed)?;
        let req_len = u32::try_from(request.len())
            .map_err(|_| TransportError::Io("bridge request exceeds u32::MAX".into()))?;
        stdin
            .write_all(&req_len.to_le_bytes())
            .map_err(|e| TransportError::Io(e.to_string()))?;
        stdin
            .write_all(request)
            .map_err(|e| TransportError::Io(e.to_string()))?;
        stdin
            .flush()
            .map_err(|e| TransportError::Io(e.to_string()))?;
        let len = u32::from_le_bytes(Self::exact(stdout, 4)?.try_into().unwrap()) as usize;
        if !(20..=16 * 1024 * 1024).contains(&len) {
            return Err(TransportError::Io("invalid bridge frame length".into()));
        }
        Ok(parse_frame(&Self::exact(stdout, len)?, None)?)
    }
    fn close(&mut self) -> Result<(), TransportError> {
        self.stdin.take();
        self.stdout.take();
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        Ok(())
    }
}
impl Drop for MacOsBridgeTransport {
    fn drop(&mut self) {
        let _ = self.close();
    }
}

#[cfg(target_os = "macos")]
#[path = "native_macos.rs"]
mod native_macos;
#[cfg(target_os = "macos")]
pub use native_macos::{set_wire_tracing, MacOsRfcommTransport};

#[cfg(not(target_os = "macos"))]
pub fn set_wire_tracing(_enabled: bool) {}

#[cfg(not(target_os = "macos"))]
#[derive(Debug, Default)]
pub struct MacOsRfcommTransport;
#[derive(Debug, Default)]
pub struct LinuxRfcommTransport;
#[derive(Debug, Default)]
pub struct WindowsRfcommTransport;
#[cfg(not(target_os = "macos"))]
impl Transport for MacOsRfcommTransport {
    fn open(&mut self, _: &str) -> Result<(), TransportError> {
        Err(TransportError::Io("macOS transport requires macOS".into()))
    }
    fn exchange(&mut self, _: &[u8], _: Duration) -> Result<Frame, TransportError> {
        Err(TransportError::Closed)
    }
    fn close(&mut self) -> Result<(), TransportError> {
        Ok(())
    }
}
impl Transport for LinuxRfcommTransport {
    fn open(&mut self, _: &str) -> Result<(), TransportError> {
        Err(TransportError::Io(
            "Linux RFCOMM backend is not compiled".into(),
        ))
    }
    fn exchange(&mut self, _: &[u8], _: Duration) -> Result<Frame, TransportError> {
        Err(TransportError::Closed)
    }
    fn close(&mut self) -> Result<(), TransportError> {
        Ok(())
    }
}
impl Transport for WindowsRfcommTransport {
    fn open(&mut self, _: &str) -> Result<(), TransportError> {
        Err(TransportError::Io(
            "Windows RFCOMM backend is not compiled".into(),
        ))
    }
    fn exchange(&mut self, _: &[u8], _: Duration) -> Result<Frame, TransportError> {
        Err(TransportError::Closed)
    }
    fn close(&mut self) -> Result<(), TransportError> {
        Ok(())
    }
}
