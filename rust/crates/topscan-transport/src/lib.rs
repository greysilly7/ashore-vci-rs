// SPDX-FileCopyrightText: 2026 TopScan project contributors
// SPDX-License-Identifier: AGPL-3.0-only
pub mod platform;
pub mod simulator;
pub mod usb_serial;
use std::collections::VecDeque;
use std::ops::Range;
use std::time::Duration;
use topscan_protocol::{parse_frame, Error, Frame, FrameStream};

#[derive(Debug, Clone)]
pub enum TransportError {
    Closed,
    Timeout,
    Io(String),
    Protocol(Error),
}
impl From<Error> for TransportError {
    fn from(e: Error) -> Self {
        Self::Protocol(e)
    }
}

pub trait Transport {
    fn open(&mut self, endpoint: &str) -> Result<(), TransportError>;
    fn exchange(&mut self, request: &[u8], timeout: Duration) -> Result<Frame, TransportError>;
    fn close(&mut self) -> Result<(), TransportError>;
    /// Experimental raw-CAN transmission is simulator-only until native wire
    /// and physical completion semantics are independently approved.
    fn allows_experimental_raw_can_tx(&self) -> bool {
        false
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SimulatedFailure {
    Timeout,
    Closed,
    Malformed,
}
#[derive(Default)]
pub struct MemoryTransport {
    pub opened: bool,
    pub responses: VecDeque<Vec<u8>>,
    pub requests: Vec<Vec<u8>>,
    pub next_failure: Option<SimulatedFailure>,
    pub last_timeout: Option<Duration>,
}
impl MemoryTransport {
    pub fn queue_response(&mut self, response: Vec<u8>) {
        self.responses.push_back(response);
    }
    pub fn fail_next(&mut self, failure: SimulatedFailure) {
        self.next_failure = Some(failure);
    }
}
impl Transport for MemoryTransport {
    fn open(&mut self, _: &str) -> Result<(), TransportError> {
        self.opened = true;
        Ok(())
    }
    fn exchange(&mut self, request: &[u8], timeout: Duration) -> Result<Frame, TransportError> {
        self.last_timeout = Some(timeout);
        if !self.opened {
            return Err(TransportError::Closed);
        }
        self.requests.push(request.to_vec());
        if let Some(failure) = self.next_failure.take() {
            return match failure {
                SimulatedFailure::Timeout => Err(TransportError::Timeout),
                SimulatedFailure::Closed => Err(TransportError::Closed),
                SimulatedFailure::Malformed => Err(TransportError::Protocol(Error::Truncated)),
            };
        }
        let raw = self.responses.pop_front().ok_or(TransportError::Timeout)?;
        Ok(parse_frame(&raw, None)?)
    }
    fn close(&mut self) -> Result<(), TransportError> {
        self.opened = false;
        Ok(())
    }
}

/// Strict offline replay transport for production-driver capture tests.
///
/// `ignored_ranges` contains byte ranges that are proven dynamic (for example,
/// request correlation and session-extension fields). All other bytes must
/// match exactly and responses are returned in capture order.
pub struct ReplayTransport {
    pub opened: bool,
    pub expected: VecDeque<Vec<u8>>,
    pub responses: VecDeque<Vec<u8>>,
    pub ignored_ranges: Vec<Range<usize>>,
    pub requests: Vec<Vec<u8>>,
    pub fragment_size: Option<usize>,
    pub last_mismatch: Option<String>,
    tx_index: usize,
}

impl ReplayTransport {
    pub fn new(
        expected: Vec<Vec<u8>>,
        responses: Vec<Vec<u8>>,
        ignored_ranges: Vec<Range<usize>>,
    ) -> Self {
        assert_eq!(expected.len(), responses.len());
        Self {
            opened: false,
            expected: expected.into(),
            responses: responses.into(),
            ignored_ranges,
            requests: Vec::new(),
            fragment_size: None,
            last_mismatch: None,
            tx_index: 0,
        }
    }

    /// Reassemble every replayed RX frame through `FrameStream` in chunks of
    /// `chunk_size` bytes to exercise arbitrary RFCOMM fragmentation boundaries.
    pub fn with_rx_fragmentation(mut self, chunk_size: usize) -> Self {
        self.fragment_size = Some(chunk_size.max(1));
        self
    }

    fn first_mismatch(&self, actual: &[u8], expected: &[u8]) -> Option<String> {
        let tx = self.tx_index;
        if actual.len() != expected.len() {
            return Some(format!(
                "tx[{tx}] length mismatch: actual={} expected={}",
                actual.len(),
                expected.len()
            ));
        }
        for (offset, (&a, &e)) in actual.iter().zip(expected.iter()).enumerate() {
            if self.ignored_ranges.iter().any(|r| r.contains(&offset)) {
                continue;
            }
            if a != e {
                return Some(format!(
                    "tx[{tx}] byte mismatch at offset 0x{offset:02x}: actual=0x{a:02x} expected=0x{e:02x}"
                ));
            }
        }
        None
    }

    fn decode_response(&self, raw: &[u8]) -> Result<Frame, TransportError> {
        let Some(chunk_size) = self.fragment_size else {
            return Ok(parse_frame(raw, None)?);
        };
        let mut stream = FrameStream::new(0x10000);
        let mut frames = Vec::new();
        for chunk in raw.chunks(chunk_size) {
            frames.extend(stream.feed(chunk)?);
        }
        if frames.len() != 1 || stream.buffered_len() != 0 {
            return Err(TransportError::Protocol(Error::Invalid(
                "fragmented replay did not yield exactly one frame",
            )));
        }
        Ok(frames.remove(0))
    }
}

impl Transport for ReplayTransport {
    fn open(&mut self, _: &str) -> Result<(), TransportError> {
        self.opened = true;
        Ok(())
    }

    fn exchange(&mut self, request: &[u8], _: Duration) -> Result<Frame, TransportError> {
        if !self.opened {
            return Err(TransportError::Closed);
        }
        let expected =
            self.expected
                .pop_front()
                .ok_or(TransportError::Protocol(Error::Invalid(
                    "unexpected replay request",
                )))?;
        self.requests.push(request.to_vec());
        if let Some(diag) = self.first_mismatch(request, &expected) {
            self.last_mismatch = Some(diag);
            return Err(TransportError::Protocol(Error::Invalid(
                "replay request mismatch",
            )));
        }
        self.tx_index += 1;
        let response =
            self.responses
                .pop_front()
                .ok_or(TransportError::Protocol(Error::Invalid(
                    "missing replay response",
                )))?;
        self.decode_response(&response)
    }

    fn close(&mut self) -> Result<(), TransportError> {
        self.opened = false;
        if self.expected.is_empty() && (self.responses.is_empty() || self.last_mismatch.is_some()) {
            Ok(())
        } else {
            Err(TransportError::Protocol(Error::Invalid(
                "replay operations omitted",
            )))
        }
    }
}

pub struct FragmentedReader {
    stream: FrameStream,
}

impl FragmentedReader {
    pub fn new(max_frame: usize) -> Self {
        Self {
            stream: FrameStream::new(max_frame),
        }
    }
    pub fn feed(&mut self, chunk: &[u8]) -> Result<Vec<Frame>, TransportError> {
        Ok(self.stream.feed(chunk)?)
    }
}
#[cfg(test)]
mod tests {
    use super::{ReplayTransport, Transport};
    use std::time::Duration;
    use topscan_protocol::encode_frame;

    #[test]
    fn replay_matches_only_declared_dynamic_bytes() {
        let expected = encode_frame(&[8, 7, 1, 2, 3, 4, 5, 6]).unwrap();
        let response = encode_frame(&[8, 7, 0, 0, 0, 0, 0, 0]).unwrap();
        let dynamic = std::iter::once(8..12).collect();
        let mut replay = ReplayTransport::new(vec![expected.clone()], vec![response], dynamic);
        replay.open("capture").unwrap();
        let mut actual = expected;
        actual[8] ^= 0xff;
        replay.exchange(&actual, Duration::from_secs(1)).unwrap();
        assert_eq!(replay.requests.len(), 1);
        replay.close().unwrap();
    }

    #[test]
    fn replay_rejects_unexpected_request_and_omitted_operations() {
        let expected = encode_frame(&[8, 7, 1, 2, 3, 4, 5, 6]).unwrap();
        let response = encode_frame(&[8, 7, 0, 0, 0, 0, 0, 0]).unwrap();
        let mut replay = ReplayTransport::new(vec![expected.clone()], vec![response], vec![]);
        replay.open("capture").unwrap();
        let mut wrong = expected.clone();
        wrong[16] ^= 1;
        assert!(replay.exchange(&wrong, Duration::from_secs(1)).is_err());
        assert!(replay.close().is_ok());
        let response = encode_frame(&[8, 7, 0, 0, 0, 0, 0, 0]).unwrap();
        let mut omitted = ReplayTransport::new(vec![expected], vec![response], vec![]);
        omitted.open("capture").unwrap();
        assert!(omitted.close().is_err());
    }
}
