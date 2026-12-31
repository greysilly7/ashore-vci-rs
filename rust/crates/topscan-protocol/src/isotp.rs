// SPDX-FileCopyrightText: 2026 TopScan project contributors
// SPDX-License-Identifier: AGPL-3.0-only
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IsoTpError {
    Empty,
    InvalidType,
    Sequence,
    Incomplete,
    Overflow,
    PayloadTooLong,
    Timeout,
    WaitExceeded,
    InvalidAddressing,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FlowControl {
    pub status: u8,
    pub block_size: u8,
    pub st_min: u8,
}
pub fn segment(
    payload: &[u8],
    can_fd: bool,
    padding: Option<u8>,
) -> Result<Vec<Vec<u8>>, IsoTpError> {
    let ff_cap = if can_fd { 62 } else { 6 };
    let sf_cap = if can_fd { 62 } else { 7 };
    if payload.len() > 4095 {
        return Err(IsoTpError::PayloadTooLong);
    };
    if payload.len() <= sf_cap {
        let mut x = if can_fd && payload.len() > 7 {
            vec![0x00, payload.len() as u8]
        } else {
            vec![payload.len() as u8]
        };
        x.extend_from_slice(payload);
        if let Some(p) = padding {
            x.resize(if can_fd { 64 } else { 8 }, p)
        }
        return Ok(vec![x]);
    }
    let n = payload.len();
    let mut out = Vec::new();
    let mut first = vec![0x10 | ((n >> 8) & 15) as u8, (n & 255) as u8];
    first.extend_from_slice(&payload[..ff_cap.min(n)]);
    if let Some(p) = padding {
        first.resize(if can_fd { 64 } else { 8 }, p)
    }
    out.push(first);
    let mut i = ff_cap.min(n);
    let mut seq = 1;
    while i < n {
        let take = (n - i).min(if can_fd { 63 } else { 7 });
        let mut f = vec![0x20 | (seq & 15)];
        f.extend_from_slice(&payload[i..i + take]);
        if let Some(p) = padding {
            f.resize(if can_fd { 64 } else { 8 }, p)
        }
        out.push(f);
        i += take;
        seq = (seq + 1) & 15
    }
    Ok(out)
}
pub fn parse_flow_control(frame: &[u8]) -> Result<FlowControl, IsoTpError> {
    if frame.len() < 3 || frame[0] >> 4 != 3 {
        return Err(IsoTpError::InvalidType);
    }
    Ok(FlowControl {
        status: frame[0] & 15,
        block_size: frame[1],
        st_min: frame[2],
    })
}
pub fn reassemble(frames: &[&[u8]]) -> Result<Vec<u8>, IsoTpError> {
    let first = *frames.first().ok_or(IsoTpError::Empty)?;
    if first.is_empty() {
        return Err(IsoTpError::Empty);
    }
    match first[0] >> 4 {
        0 => {
            if first[0] == 0 {
                if first.len() < 2 {
                    return Err(IsoTpError::Incomplete);
                }
                let n = first[1] as usize;
                if first.len() < n + 2 {
                    return Err(IsoTpError::Incomplete);
                }
                Ok(first[2..2 + n].to_vec())
            } else {
                let n = (first[0] & 15) as usize;
                if first.len() < n + 1 {
                    return Err(IsoTpError::Incomplete);
                }
                Ok(first[1..=n].to_vec())
            }
        }
        1 => {
            if first.len() < 2 {
                return Err(IsoTpError::Incomplete);
            }
            let n = (((first[0] & 15) as usize) << 8) | first[1] as usize;
            let mut out = first[2..].to_vec();
            for (e, frame) in frames[1..].iter().enumerate() {
                if frame.first().map(|x| x >> 4) != Some(2) || frame[0] & 15 != (e as u8 + 1) & 15 {
                    return Err(IsoTpError::Sequence);
                }
                out.extend_from_slice(&frame[1..]);
            }
            if out.len() < n {
                return Err(IsoTpError::Incomplete);
            }
            out.truncate(n);
            Ok(out)
        }
        _ => Err(IsoTpError::InvalidType),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Addressing {
    Normal,
    Extended(u8),
    Mixed(u8),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlowControlError {
    InvalidStatus(u8),
}

impl FlowControl {
    pub fn validate(self) -> Result<(), FlowControlError> {
        match self.status {
            0..=2 => Ok(()),
            status => Err(FlowControlError::InvalidStatus(status)),
        }
    }

    pub fn separation_time_us(self) -> Option<u32> {
        match self.st_min {
            0..=0x7f => Some(self.st_min as u32 * 1_000),
            0xf1..=0xf9 => Some((self.st_min - 0xf0) as u32 * 100),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TxWindow {
    pub block_size: u8,
    pub next_sequence: u8,
    pub remaining: usize,
}

impl TxWindow {
    pub fn new(total: usize, flow: FlowControl) -> Result<Self, FlowControlError> {
        flow.validate()?;
        if flow.status != 0 {
            return Ok(Self {
                block_size: flow.block_size,
                next_sequence: 1,
                remaining: 0,
            });
        }
        Ok(Self {
            block_size: flow.block_size,
            next_sequence: 1,
            remaining: total,
        })
    }

    pub fn accept_consecutive(&mut self, payload: usize) -> Result<bool, IsoTpError> {
        if self.remaining == 0 {
            return Err(IsoTpError::Overflow);
        }
        self.remaining = self.remaining.saturating_sub(payload);
        self.next_sequence = (self.next_sequence + 1) & 0x0f;
        Ok(self.remaining == 0)
    }
}

/// Monotonic time source used by the host-managed ISO-TP scheduler.
pub trait Clock {
    fn now_us(&self) -> u64;
    fn sleep_until_us(&mut self, deadline: u64);
}

#[derive(Debug, Clone, Copy, Default)]
pub struct ManualClock {
    now: u64,
}

impl ManualClock {
    pub const fn new() -> Self {
        Self { now: 0 }
    }
    pub const fn now(&self) -> u64 {
        self.now
    }
}

impl Clock for ManualClock {
    fn now_us(&self) -> u64 {
        self.now
    }
    fn sleep_until_us(&mut self, deadline: u64) {
        self.now = self.now.max(deadline);
    }
}

/// Segments and schedules a host-managed ISO-TP transfer. The caller supplies
/// received flow-control frames; adapter-managed ISO15765 channels must not
/// call this scheduler.
pub struct IsoTpScheduler<C> {
    clock: C,
    pub timeout_us: u64,
    pub wftmax: u8,
}

impl<C: Clock> IsoTpScheduler<C> {
    pub fn new(clock: C) -> Self {
        Self {
            clock,
            timeout_us: 1_000_000,
            wftmax: 3,
        }
    }

    pub fn clock(&self) -> &C {
        &self.clock
    }

    pub fn schedule(
        &mut self,
        payload: &[u8],
        can_fd: bool,
        padding: Option<u8>,
        flow_controls: &[&[u8]],
    ) -> Result<Vec<(u64, Vec<u8>)>, IsoTpError> {
        let frames = segment(payload, can_fd, padding)?;
        let start = self.clock.now_us();
        let mut emitted = Vec::with_capacity(frames.len());
        emitted.push((start, frames[0].clone()));
        if frames.len() == 1 {
            return Ok(emitted);
        }

        let mut fc_index = 0;
        let mut waits = 0;
        let mut flow = loop {
            let next = flow_controls
                .get(fc_index)
                .ok_or(IsoTpError::Timeout)
                .and_then(|frame| {
                    fc_index += 1;
                    parse_flow_control(frame)
                })?;
            next.validate().map_err(|_| IsoTpError::InvalidType)?;
            match next.status {
                0 => break next,
                1 => {
                    waits += 1;
                    if waits > self.wftmax {
                        return Err(IsoTpError::WaitExceeded);
                    }
                }
                2 => return Err(IsoTpError::Overflow),
                _ => return Err(IsoTpError::InvalidType),
            }
            if self.clock.now_us().saturating_sub(start) > self.timeout_us {
                return Err(IsoTpError::Timeout);
            }
        };

        let mut deadline = start;
        let mut in_block = 0u8;
        for frame in frames.into_iter().skip(1) {
            let delay = flow.separation_time_us().ok_or(IsoTpError::InvalidType)? as u64;
            deadline = deadline.saturating_add(delay);
            if self.clock.now_us().saturating_sub(start) > self.timeout_us {
                return Err(IsoTpError::Timeout);
            }
            self.clock.sleep_until_us(deadline);
            emitted.push((self.clock.now_us(), frame));
            in_block = in_block.saturating_add(1);
            if flow.block_size != 0 && in_block == flow.block_size {
                in_block = 0;
                flow = flow_controls
                    .get(fc_index)
                    .ok_or(IsoTpError::Timeout)
                    .and_then(|frame| {
                        fc_index += 1;
                        parse_flow_control(frame)
                    })?;
                flow.validate().map_err(|_| IsoTpError::InvalidType)?;
                if flow.status == 2 {
                    return Err(IsoTpError::Overflow);
                }
                if flow.status == 1 {
                    return Err(IsoTpError::WaitExceeded);
                }
            }
        }
        Ok(emitted)
    }
}
