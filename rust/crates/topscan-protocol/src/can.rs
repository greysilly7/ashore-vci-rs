// SPDX-FileCopyrightText: 2026 TopScan project contributors
// SPDX-License-Identifier: AGPL-3.0-only
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CanId(u32);
impl CanId {
    pub fn standard(v: u16) -> Option<Self> {
        (v <= 0x7ff).then_some(Self(v as u32))
    }
    pub fn extended(v: u32) -> Option<Self> {
        (v <= 0x1fff_ffff).then_some(Self(v))
    }
    pub fn value(self) -> u32 {
        self.0
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CanFrame {
    pub id: CanId,
    pub data: [u8; 8],
    pub len: u8,
    pub remote: bool,
    pub timestamp: u64,
}
impl CanFrame {
    pub fn new(id: CanId, data: &[u8]) -> Option<Self> {
        (data.len() <= 8).then(|| {
            let mut d = [0; 8];
            d[..data.len()].copy_from_slice(data);
            Self {
                id,
                data: d,
                len: data.len() as u8,
                remote: false,
                timestamp: 0,
            }
        })
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanFdFrame {
    pub id: CanId,
    pub data: Vec<u8>,
    pub bitrate_switch: bool,
    pub error_state_indicator: bool,
    pub timestamp: u64,
}
impl CanFdFrame {
    pub fn new(id: CanId, data: Vec<u8>) -> Option<Self> {
        (data.len() <= 64).then_some(Self {
            id,
            data,
            bitrate_switch: false,
            error_state_indicator: false,
            timestamp: 0,
        })
    }
}
pub fn fd_dlc_length(dlc: u8) -> Option<usize> {
    match dlc {
        0..=8 => Some(dlc as usize),
        9 => Some(12),
        10 => Some(16),
        11 => Some(20),
        12 => Some(24),
        13 => Some(32),
        14 => Some(48),
        15 => Some(64),
        _ => None,
    }
}
