// SPDX-FileCopyrightText: 2026 TopScan project contributors
// SPDX-License-Identifier: AGPL-3.0-only
//! Strong internal representations; raw `u32` is used only at wire/FFI edges.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CorrelationId(pub u32);
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SessionId(pub u32);
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ChannelId(pub u32);
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FilterId(pub u32);
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ConfigId(pub u32);
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct VendorStatus(pub u32);
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operation {
    Connect,
    Disconnect,
    Read,
    Write,
    StartFilter,
    StopFilter,
    ReadVersion,
    Ioctl,
}
impl TryFrom<u32> for Operation {
    type Error = ();
    fn try_from(v: u32) -> Result<Self, Self::Error> {
        match v {
            2 => Ok(Self::Connect),
            3 => Ok(Self::Disconnect),
            4 => Ok(Self::Read),
            5 => Ok(Self::Write),
            8 => Ok(Self::StartFilter),
            9 => Ok(Self::StopFilter),
            0x0b => Ok(Self::ReadVersion),
            6 => Ok(Self::Ioctl),
            _ => Err(()),
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StandardProtocol {
    Can = 5,
    Iso15765 = 6,
    CanPs = 0x8004,
    Iso15765Ps = 0x8005,
    SwIso15765Ps = 0x8007,
    SwCanPs = 0x8008,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VendorProtocol {
    Topdon(u32),
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtocolId {
    Standard(StandardProtocol),
    Vendor(VendorProtocol),
    Unknown(u32),
}
impl From<ProtocolId> for u32 {
    fn from(p: ProtocolId) -> u32 {
        match p {
            ProtocolId::Standard(x) => x as u32,
            ProtocolId::Vendor(VendorProtocol::Topdon(x)) | ProtocolId::Unknown(x) => x,
        }
    }
}
impl From<u32> for ProtocolId {
    fn from(v: u32) -> Self {
        match v {
            5 => Self::Standard(StandardProtocol::Can),
            6 => Self::Standard(StandardProtocol::Iso15765),
            0x8004 => Self::Standard(StandardProtocol::CanPs),
            0x8005 => Self::Standard(StandardProtocol::Iso15765Ps),
            0x8007 => Self::Standard(StandardProtocol::SwIso15765Ps),
            0x8008 => Self::Standard(StandardProtocol::SwCanPs),
            x => Self::Unknown(x),
        }
    }
}
