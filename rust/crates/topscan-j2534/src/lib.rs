// SPDX-FileCopyrightText: 2026 TopScan project contributors
// SPDX-License-Identifier: AGPL-3.0-only
//! Reusable SAE J2534 lifecycle over the transport abstraction.
mod implementation;
pub use implementation::{
    CanRecord, Driver, J2534Error, PassThruMsg, ReceivedRecord, RequestAddress, ResourcePair,
    Status, IOCTL_CLEAR_MSG_FILTERS, IOCTL_CLEAR_RX_BUFFER, IOCTL_CLEAR_TX_BUFFER,
    IOCTL_GET_CONFIG, IOCTL_SET_CONFIG,
};
