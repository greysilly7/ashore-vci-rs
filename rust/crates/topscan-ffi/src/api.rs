// SPDX-FileCopyrightText: 2026 TopScan project contributors
// SPDX-License-Identifier: AGPL-3.0-only
//! C FFI bindings for the simulated TopScan driver.
//!
//! Currently `topscan_pass_thru_open` binds [`SimulatedAdapter`] only and does
//! NOT open physical Bluetooth hardware.

use std::collections::VecDeque;
use std::ffi::{c_char, c_int, CStr};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::ptr;
use topscan_j2534::{Driver, PassThruMsg};
use topscan_protocol::NATIVE_MESSAGE_DATA_CAPACITY;
use topscan_transport::simulator::SimulatedAdapter;

/// Message metadata returned alongside payload bytes by
/// [`topscan_pass_thru_read_msg`] (added in API revision 3).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TopscanFfiMsgMeta {
    pub protocol_id: u32,
    pub rx_status: u32,
    pub tx_flags: u32,
    pub timestamp: u32,
    pub extra_data_index: u32,
    pub data_len: u32,
    pub can_id: u32,
}

pub struct FfiDriver {
    inner: Driver<SimulatedAdapter>,
    channel: u32,
    channel_protocol: u32,
    channel_extension: u32,
    rx_queue: VecDeque<PassThruMsg>,
}

#[no_mangle]
pub extern "C" fn topscan_api_revision() -> u32 {
    3
}

unsafe fn set<T>(p: *mut T, v: T) -> bool {
    if p.is_null() {
        false
    } else {
        ptr::write(p, v);
        true
    }
}

fn ffi_guard(f: impl FnOnce() -> c_int) -> c_int {
    catch_unwind(AssertUnwindSafe(f)).unwrap_or(7)
}

/// Open a simulated TopScan driver handle.
///
/// # Safety
/// `endpoint` must be a valid NUL-terminated C string pointer. `out` must be
/// non-null, properly aligned, and writable for one `*mut FfiDriver`.
#[no_mangle]
pub unsafe extern "C" fn topscan_pass_thru_open(
    endpoint: *const c_char,
    out: *mut *mut FfiDriver,
) -> c_int {
    ffi_guard(|| {
        if endpoint.is_null() || out.is_null() {
            return 10;
        }
        let e = CStr::from_ptr(endpoint).to_string_lossy();
        let mut d = Driver::new(SimulatedAdapter::default());
        if d.open(&e).is_err() {
            return 7;
        }
        let handle = Box::into_raw(Box::new(FfiDriver {
            inner: d,
            channel: 0,
            channel_protocol: 0,
            channel_extension: 0,
            rx_queue: VecDeque::new(),
        }));
        if !set(out, handle) {
            drop(Box::from_raw(handle));
            return 10;
        }
        0
    })
}

/// Read the adapter firmware version into `buf`.
///
/// # Safety
/// `h` must be a live handle returned by `topscan_pass_thru_open`. `buf` must
/// be writable for `cap` bytes. `out_len` must be non-null and writable.
#[no_mangle]
pub unsafe extern "C" fn topscan_pass_thru_read_version(
    h: *mut FfiDriver,
    buf: *mut u8,
    cap: usize,
    out_len: *mut usize,
) -> c_int {
    ffi_guard(|| {
        if h.is_null() || buf.is_null() || out_len.is_null() {
            return 10;
        }
        match (*h).inner.read_version() {
            Ok(v) if v.len() <= cap => {
                ptr::copy_nonoverlapping(v.as_ptr(), buf, v.len());
                *out_len = v.len();
                0
            }
            Ok(v) => {
                *out_len = v.len();
                12
            }
            Err(_) => 7,
        }
    })
}

/// Connect a simulated diagnostic channel.
///
/// # Safety
/// `h` must be a live handle returned by `topscan_pass_thru_open`. `out` must
/// be non-null and writable.
#[no_mangle]
pub unsafe extern "C" fn topscan_pass_thru_connect(
    h: *mut FfiDriver,
    protocol: u32,
    flags: u32,
    baud: u32,
    ext: u32,
    out: *mut u32,
) -> c_int {
    ffi_guard(|| {
        if h.is_null() || out.is_null() {
            return 10;
        }
        match (*h).inner.connect(protocol, flags, baud, ext) {
            Ok(c) => {
                (*h).channel = c;
                (*h).channel_protocol = protocol;
                (*h).channel_extension = ext;
                (*h).rx_queue.clear();
                *out = c;
                0
            }
            Err(_) => 7,
        }
    })
}

/// Write one message on the connected simulated channel.
///
/// # Safety
/// `h` must be a live handle. `data` must be readable for `len` bytes.
/// `out_count` must be non-null and writable.
#[no_mangle]
pub unsafe extern "C" fn topscan_pass_thru_write(
    h: *mut FfiDriver,
    data: *const u8,
    len: usize,
    out_count: *mut usize,
) -> c_int {
    ffi_guard(|| {
        if h.is_null() || data.is_null() || out_count.is_null() {
            return 10;
        }
        if (*h).channel == 0 || len == 0 || len > NATIVE_MESSAGE_DATA_CAPACITY {
            return 10;
        }
        let m = PassThruMsg {
            protocol_id: (*h).channel_protocol,
            data: std::slice::from_raw_parts(data, len).to_vec(),
            rx_status: 0,
            tx_flags: 0x40,
            timestamp: 0,
            extra_data_index: 0,
        };
        match (*h).inner.write((*h).channel, &[m], (*h).channel_extension) {
            Ok(n) => {
                *out_count = n;
                0
            }
            Err(_) => 7,
        }
    })
}

/// Read the next FIFO message payload and metadata from the connected simulated
/// channel. Pass `out_meta = NULL` to omit metadata (equivalent to
/// `topscan_pass_thru_read`).
///
/// # Safety
/// `h` must be a live handle. `out_meta`, when non-null, must be aligned and
/// writable for one `TopscanFfiMsgMeta`. `buf` must be writable for `cap`
/// bytes. `out_len` must be non-null and writable.
#[no_mangle]
pub unsafe extern "C" fn topscan_pass_thru_read_msg(
    h: *mut FfiDriver,
    out_meta: *mut TopscanFfiMsgMeta,
    buf: *mut u8,
    cap: usize,
    out_len: *mut usize,
) -> c_int {
    ffi_guard(|| {
        if h.is_null() || buf.is_null() || out_len.is_null() {
            return 10;
        }
        if (*h).channel == 0 {
            return 10;
        }
        if (*h).rx_queue.is_empty() {
            match (*h)
                .inner
                .read((*h).channel, 100, 1000, (*h).channel_extension)
            {
                Ok(batch) => {
                    for msg in batch {
                        (*h).rx_queue.push_back(msg);
                    }
                }
                Err(_) => return 7,
            }
        }
        let Some(msg) = (*h).rx_queue.pop_front() else {
            *out_len = 0;
            return 0;
        };
        if msg.data.len() > cap {
            *out_len = msg.data.len();
            (*h).rx_queue.push_front(msg);
            return 12;
        }
        if !out_meta.is_null() {
            let can_id = msg
                .data
                .get(0..4)
                .and_then(|s| s.try_into().ok())
                .map(u32::from_be_bytes)
                .unwrap_or(0);
            ptr::write(
                out_meta,
                TopscanFfiMsgMeta {
                    protocol_id: msg.protocol_id,
                    rx_status: msg.rx_status,
                    tx_flags: msg.tx_flags,
                    timestamp: msg.timestamp,
                    extra_data_index: msg.extra_data_index,
                    data_len: msg.data.len() as u32,
                    can_id,
                },
            );
        }
        ptr::copy_nonoverlapping(msg.data.as_ptr(), buf, msg.data.len());
        *out_len = msg.data.len();
        0
    })
}

/// Read the next FIFO message payload from the connected simulated channel.
///
/// # Safety
/// `h` must be a live handle. `buf` must be writable for `cap` bytes.
/// `out_len` must be non-null and writable.
#[no_mangle]
pub unsafe extern "C" fn topscan_pass_thru_read(
    h: *mut FfiDriver,
    buf: *mut u8,
    cap: usize,
    out_len: *mut usize,
) -> c_int {
    topscan_pass_thru_read_msg(h, ptr::null_mut(), buf, cap, out_len)
}

/// Disconnect the active simulated channel and clear stale handle state.
///
/// # Safety
/// `h` must be a live handle returned by `topscan_pass_thru_open`.
#[no_mangle]
pub unsafe extern "C" fn topscan_pass_thru_disconnect(h: *mut FfiDriver) -> c_int {
    ffi_guard(|| {
        if h.is_null() {
            return 10;
        }
        if (*h).inner.disconnect((*h).channel).is_ok() {
            (*h).channel = 0;
            (*h).channel_protocol = 0;
            (*h).channel_extension = 0;
            (*h).rx_queue.clear();
            0
        } else {
            7
        }
    })
}

/// Close and free a handle returned by `topscan_pass_thru_open`.
///
/// # Safety
/// `h` must be a live, uniquely owned handle returned by
/// `topscan_pass_thru_open`, and must not be used after this call returns.
#[no_mangle]
pub unsafe extern "C" fn topscan_pass_thru_close(h: *mut FfiDriver) -> c_int {
    ffi_guard(|| {
        if h.is_null() {
            return 10;
        }
        let mut d = Box::from_raw(h);
        if d.inner.close().is_ok() {
            0
        } else {
            7
        }
    })
}

#[no_mangle]
pub extern "C" fn topscan_last_error(_: *mut c_char, _: usize) -> usize {
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CString;

    #[test]
    fn ffi_null_bounds_fifo_and_disconnect_lifecycle() {
        unsafe {
            assert_eq!(topscan_pass_thru_open(ptr::null(), ptr::null_mut()), 10);
            let ep = CString::new("simulator").unwrap();
            let mut h: *mut FfiDriver = ptr::null_mut();
            assert_eq!(topscan_pass_thru_open(ep.as_ptr(), &mut h), 0);
            assert!(!h.is_null());

            // Buffer too small reports required length and error 12
            let mut small = [0u8; 4];
            let mut req_len = 0usize;
            assert_eq!(
                topscan_pass_thru_read_version(h, small.as_mut_ptr(), small.len(), &mut req_len),
                12
            );
            assert_eq!(req_len, 120);

            // Disconnected write/read rejected cleanly
            let mut cnt = 0usize;
            let payload = [0u8, 0, 7, 0xdf, 1, 0];
            assert_eq!(
                topscan_pass_thru_write(h, payload.as_ptr(), payload.len(), &mut cnt),
                10
            );

            let mut ch = 0u32;
            assert_eq!(
                topscan_pass_thru_connect(h, 0x8005, 0x0000_0900, 500_000, 7, &mut ch),
                0
            );
            assert_ne!(ch, 0);

            // Reject empty and oversized writes
            assert_eq!(
                topscan_pass_thru_write(h, payload.as_ptr(), 0, &mut cnt),
                10
            );
            assert_eq!(
                topscan_pass_thru_write(
                    h,
                    payload.as_ptr(),
                    NATIVE_MESSAGE_DATA_CAPACITY + 1,
                    &mut cnt
                ),
                10
            );

            assert_eq!(
                topscan_pass_thru_write(h, payload.as_ptr(), payload.len(), &mut cnt),
                0
            );
            assert_eq!(cnt, 1);

            // First FIFO record is the 4-byte TX indication for 0x7DF.
            let mut rbuf = [0u8; 64];
            let mut rlen = 0usize;
            assert_eq!(
                topscan_pass_thru_read(h, rbuf.as_mut_ptr(), rbuf.len(), &mut rlen),
                0
            );
            assert_eq!(&rbuf[..rlen], &[0x00, 0x00, 0x07, 0xdf]);

            // Second FIFO record is the 10-byte positive PID00 ECU response from 0x7E8.
            // First try with an undersized buffer to verify error 12 + required length + retry.
            let mut tiny = [0u8; 4];
            assert_eq!(
                topscan_pass_thru_read(h, tiny.as_mut_ptr(), tiny.len(), &mut rlen),
                12
            );
            assert_eq!(rlen, 10);
            assert_eq!(
                topscan_pass_thru_read(h, rbuf.as_mut_ptr(), rbuf.len(), &mut rlen),
                0
            );
            assert_eq!(rlen, 10);
            assert_eq!(
                &rbuf[..rlen],
                &[0x00, 0x00, 0x07, 0xe8, 0x41, 0x00, 0xbe, 0x7f, 0xb8, 0x13]
            );

            // Disconnect clears channel; stale write/read and second disconnect fail cleanly.
            assert_eq!(topscan_pass_thru_disconnect(h), 0);
            assert_eq!(
                topscan_pass_thru_write(h, payload.as_ptr(), payload.len(), &mut cnt),
                10
            );
            assert_eq!(
                topscan_pass_thru_read(h, rbuf.as_mut_ptr(), rbuf.len(), &mut rlen),
                10
            );
            assert_eq!(topscan_pass_thru_disconnect(h), 7);
            assert_eq!(topscan_pass_thru_close(h), 0);
        }
    }
}
