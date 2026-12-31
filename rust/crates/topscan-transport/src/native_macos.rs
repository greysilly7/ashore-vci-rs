// SPDX-FileCopyrightText: 2026 TopScan project contributors
// SPDX-License-Identifier: AGPL-3.0-only
use crate::{Transport, TransportError};
use objc2::{
    define_class, msg_send, rc::Retained, runtime::ProtocolObject, AnyThread, DefinedClass,
};
use objc2_foundation::{
    NSDate, NSDefaultRunLoopMode, NSObject, NSObjectProtocol, NSRunLoop, NSString,
};
use objc2_io_bluetooth::{
    IOBluetoothDevice, IOBluetoothRFCOMMChannel, IOBluetoothRFCOMMChannelDelegate,
};
use parking_lot::Mutex;
use std::collections::VecDeque;
use std::ffi::c_void;
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
fn trace_timestamp_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
}
use topscan_protocol::{Frame, FrameStream};
static CALLBACK_STATE: LazyLock<Arc<Mutex<State>>> =
    LazyLock::new(|| Arc::new(Mutex::new(State::default())));

#[derive(Default)]
struct State {
    active: bool,
    generation: u64,
    chunks: VecDeque<Vec<u8>>,
    dropped_chunks: u64,
    closed: bool,
    opened: Option<i32>,
    flow_paused: bool,
}

impl State {
    fn acquire(&mut self) -> Result<u64, TransportError> {
        if self.active {
            return Err(TransportError::Io(
                "another MacOsRfcommTransport instance is already active".into(),
            ));
        }
        self.generation = self.generation.wrapping_add(1).max(1);
        self.active = true;
        self.chunks.clear();
        self.dropped_chunks = 0;
        self.closed = false;
        self.opened = None;
        self.flow_paused = false;
        Ok(self.generation)
    }

    fn release(&mut self, expected_generation: u64) {
        if self.active && self.generation == expected_generation {
            self.active = false;
            self.chunks.clear();
            self.closed = true;
        }
    }

    fn record_close(&mut self, generation: u64) {
        if self.active && self.generation == generation {
            self.closed = true;
        }
    }
}
const MAX_CALLBACK_CHUNKS: usize = 4096;

fn record_callback_chunk(state: &Arc<Mutex<State>>, generation: u64, bytes: Vec<u8>, trace: bool) {
    if trace {
        eprintln!(
            "rfcomm timestamp_ms={} rx hex={}",
            trace_timestamp_ms(),
            bytes.iter().map(|b| format!("{b:02x}")).collect::<String>()
        );
    }
    let mut guard = state.lock();
    if !guard.active || guard.generation != generation {
        // Ignore late/stale callbacks belonging to an earlier connection.
        return;
    }
    if guard.chunks.len() < MAX_CALLBACK_CHUNKS {
        guard.chunks.push_back(bytes);
    } else {
        guard.dropped_chunks = guard.dropped_chunks.saturating_add(1);
        eprintln!("rfcomm callback=drop reason=queue-full max={MAX_CALLBACK_CHUNKS}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_tracing_does_not_change_callback_delivery() {
        let quiet = Arc::new(Mutex::new(State::default()));
        let traced = Arc::new(Mutex::new(State::default()));
        let qg = quiet.lock().acquire().unwrap();
        let tg = traced.lock().acquire().unwrap();
        let bytes = vec![0xaa, 0x55, 0x01, 0xff];
        record_callback_chunk(&quiet, qg, bytes.clone(), false);
        record_callback_chunk(&traced, tg, bytes.clone(), true);
        assert_eq!(quiet.lock().chunks.front(), Some(&bytes));
        assert_eq!(traced.lock().chunks.front(), Some(&bytes));
    }

    #[test]
    fn single_instance_lease_stale_generation_and_overflow() {
        let state = Arc::new(Mutex::new(State::default()));
        // Late callback before acquire is ignored.
        record_callback_chunk(&state, 0, vec![1, 2, 3], false);
        assert!(state.lock().chunks.is_empty());

        let g1 = state.lock().acquire().unwrap();
        // Second concurrent acquire rejected.
        assert!(state.lock().acquire().is_err());

        // Queue overflow drops cleanly and counts dropped chunks.
        for i in 0..(MAX_CALLBACK_CHUNKS + 5) {
            record_callback_chunk(&state, g1, vec![(i & 0xff) as u8], false);
        }
        assert_eq!(state.lock().chunks.len(), MAX_CALLBACK_CHUNKS);
        assert_eq!(state.lock().dropped_chunks, 5);

        // Close/release clears chunks and allows clean re-acquire with new generation.
        state.lock().record_close(g1);
        assert!(state.lock().closed);
        state.lock().release(g1);
        let g2 = state.lock().acquire().unwrap();
        assert_ne!(g1, g2);
        // Stale callback from g1 arriving AFTER g2 acquired lease is dropped!
        record_callback_chunk(&state, g1, vec![0xde, 0xad], false);
        state.lock().record_close(g1);
        assert!(state.lock().chunks.is_empty());
        assert!(!state.lock().closed);
        // Current generation g2 succeeds.
        record_callback_chunk(&state, g2, vec![0xaa], false);
        assert_eq!(state.lock().chunks.len(), 1);
        // Release with stale g1 must NOT release active g2.
        state.lock().release(g1);
        assert!(state.lock().active);
        state.lock().release(g2);
        assert!(!state.lock().active);
    }
}

static TRACE_WIRE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Enable or disable raw RFCOMM hex wire tracing without mutating process env vars.
///
/// Note: when enabled, unredacted hex frames (including VINs/serials) are logged to `stderr`.
pub fn set_wire_tracing(enabled: bool) {
    TRACE_WIRE.store(enabled, std::sync::atomic::Ordering::Relaxed);
}

fn wire_tracing_enabled() -> bool {
    TRACE_WIRE.load(std::sync::atomic::Ordering::Relaxed)
        || std::env::var_os("TOPSCAN_TRACE_WIRE").is_some()
}

define_class!(
    #[unsafe(super(NSObject))]
    #[ivars = std::sync::atomic::AtomicU64]
    struct ChannelDelegate;
    unsafe impl NSObjectProtocol for ChannelDelegate {}
    unsafe impl IOBluetoothRFCOMMChannelDelegate for ChannelDelegate {
        #[unsafe(method(rfcommChannelOpenComplete:status:))]
        unsafe fn opened(&self, channel: Option<&IOBluetoothRFCOMMChannel>, status: i32) {
            let (id, mtu, open) = channel
                .map(|c| {
                    (unsafe { c.getChannelID() }, unsafe { c.getMTU() }, unsafe {
                        c.isOpen()
                    })
                })
                .unwrap_or((0, 0, false));
            eprintln!(
                "rfcomm callback=open channel={} mtu={} status={:#x} open={}",
                id, mtu, status, open
            );
            CALLBACK_STATE.lock().opened = Some(status);
        }
        #[unsafe(method(rfcommChannelData:data:length:))]
        unsafe fn data(
            &self,
            channel: Option<&IOBluetoothRFCOMMChannel>,
            ptr: *mut c_void,
            len: usize,
        ) {
            let id = channel.map(|c| unsafe { c.getChannelID() }).unwrap_or(0);
            if !ptr.is_null() && len != 0 {
                let bytes = std::slice::from_raw_parts(ptr.cast::<u8>(), len).to_vec();
                record_callback_chunk(
                    &CALLBACK_STATE,
                    self.ivars().load(std::sync::atomic::Ordering::Relaxed),
                    bytes,
                    wire_tracing_enabled(),
                );
            } else {
                eprintln!("rfcomm callback=data channel={} bytes=0", id);
            }
        }
        #[unsafe(method(rfcommChannelClosed:))]
        unsafe fn closed(&self, channel: Option<&IOBluetoothRFCOMMChannel>) {
            let id = channel.map(|c| unsafe { c.getChannelID() }).unwrap_or(0);
            eprintln!("rfcomm callback=closed channel={}", id);
            CALLBACK_STATE
                .lock()
                .record_close(self.ivars().load(std::sync::atomic::Ordering::Relaxed));
        }
        #[unsafe(method(rfcommChannelFlowControlChanged:))]
        unsafe fn flow_control(&self, channel: Option<&IOBluetoothRFCOMMChannel>) {
            let id = channel.map(|c| unsafe { c.getChannelID() }).unwrap_or(0);
            let paused = channel
                .map(|c| unsafe { c.isTransmissionPaused() })
                .unwrap_or(false);
            eprintln!(
                "rfcomm callback=flow-control channel={} paused={}",
                id, paused
            );
            CALLBACK_STATE.lock().flow_paused = paused;
        }
    }
);

pub struct MacOsRfcommTransport {
    device: Option<Retained<IOBluetoothDevice>>,
    channel: Option<Retained<IOBluetoothRFCOMMChannel>>,
    delegate: Option<Retained<ChannelDelegate>>,
    owns_lease: bool,
    lease_generation: u64,
    mtu: usize,
    stream: FrameStream,
    pending: VecDeque<Frame>,
}
impl Default for MacOsRfcommTransport {
    fn default() -> Self {
        Self {
            device: None,
            channel: None,
            delegate: None,
            owns_lease: false,
            lease_generation: 0,
            mtu: 666,
            stream: FrameStream::new(0x10000),
            pending: VecDeque::new(),
        }
    }
}
impl Drop for MacOsRfcommTransport {
    fn drop(&mut self) {
        let _ = self.close();
    }
}
impl std::fmt::Debug for MacOsRfcommTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MacOsRfcommTransport")
            .field("mtu", &self.mtu)
            .finish()
    }
}
impl Transport for MacOsRfcommTransport {
    fn open(&mut self, endpoint: &str) -> Result<(), TransportError> {
        if self.channel.is_some() {
            return Err(TransportError::Io("RFCOMM channel already open".into()));
        }
        let address = NSString::from_str(endpoint);
        let device = unsafe { IOBluetoothDevice::deviceWithAddressString(Some(&address)) }
            .ok_or_else(|| TransportError::Io("Bluetooth device not found".into()))?;
        let gen = CALLBACK_STATE.lock().acquire()?;
        self.owns_lease = true;
        self.lease_generation = gen;
        let delegate: Retained<ChannelDelegate> = {
            let this = ChannelDelegate::alloc().set_ivars(std::sync::atomic::AtomicU64::new(gen));
            unsafe { msg_send![super(this), init] }
        };
        let mut channel = None;
        let delegate_obj: &ProtocolObject<dyn IOBluetoothRFCOMMChannelDelegate> =
            ProtocolObject::from_ref(&*delegate);
        let status = unsafe {
            device.openRFCOMMChannelSync_withChannelID_delegate(
                Some(&mut channel),
                1,
                Some(delegate_obj.as_ref()),
            )
        };
        if status != 0 {
            CALLBACK_STATE.lock().release(gen);
            self.owns_lease = false;
            self.lease_generation = 0;
            return Err(TransportError::Io(format!(
                "RFCOMM open failed: {status:#x}"
            )));
        }
        let Some(channel) = channel else {
            CALLBACK_STATE.lock().release(gen);
            self.owns_lease = false;
            self.lease_generation = 0;
            return Err(TransportError::Io("RFCOMM channel missing".into()));
        };
        let delegate_obj: &ProtocolObject<dyn IOBluetoothRFCOMMChannelDelegate> =
            ProtocolObject::from_ref(&*delegate);
        unsafe { channel.setDelegate(Some(delegate_obj.as_ref())) };
        self.mtu = unsafe { channel.getMTU() as usize };
        eprintln!(
            "rfcomm open channel={} mtu={} ready={}",
            unsafe { channel.getChannelID() },
            self.mtu,
            unsafe { channel.isOpen() }
        );
        self.device = Some(device);
        self.channel = Some(channel);
        self.delegate = Some(delegate);
        Ok(())
    }

    fn exchange(&mut self, request: &[u8], timeout: Duration) -> Result<Frame, TransportError> {
        let channel = self.channel.as_ref().ok_or(TransportError::Closed)?;
        if !unsafe { channel.isOpen() } {
            return Err(TransportError::Closed);
        }
        if wire_tracing_enabled() {
            eprintln!(
                "rfcomm timestamp_ms={} tx hex={}",
                trace_timestamp_ms(),
                request
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>()
            );
        }
        for chunk in request.chunks(self.mtu.max(1).min(u16::MAX as usize)) {
            let mut bytes = chunk.to_vec();
            let len = u16::try_from(bytes.len())
                .map_err(|_| TransportError::Io("RFCOMM chunk exceeds u16::MAX".into()))?;
            let status = unsafe { channel.writeSync_length(bytes.as_mut_ptr().cast(), len) };
            eprintln!(
                "rfcomm timestamp_ms={} tx chunk={} status={status:#x}",
                trace_timestamp_ms(),
                bytes.len()
            );
            if status != 0 {
                return Err(TransportError::Io(format!(
                    "RFCOMM write failed: {status:#x}"
                )));
            }
        }
        let expected = u32::from_le_bytes(
            request
                .get(8..12)
                .ok_or_else(|| TransportError::Io("request missing correlation".into()))?
                .try_into()
                .unwrap(),
        );
        let started = Instant::now();
        let hard_deadline = started + timeout + Duration::from_secs(5);
        let mut idle_deadline = started + timeout;
        loop {
            if let Some(frame) = self.pending.pop_front() {
                if frame.token == expected {
                    return Ok(frame);
                }
                eprintln!(
                    "rfcomm rx discarded unsolicited frame token={:#x} expected={:#x}",
                    frame.token, expected
                );
                continue;
            }
            let now = Instant::now();
            if now >= hard_deadline || now >= idle_deadline {
                eprintln!(
                    "rfcomm rx timeout expected={:#x} buffered={} elapsed={}ms",
                    expected,
                    self.stream.buffered_len(),
                    now.saturating_duration_since(started).as_millis()
                );
                return Err(TransportError::Timeout);
            }
            let wait = (idle_deadline - now)
                .min(hard_deadline - now)
                .min(Duration::from_millis(25));
            let date = NSDate::dateWithTimeIntervalSinceNow(wait.as_secs_f64());
            unsafe {
                NSRunLoop::currentRunLoop().runMode_beforeDate(NSDefaultRunLoopMode, &date);
            }
            let mut received = false;
            while let Some(chunk) = CALLBACK_STATE.lock().chunks.pop_front() {
                received = true;
                self.pending
                    .extend(self.stream.feed(&chunk).map_err(TransportError::Protocol)?);
            }
            if received {
                idle_deadline = (Instant::now() + Duration::from_secs(2)).min(hard_deadline);
            }
            if CALLBACK_STATE.lock().closed {
                return Err(TransportError::Closed);
            }
        }
    }

    fn close(&mut self) -> Result<(), TransportError> {
        let mut close_err = None;
        if let Some(channel) = self.channel.take() {
            eprintln!("rfcomm close channel={}", unsafe { channel.getChannelID() });
            let status = unsafe { channel.closeChannel() };
            if status != 0 {
                close_err = Some(TransportError::Io(format!(
                    "RFCOMM close failed: {status:#x}"
                )));
            }
        }
        self.delegate.take();
        self.device.take();
        if self.owns_lease {
            CALLBACK_STATE.lock().release(self.lease_generation);
            self.owns_lease = false;
            self.lease_generation = 0;
        }
        if let Some(err) = close_err {
            Err(err)
        } else {
            Ok(())
        }
    }
}
