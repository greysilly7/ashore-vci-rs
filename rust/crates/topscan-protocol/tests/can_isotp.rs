// SPDX-FileCopyrightText: 2026 TopScan project contributors
// SPDX-License-Identifier: AGPL-3.0-only
use topscan_protocol::*;
#[test]
fn transmit_segments() {
    let p = vec![0xaa; 20];
    let f = segment(&p, false, None).unwrap();
    assert_eq!(f[0][0] & 0xf0, 0x10);
    assert_eq!(f[1][0] & 0xf0, 0x20);
    assert_eq!(
        reassemble(&f.iter().map(Vec::as_slice).collect::<Vec<_>>()).unwrap(),
        p
    );
}
#[test]
fn ids_and_fd_dlc() {
    assert!(CanId::standard(0x7ff).is_some());
    assert!(CanId::standard(0x800).is_none());
    assert_eq!(fd_dlc_length(15), Some(64));
    assert!(CanFdFrame::new(CanId::extended(1).unwrap(), vec![0; 64]).is_some());
}
#[test]
fn isotp_rollover_and_errors() {
    let a = &[0x10, 0x0a, 1, 2, 3, 4, 5, 6][..];
    let b = &[0x21, 7, 8, 9, 10][..];
    assert_eq!(reassemble(&[a, b]).unwrap(), (1..=10).collect::<Vec<_>>());
    let c = &[0x23, 7][..];
    assert_eq!(reassemble(&[a, c]), Err(IsoTpError::Sequence));
}

#[test]
fn flow_control_validates_status_and_submillisecond_stmin() {
    let flow = parse_flow_control(&[0x30, 8, 0xf3]).unwrap();
    assert_eq!(flow.separation_time_us(), Some(300));
    assert!(flow.validate().is_ok());
    assert!(parse_flow_control(&[0x33, 0, 0])
        .unwrap()
        .validate()
        .is_err());
}

#[test]
fn tx_window_handles_block_and_sequence_rollover() {
    let mut window = TxWindow::new(
        32,
        FlowControl {
            status: 0,
            block_size: 2,
            st_min: 0,
        },
    )
    .unwrap();
    assert_eq!(window.next_sequence, 1);
    assert!(!window.accept_consecutive(7).unwrap());
    assert_eq!(window.next_sequence, 2);
    assert!(!window.accept_consecutive(7).unwrap());
    assert_eq!(window.next_sequence, 3);
    for _ in 0..2 {
        let _ = window.accept_consecutive(7);
    }
    assert_eq!(window.next_sequence, 5);
}

#[test]
fn scheduler_enforces_stmin_and_wait_limit() {
    let mut scheduler = IsoTpScheduler::new(ManualClock::new());
    let frames = scheduler
        .schedule(&[0xaa; 20], false, None, &[&[0x31, 0, 0], &[0x30, 0, 0x02]])
        .unwrap();
    assert_eq!(frames.len(), 3);
    assert_eq!(frames[1].0, 2_000);
    assert_eq!(frames[2].0, 4_000);
}

#[test]
fn scheduler_rejects_overflow_and_excessive_wait() {
    let mut scheduler = IsoTpScheduler::new(ManualClock::new());
    assert_eq!(
        scheduler.schedule(&[0xaa; 20], false, None, &[&[0x32, 0, 0]]),
        Err(IsoTpError::Overflow)
    );
    assert_eq!(
        scheduler.schedule(
            &[0xaa; 20],
            false,
            None,
            &[&[0x31, 0, 0], &[0x31, 0, 0], &[0x31, 0, 0], &[0x31, 0, 0]]
        ),
        Err(IsoTpError::WaitExceeded)
    );
}
