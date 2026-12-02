//! R14: a writer waiting for room on the SPSC ring costs no CPU. Counted as the process's CPU
//! ticks (`/proc/self/stat` utime + stime), a fact of the process, not wall time.
//!
//! One test in its own process: no other test may spend CPU while it counts.
#![cfg(target_os = "linux")]
#![allow(unsafe_code)]

use std::os::fd::OwnedFd;
use std::time::Duration;

use bytes::Bytes;
use ndn_face_shm::spsc::{RING_FDS, SpscFace, SpscHandle};
use ndn_transport::{FaceId, Transport};

const SLOTS: u32 = 4;
/// The wait each side is held for: past the 5 s the app side used to give up at.
const HELD: Duration = Duration::from_secs(6);

fn pair() -> (SpscFace, SpscHandle) {
    let (face, fds): (SpscFace, [OwnedFd; RING_FDS]) =
        SpscFace::create_anon_with(FaceId(1), SLOTS, 64).unwrap();
    (face, SpscHandle::from_fds(fds).unwrap())
}

/// The process's CPU ticks so far, user and system, every thread.
fn ticks() -> u64 {
    let stat = std::fs::read_to_string("/proc/self/stat").unwrap();
    // The fields after the command name, which is in parentheses and may hold spaces.
    let rest = &stat[stat.rfind(')').unwrap() + 2..];
    let f: Vec<&str> = rest.split(' ').collect();
    // utime and stime are fields 14 and 15 of the line, 12 and 13 after the state.
    f[11].parse::<u64>().unwrap() + f[12].parse::<u64>().unwrap()
}

fn hz() -> u64 {
    unsafe { libc::sysconf(libc::_SC_CLK_TCK) as u64 }
}

/// At most 1% of one core over the hold.
fn bound() -> u64 {
    (HELD.as_secs() * hz()) / 100
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_writer_held_past_5_s_waits_and_spends_almost_no_cpu_on_either_side() {
    let rec = |i: u8| Bytes::from(vec![i; 8]);
    let (face, h) = pair();

    // The app writes; the engine does not read.
    for i in 0..SLOTS as u8 {
        h.send_bytes(rec(i)).await.unwrap();
    }
    let before = ticks();
    let send = h.send_bytes(rec(9));
    tokio::pin!(send);
    let waited = tokio::time::timeout(HELD, &mut send).await;
    let spent = ticks() - before;
    assert!(waited.is_err(), "the app's writer still waits: {waited:?}");
    assert!(
        spent <= bound(),
        "the app's wait spent {spent} ticks over {HELD:?} (bound {}, {} a second)",
        bound(),
        hz()
    );
    assert_eq!(face.recv_bytes().await.unwrap(), rec(0));
    tokio::time::timeout(Duration::from_secs(2), &mut send)
        .await
        .expect("the read ends the app's wait")
        .unwrap();

    // The engine writes; the app does not read.
    for i in 0..SLOTS as u8 {
        face.send_bytes(rec(i)).await.unwrap();
    }
    let before = ticks();
    let send = face.send_bytes(rec(9));
    tokio::pin!(send);
    let waited = tokio::time::timeout(HELD, &mut send).await;
    let spent = ticks() - before;
    assert!(waited.is_err(), "the engine's writer still waits");
    assert!(
        spent <= bound(),
        "the engine's wait spent {spent} ticks over {HELD:?} (bound {}, {} a second)",
        bound(),
        hz()
    );
    assert_eq!(h.recv_bytes().await.unwrap(), rec(0));
    tokio::time::timeout(Duration::from_secs(2), &mut send)
        .await
        .expect("the read ends the engine's wait")
        .unwrap();
}
