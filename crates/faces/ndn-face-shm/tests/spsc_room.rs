//! R14: the SPSC ring's writer waits for room without a timing rule. A full ring is back pressure
//! until the reader reads, the writer's caller gives up, or the reader's process dies; it is never
//! `Closed` because time passed. A dropped wait leaves the ring as it was.
//!
//! The process CPU test is in `spsc_room_cpu.rs`, a process of its own.
#![cfg(target_os = "linux")]
#![allow(unsafe_code)]

use std::os::fd::OwnedFd;
use std::time::{Duration, Instant};

use bytes::Bytes;
use ndn_face_shm::ShmError;
use ndn_face_shm::spsc::{RING_FDS, SpscFace, SpscHandle};
use ndn_transport::{FaceError, FaceId, Transport};

const SLOTS: u32 = 4;

fn pair(id: u64) -> (SpscFace, SpscHandle) {
    let (face, fds): (SpscFace, [OwnedFd; RING_FDS]) =
        SpscFace::create_anon_with(FaceId(id), SLOTS, 64).unwrap();
    (face, SpscHandle::from_fds(fds).unwrap())
}

fn rec(i: u8) -> Bytes {
    Bytes::from(vec![i; 8])
}

/// Fill the app's ring toward the engine, which does not read.
async fn fill_a2e(h: &SpscHandle) {
    for i in 0..SLOTS as u8 {
        h.send_bytes(rec(i)).await.unwrap();
    }
}

/// Fill the engine's ring toward the app, which does not read.
async fn fill_e2a(f: &SpscFace) {
    for i in 0..SLOTS as u8 {
        f.send_bytes(rec(i)).await.unwrap();
    }
}

/// Fork a child that only holds this process's copies of the descriptors and pauses; the caller
/// drops its own end of the peer, so the child is the peer's only holder.
fn fork_holder() -> libc::pid_t {
    // SAFETY: the child calls only async-signal-safe `pause` and never returns.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork failed");
    if pid == 0 {
        loop {
            unsafe { libc::pause() };
        }
    }
    pid
}

fn kill(pid: libc::pid_t) {
    unsafe {
        libc::kill(pid, libc::SIGKILL);
        libc::waitpid(pid, std::ptr::null_mut(), 0);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn an_app_writer_whose_reader_stalls_past_5_s_still_waits_and_then_completes() {
    let (face, h) = pair(1);
    fill_a2e(&h).await;
    let send = h.send_bytes(rec(9));
    tokio::pin!(send);
    let waited = tokio::time::timeout(Duration::from_secs(6), &mut send).await;
    assert!(
        waited.is_err(),
        "a writer whose reader stalled 6 s still waits, it ended {waited:?}"
    );
    assert_eq!(face.recv_bytes().await.unwrap(), rec(0));
    tokio::time::timeout(Duration::from_secs(2), &mut send)
        .await
        .expect("the reader read: the wait ends")
        .expect("and the record is written");
}

#[tokio::test(flavor = "current_thread")]
async fn an_engine_writer_whose_reader_stalls_past_5_s_still_waits_and_then_completes() {
    let (face, h) = pair(2);
    fill_e2a(&face).await;
    let send = face.send_bytes(rec(9));
    tokio::pin!(send);
    let waited = tokio::time::timeout(Duration::from_secs(6), &mut send).await;
    assert!(
        waited.is_err(),
        "the engine's writer still waits: {waited:?}"
    );
    assert_eq!(h.recv_bytes().await.unwrap(), rec(0));
    tokio::time::timeout(Duration::from_secs(2), &mut send)
        .await
        .expect("the reader read: the wait ends")
        .expect("and the record is written");
}

#[tokio::test(flavor = "current_thread")]
async fn the_engines_death_wakes_a_waiting_app_writer_at_once_with_peer_gone() {
    let (face, h) = pair(3);
    fill_a2e(&h).await;
    let child = fork_holder();
    drop(face);
    let send = h.send_bytes(rec(9));
    tokio::pin!(send);
    assert!(
        tokio::time::timeout(Duration::from_millis(300), &mut send)
            .await
            .is_err(),
        "the writer waits while the engine lives"
    );
    let killed = Instant::now();
    kill(child);
    let ended = tokio::time::timeout(Duration::from_secs(3), &mut send)
        .await
        .expect("the engine's death ends the wait");
    let took = killed.elapsed();
    assert!(
        matches!(ended, Err(ShmError::PeerGone)),
        "named as the peer's death: {ended:?}"
    );
    assert!(took < Duration::from_secs(1), "at once, took {took:?}");
}

#[tokio::test(flavor = "current_thread")]
async fn the_apps_death_wakes_a_waiting_engine_writer_at_once_with_a_reason() {
    let (face, h) = pair(4);
    fill_e2a(&face).await;
    let child = fork_holder();
    drop(h);
    let send = face.send_bytes(rec(9));
    tokio::pin!(send);
    assert!(
        tokio::time::timeout(Duration::from_millis(300), &mut send)
            .await
            .is_err(),
        "the writer waits while the app lives"
    );
    let killed = Instant::now();
    kill(child);
    let ended = tokio::time::timeout(Duration::from_secs(3), &mut send)
        .await
        .expect("the app's death ends the engine's wait");
    assert!(
        killed.elapsed() < Duration::from_secs(1),
        "at once, took {:?}",
        killed.elapsed()
    );
    assert!(matches!(ended, Err(FaceError::Closed)), "{ended:?}");
    let why = face.closed_reason().expect("the face says why it closed");
    assert!(why.contains("ended"), "{why}");
}

#[tokio::test(flavor = "current_thread")]
async fn a_dropped_app_wait_wrote_nothing_and_the_next_send_works() {
    let (face, h) = pair(5);
    fill_a2e(&h).await;
    let cancelled = tokio::time::timeout(Duration::from_millis(200), h.send_bytes(rec(9))).await;
    assert!(cancelled.is_err(), "the wait was dropped while it waited");
    for i in 0..SLOTS as u8 {
        assert_eq!(face.recv_bytes().await.unwrap(), rec(i));
    }
    h.send_bytes(rec(7)).await.unwrap();
    assert_eq!(
        face.recv_bytes().await.unwrap(),
        rec(7),
        "the dropped record is not in the ring, the next one is"
    );
    assert!(face.try_recv().is_none());
}

#[tokio::test(flavor = "current_thread")]
async fn a_dropped_engine_wait_wrote_nothing_and_the_next_send_works() {
    let (face, h) = pair(6);
    fill_e2a(&face).await;
    let cancelled = tokio::time::timeout(Duration::from_millis(200), face.send_bytes(rec(9))).await;
    assert!(cancelled.is_err(), "the wait was dropped while it waited");
    for i in 0..SLOTS as u8 {
        assert_eq!(h.recv_bytes().await.unwrap(), rec(i));
    }
    face.send_bytes(rec(7)).await.unwrap();
    assert_eq!(h.recv_bytes().await.unwrap(), rec(7));
    assert!(h.try_recv().is_none());
}

#[tokio::test(flavor = "current_thread")]
async fn the_user_flags_round_trip_each_way_and_the_length_stays_whole() {
    let (face, h) = pair(7);
    for flags in [0u8, 1, 0x80, 0xFF] {
        let r = Bytes::from(vec![flags; 64]);
        h.send_flagged(&r, flags).await.unwrap();
        assert_eq!(face.recv_flagged().await.unwrap(), (r.clone(), flags));
        face.send_flagged(&r, flags).await.unwrap();
        assert_eq!(h.recv_flagged().await.unwrap(), (r, flags));
    }
}

#[tokio::test(flavor = "current_thread")]
async fn a_flagged_record_on_the_forwarders_ndn_path_closes_the_face_saying_why() {
    let (face, h) = pair(8);
    h.send_flagged(&rec(1), 0x01).await.unwrap();
    assert!(matches!(face.recv_bytes().await, Err(FaceError::Closed)));
    let why = face.closed_reason().expect("a reason");
    assert!(
        why.contains("flags 0x01") && why.contains("flags 0"),
        "{why}"
    );
}
