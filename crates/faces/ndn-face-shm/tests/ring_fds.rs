//! What a ring costs in file descriptors (review F10): a host and a forwarder cap the rings they hold
//! by `RLIMIT_NOFILE`, so the numbers they use ([`FDS_PER_RING_WRITER`], [`FDS_PER_RING_READER`],
//! [`FDS_PER_RING_PLACE`], [`RingFace::fds_held`]) must be the numbers the process really pays.
//!
//! One test in its own process: it counts `/proc/self/fd`, which no other test may touch meanwhile.
#![cfg(target_os = "linux")]

use std::time::Duration;

use ndn_face_shm::{
    FDS_PER_RING_PLACE, FDS_PER_RING_READER, FDS_PER_RING_WRITER, RingConfig, RingFace,
};
use ndn_foundation_types::Name;
use ndn_transport::{FaceId, SideFeedback, Transport};

const SECRET: [u8; 32] = [0x5a; 32];
const RELAY_SECRET: [u8; 32] = [0x33; 32];

/// Descriptors this process holds now (the directory read holds one itself, the same each time).
fn open_fds() -> usize {
    std::fs::read_dir("/proc/self/fd").unwrap().count()
}

async fn settle() {
    // The control socket's accept task and the hand-over's transient descriptors finish.
    tokio::time::sleep(Duration::from_millis(300)).await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_ring_costs_the_descriptors_the_constants_and_fds_held_say() {
    let name: Name = format!("/ring-fds/{}/32=chan/32=ring/00ff", std::process::id())
        .parse()
        .unwrap();
    settle().await;
    let base = open_fds();

    let config = RingConfig {
        relay_secret: Some(RELAY_SECRET),
        ..RingConfig::default()
    };
    let writer = RingFace::offer_with(FaceId(1), &name, &SECRET, 300, &config)
        .await
        .unwrap();
    settle().await;
    let offered = open_fds() - base;
    assert_eq!(
        writer.fds_held(),
        offered,
        "fds_held() is what the process pays for the writer end"
    );
    assert!(
        offered <= FDS_PER_RING_WRITER && offered + 1 >= FDS_PER_RING_WRITER,
        "FDS_PER_RING_WRITER ({FDS_PER_RING_WRITER}) is the writer end's most (one more than its \
         first {offered}: the room waiter's descriptor, made at the first wait)"
    );

    // An audience reader: one descriptor more on the writer (its liveness link), and its own end.
    let audience = RingFace::attach(FaceId(2), &name, &SECRET).await.unwrap();
    settle().await;
    assert_eq!(audience.fds_held(), FDS_PER_RING_READER);
    assert_eq!(writer.fds_held(), offered + FDS_PER_RING_PLACE);
    assert_eq!(
        open_fds() - base,
        writer.fds_held() + audience.fds_held(),
        "the process pays the writer's and the reader's: the sum of fds_held()"
    );

    // The relay slot's forwarder is a reader like another, and the room waiter's descriptor is made
    // the first time the writer waits at a hold.
    let relay = RingFace::attach_relay(FaceId(3), &name, &SECRET, &RELAY_SECRET)
        .await
        .unwrap();
    relay.side_feedback(SideFeedback {
        hold: true,
        ..SideFeedback::default()
    });
    tokio::time::timeout(Duration::from_millis(100), writer.datagram_room())
        .await
        .expect_err("the hold is set: the writer waits");
    settle().await;
    assert_eq!(
        open_fds() - base,
        writer.fds_held() + audience.fds_held() + relay.fds_held(),
        "with the room waiter's descriptor and a second reader"
    );
    assert_eq!(
        writer.fds_held(),
        FDS_PER_RING_WRITER + 2 * FDS_PER_RING_PLACE
    );

    // The descriptors come back when the ends go.
    drop((audience, relay));
    settle().await;
    drop(writer);
    settle().await;
    assert!(
        open_fds() <= base + 1,
        "a ring that ended returns its descriptors: {} held over the {base} before",
        open_fds()
    );
}
