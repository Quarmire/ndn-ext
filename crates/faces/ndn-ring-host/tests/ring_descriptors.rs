//! The descriptors a ring costs (`FDS_PER_RING_*`, review F10), for the rings of R9: a delegated
//! ring, the holder's relay attach and a relay ring are each refused at
//! `used + cost + 64 > RLIMIT_NOFILE` and not before, and each holds no more descriptors than its
//! cost says.
//!
//! One test function in a binary of its own: `used` is the entries of `/proc/self/fd`, so nothing
//! else in the process may open a descriptor between the count and the offer.

#![cfg(target_os = "linux")]

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{Forwarder, ring_name};
use ndn_engine::side::SideId;
use ndn_face_shm::{FDS_PER_RING_PLACE, FDS_PER_RING_READER, FDS_PER_RING_WRITER};
use ndn_heap::{CarrierHost, RingRefused};
use ndn_ring_host::{EngineBinding, RingHost, RingHostConfig};

const MARGIN: u64 = 64;

/// Descriptors this process has open now, counted as the host counts them.
fn open() -> u64 {
    std::fs::read_dir("/proc/self/fd").unwrap().count() as u64
}

/// A host with `fd_limit` and, when `forwarder` is given, an engine binding.
fn host(limit: u64, forwarder: Option<&(Forwarder, ndn_transport::FaceId)>) -> Arc<RingHost> {
    Arc::new(RingHost::new(
        RingHostConfig {
            fd_limit: Some(limit),
            ..RingHostConfig::default()
        },
        forwarder.map(|(f, registrant)| EngineBinding {
            engine: f.engine.clone(),
            registrant: *registrant,
        }),
    ))
}

fn near_the_limit(refused: &Option<RingRefused>, cost: u64) {
    let Some(RingRefused::Unavailable(why)) = refused else {
        panic!("a descriptor short is refused: {refused:?}");
    };
    assert!(
        why.contains("near its file descriptor limit")
            && why.contains(&format!("holds up to {cost} descriptors")),
        "{why}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn each_seam_of_r9_costs_what_ndn_face_shm_says_and_is_refused_a_descriptor_short() {
    let forwarder = Forwarder::new().await;
    let registrant = forwarder.registrant();
    let holder = (forwarder, registrant);

    // A delegated ring: the writer's end and the relay reader's place on it.
    let cost = (FDS_PER_RING_WRITER + FDS_PER_RING_PLACE) as u64;
    let (name, _) = ring_name("fds-deleg");
    let before = open();
    let short = host(before + cost + MARGIN - 1, None);
    near_the_limit(&short.offer_delegated(&name, 9_000).await.err(), cost);
    assert_eq!(open(), before, "a refusal opens nothing");
    assert_eq!(short.budget_used(), 0);
    let fits = host(before + cost + MARGIN, None);
    let offered = fits
        .offer_delegated(&name, 9_000)
        .await
        .expect("exactly enough");
    let held = open() - before;
    assert!(held <= cost, "the ring holds {held}, the cost says {cost}");

    // The holder's relay attach: the reader's three.
    let cost = FDS_PER_RING_READER as u64;
    let route = 0x00ff_0001_u64;
    let before = open();
    let short = host(before + cost + MARGIN - 1, Some(&holder));
    let refused = short
        .attach_relay(&name, offered.secret, offered.relay_secret, route)
        .await
        .err();
    near_the_limit(&refused, cost);
    assert_eq!(open(), before, "a refusal opens nothing and binds nothing");
    assert_eq!(holder.0.engine.side().stats().rings, 0);
    let fits = host(before + cost + MARGIN, Some(&holder));
    let bound = fits
        .attach_relay(&name, offered.secret, offered.relay_secret, route)
        .await
        .expect("exactly enough");
    let held = open() - before;
    // (The app's ring is in this process too, so its place for the reader is counted here.)
    assert!(
        held <= cost + FDS_PER_RING_PLACE as u64,
        "the reader holds {held}, the cost says {cost}"
    );
    drop(bound);

    // A relay ring: the writer's end.
    let cost = FDS_PER_RING_WRITER as u64;
    let (source, node) = (holder.0.sink(9_000), holder.0.sink(9_000));
    holder
        .0
        .engine
        .side()
        .install(SideId(route + 1), source.0, node.0, Duration::from_secs(60))
        .unwrap();
    let (relay_name, _) = ring_name("fds-relay");
    let before = open();
    let short = host(before + cost + MARGIN - 1, Some(&holder));
    near_the_limit(
        &short
            .offer_relay_ring(&relay_name, route + 1, 9_000)
            .await
            .err(),
        cost,
    );
    assert_eq!(open(), before);
    assert_eq!(holder.0.engine.side().sinks(SideId(route + 1)), 1);
    let fits = host(before + cost + MARGIN, Some(&holder));
    let relay = fits
        .offer_relay_ring(&relay_name, route + 1, 9_000)
        .await
        .expect("exactly enough");
    let held = open() - before;
    assert!(held <= cost, "the ring holds {held}, the cost says {cost}");
    drop(relay);
    drop(offered);
}
