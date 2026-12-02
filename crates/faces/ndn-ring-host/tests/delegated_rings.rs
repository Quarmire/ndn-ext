//! R9 at the host (SHAPES-RING §6, `CarrierHost`'s four seams for attached apps), over **real rings**
//! and a real forwarder where the case needs one:
//!
//! * `offer_delegated`: the APP's host makes the ring pair with its two secrets, serves the control
//!   socket, binds no engine (the host may have no engine and no forwarder) and leaves the relay slot
//!   free;
//! * `attach_relay`: the HOLDER's host attaches as the ring's relay reader with the app's two secrets
//!   and binds it at its engine; dropping the guard unbinds;
//! * `offer_relay_ring`: the holder's host makes a relay ring for a remote sender's channel: its
//!   writer is a face of the host's forwarder, a pinned sink of the channel's route;
//! * `bar_route`: the holder bars the nearest face of the route for evidence.
//!
//! The node-level cases (the real dispatcher, two hosts, a link) are `tests/attach_rings.rs`.

#![cfg(target_os = "linux")]

mod common;

use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use common::{Forwarder, datagram, eventually, next, quiet, ring_name, stream, tag};
use ndn_engine::side::{SideDrop, SideId, SideOutcome};
use ndn_face_shm::ring_carrier::{bind_exclusive, control_path, served_here};
use ndn_face_shm::ring_dir::{RING_LEAF, RingDir, SocketName};
use ndn_heap::{CarrierHost, NextStep, RingItem, RingRefused};
use ndn_ring_host::{EngineBinding, RingHost, RingHostConfig};
use ndn_transport::FaceId;
use ndn_transport::side_header::{UpOp, UpRecord};

/// The app's host: no engine, no forwarder, and not `local_only` either.
fn app_host() -> Arc<RingHost> {
    Arc::new(RingHost::new(RingHostConfig::default(), None))
}

/// The holder's host: a forwarder of its own and the node's face on it, the registrant.
struct Holder {
    host: Arc<RingHost>,
    forwarder: Forwarder,
    registrant: FaceId,
}

impl Holder {
    async fn new() -> Holder {
        let forwarder = Forwarder::new().await;
        let registrant = forwarder.registrant();
        let host = Arc::new(RingHost::new(
            RingHostConfig::default(),
            Some(EngineBinding {
                engine: forwarder.engine.clone(),
                registrant,
            }),
        ));
        Holder {
            host,
            forwarder,
            registrant,
        }
    }

    fn side(&self) -> Arc<ndn_engine::side::SideTable> {
        self.forwarder.engine.side()
    }

    fn faces(&self) -> usize {
        self.forwarder.engine.faces().face_ids().len()
    }

    /// `from` sends `frame` into the forwarder as its reader would.
    fn frame(&self, from: FaceId, frame: Bytes) -> SideOutcome {
        self.side()
            .on_frame(from, frame, &self.forwarder.engine.faces())
    }

    /// A `Keep` of `route` from `sink`, as its node's would be.
    fn keep(&self, sink: FaceId, route: u64) {
        let record = Bytes::copy_from_slice(
            &UpRecord {
                id: route,
                op: UpOp::Keep,
            }
            .encode(),
        );
        self.frame(sink, record);
    }

    /// The session Data of the registrant installs the route toward `sink` for a ring bound for
    /// `route`.
    fn install_bound(&self, route: u64, sink: FaceId) {
        let binding = self.side().ring_binding(SideId(route)).expect("bound");
        self.side()
            .install_live(
                SideId(route),
                binding.registrant,
                sink,
                Duration::from_secs(30),
                &self.forwarder.engine.faces(),
            )
            .expect("the registrant's Data installs the route");
    }
}

// ---- offer_delegated ----

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_delegated_ring_is_made_by_a_host_with_no_engine_and_no_forwarder() {
    for local_only in [false, true] {
        let host = RingHost::new(
            RingHostConfig {
                local_only,
                ..RingHostConfig::default()
            },
            None,
        );
        let (name, _) = ring_name("deleg");
        let offered = host
            .offer_delegated(&name, 9_000)
            .await
            .unwrap_or_else(|e| panic!("local_only {local_only}: a delegated ring is made: {e}"));
        assert_ne!(offered.secret, [0; 32]);
        assert_ne!(offered.relay_secret, [0; 32]);
        assert_ne!(offered.secret, offered.relay_secret, "two secrets");
        assert!(served_here(&name).unwrap(), "its control socket is served");
        assert!(host.budget_used() > 0);
        let ring = host.ring(&name).expect("the host knows its ring");
        assert_eq!(ring.engine_face(), None, "no engine reads it");
        let view = ring.relay_view().expect("it has a relay slot");
        assert!(!view.attached(), "and the slot is free for the holder");
        assert_eq!(offered.carrier.datagram_max(), 9_000);
        assert!(offered.carrier.has_stream());
        // `offer_ring` (a channel the node holds itself) is still refused by a host that no
        // forwarder serves, unless it is local-only: delegated mode is not a way around that.
        let (other, id) = ring_name("deleg-own");
        let own = host.offer_ring(&other, id, 9_000).await;
        assert_eq!(own.is_ok(), local_only, "{:?}", own.err());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_delegated_ring_binds_no_engine_even_where_the_host_has_one() {
    let holder = Holder::new().await;
    let faces = holder.faces();
    let (name, _) = ring_name("deleg-no-bind");
    let offered = holder
        .host
        .offer_delegated(&name, 9_000)
        .await
        .expect("a delegated ring");
    assert_eq!(holder.side().stats().rings, 0, "nothing is bound");
    assert_eq!(holder.faces(), faces, "and no face was added");
    assert_eq!(holder.host.ring(&name).unwrap().engine_face(), None);
    assert!(
        !holder
            .host
            .ring(&name)
            .unwrap()
            .relay_view()
            .unwrap()
            .attached()
    );
    drop(offered);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_delegated_offer_says_what_it_cannot_do_and_clamps_the_frame() {
    let host = app_host();
    let (name, _) = ring_name("deleg-twice");
    let offered = host.offer_delegated(&name, 9_000).await.unwrap();
    let twice = host.offer_delegated(&name, 9_000).await.err();
    assert!(
        matches!(&twice, Some(RingRefused::Unavailable(why)) if why.contains("already serves")),
        "a ring is offered once: {twice:?}"
    );
    assert_eq!(twice.unwrap().next(), NextStep::FixLocal);

    let (big, _) = ring_name("deleg-big");
    let clamped = host.offer_delegated(&big, 100_000).await.unwrap();
    assert_eq!(clamped.carrier.datagram_max(), 9_000, "9,000 is the most");
    let (small, _) = ring_name("deleg-small");
    let least = host.offer_delegated(&small, 10).await.unwrap();
    assert_eq!(least.carrier.datagram_max(), 36, "a frame has a header");

    // The host's budget is the host's: spent, the next is refused with the words, and a ring
    // that closes gives its capacity back.
    let tight = RingHost::new(
        RingHostConfig {
            budget: 10_000_000,
            ..RingHostConfig::default()
        },
        None,
    );
    let (first, _) = ring_name("deleg-budget-1");
    let held = tight.offer_delegated(&first, 9_000).await.unwrap();
    let (second, _) = ring_name("deleg-budget-2");
    let refused = tight.offer_delegated(&second, 9_000).await.err();
    assert!(
        matches!(&refused, Some(RingRefused::Unavailable(why))
            if why.contains("ring budget is spent") && why.contains("RingHostConfig::budget")),
        "{refused:?}"
    );
    assert!(!served_here(&second).unwrap(), "and serves nothing of it");
    drop(held);
    eventually("the capacity is given back", 5, || tight.budget_used() == 0).await;
    tight
        .offer_delegated(&second, 9_000)
        .await
        .expect("room again");

    host.close();
    let (late, _) = ring_name("deleg-closed");
    let closed = host.offer_delegated(&late, 9_000).await.err();
    assert!(
        matches!(&closed, Some(RingRefused::Unavailable(why)) if why.contains("was closed")),
        "{closed:?}"
    );
    drop(offered);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dropping_the_last_handle_on_the_carrier_ends_both_lanes_and_closes_the_ring() {
    let host = app_host();
    let reader_host = app_host();
    let (name, id) = ring_name("deleg-end");
    let offered = host.offer_delegated(&name, 9_000).await.unwrap();
    let reader = reader_host
        .attach_ring(&name, offered.secret)
        .await
        .expect("the audience secret attaches")
        .reader;
    let carrier = Arc::clone(&offered.carrier);
    let spare = Arc::clone(&carrier);
    // Both classes go through the one carrier.
    carrier.try_send_datagram(datagram(id, 64, 1)).unwrap();
    carrier.receiver_added(id);
    carrier.send_stream(stream(id, 64, 2)).await.unwrap();
    assert_eq!(
        next(&*reader, false, 5).await,
        RingItem::Frame(datagram(id, 64, 1))
    );
    assert_eq!(
        next(&*reader, true, 5).await,
        RingItem::Frame(stream(id, 64, 2))
    );

    // One handle is dropped: the ring lives for the other.
    drop(offered);
    drop(carrier);
    assert!(
        quiet(&*reader, false, 300).await && quiet(&*reader, true, 100).await,
        "the ring is the channel's until the last handle goes"
    );
    assert!(served_here(&name).unwrap());
    drop(spare);
    assert!(
        matches!(next(&*reader, false, 5).await, RingItem::End { .. }),
        "the datagram lane ends"
    );
    assert!(
        matches!(next(&*reader, true, 5).await, RingItem::End { .. }),
        "and so does the stream lane"
    );
    eventually(
        "the socket is removed and the capacity given back",
        5,
        || !served_here(&name).unwrap() && host.budget_used() == 0,
    )
    .await;
    assert!(host.ring(&name).is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_delegated_rings_welcome_names_the_channel_and_waits_for_the_reader_in_either_order() {
    let host = app_host();
    let reader_host = app_host();
    for (author_first, tagname) in [(true, "deleg-author-first"), (false, "deleg-reader-first")] {
        let (name, id) = ring_name(tagname);
        let offered = host.offer_delegated(&name, 9_000).await.unwrap();
        let carrier = &offered.carrier;
        assert_eq!(host.ring(&name).unwrap().route(), 0, "no channel yet");
        let welcome = stream(id, 80, 5);
        let attach = || async {
            reader_host
                .attach_ring(&name, offered.secret)
                .await
                .unwrap()
                .reader
        };
        let (reader, waited) = if author_first {
            carrier.receiver_added(id);
            let sent = {
                let (carrier, welcome) = (Arc::clone(carrier), welcome.clone());
                tokio::spawn(async move { carrier.send_stream(welcome).await.unwrap() })
            };
            tokio::time::sleep(Duration::from_millis(300)).await;
            assert!(!sent.is_finished(), "the welcome waits for its reader");
            let reader = attach().await;
            let start = Instant::now();
            tokio::time::timeout(Duration::from_secs(3), sent)
                .await
                .expect("the attach opened the gate")
                .unwrap();
            (reader, start.elapsed())
        } else {
            let reader = attach().await;
            tokio::time::sleep(Duration::from_millis(60)).await;
            let start = Instant::now();
            carrier.receiver_added(id);
            carrier.send_stream(welcome.clone()).await.unwrap();
            (reader, start.elapsed())
        };
        assert!(
            waited < Duration::from_millis(300),
            "author_first {author_first}: the welcome was held {waited:?} for a reader that was there"
        );
        assert_eq!(
            host.ring(&name).unwrap().route(),
            id,
            "the welcome names it"
        );
        assert_eq!(next(&*reader, true, 5).await, RingItem::Frame(welcome));
        assert_eq!(host.ring(&name).unwrap().unrouted(), 0);
    }
}

/// The holder attaches to an app's ring as its **witness** at `CHAN_OPEN`, a moment before the
/// first remote receiver's ask is answered: the witness is no receiver, so the welcome the ask
/// queues waits for its own receiver, as it would with no witness. (A plain attach is credited as
/// the receiver that came, and the same welcome goes at once: the control case.) The first remote
/// receiver's welcome used to be written before its route was up, and dropped.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_holders_witness_is_no_receiver_that_came_and_does_not_open_the_welcome_gate() {
    let app = app_host();
    let holder_host = app_host();
    for (witness, tagname) in [(true, "deleg-witness"), (false, "deleg-plain-attach")] {
        let (name, id) = ring_name(tagname);
        let offered = app.offer_delegated(&name, 9_000).await.unwrap();
        let carrier = &offered.carrier;
        let first = if witness {
            holder_host.attach_witness(&name, offered.secret).await
        } else {
            holder_host.attach_ring(&name, offered.secret).await
        }
        .expect("the holder attaches")
        .reader;
        assert_eq!(
            app.ring(&name).unwrap().attaches(),
            u64::from(!witness),
            "a witness is not counted as an attach, a plain reader is"
        );
        tokio::time::sleep(Duration::from_millis(60)).await;
        carrier.receiver_added(id);
        let welcome = stream(id, 80, 5);
        let sent = {
            let (carrier, welcome) = (Arc::clone(carrier), welcome.clone());
            tokio::spawn(async move { carrier.send_stream(welcome).await.unwrap() })
        };
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(
            sent.is_finished(),
            !witness,
            "witness {witness}: the welcome {} for its receiver",
            if witness {
                "waits"
            } else {
                "went without waiting"
            }
        );
        if witness {
            // The receiver the welcome is for attaches: the gate opens.
            let receiver = holder_host
                .attach_ring(&name, offered.secret)
                .await
                .unwrap()
                .reader;
            tokio::time::timeout(Duration::from_secs(3), sent)
                .await
                .expect("its receiver opened the gate")
                .unwrap();
            assert_eq!(next(&*receiver, true, 5).await, RingItem::Frame(welcome));
        }
        drop(first);
    }
}

// ---- attach_relay ----

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_holders_host_binds_the_apps_ring_as_its_relay_reader_and_dropping_the_guard_unbinds() {
    let app = app_host();
    let holder = Holder::new().await;
    let (name, id) = ring_name("relay");
    let offered = app.offer_delegated(&name, 9_000).await.unwrap();
    let sink = holder.forwarder.sink(9_000);
    let faces = holder.faces();
    let view = app.ring(&name).unwrap().relay_view().unwrap();

    let bound = holder
        .host
        .attach_relay(&name, offered.secret, offered.relay_secret, id)
        .await
        .expect("both secrets bind the ring");
    let binding = holder
        .side()
        .ring_binding(SideId(id))
        .expect("bound for the channel's id");
    assert_eq!(binding.registrant, holder.registrant);
    assert_eq!(holder.faces(), faces + 1, "the relay reader's face");
    eventually("the relay slot is held", 5, || view.attached()).await;

    // The forwarder carries what the app writes to the route's sink: both classes, once each.
    // The route toward the sink is the registrant's Data's.
    holder.install_bound(id, sink.0);
    let carrier = &offered.carrier;
    carrier.receiver_added(id);
    holder.keep(sink.0, id);
    carrier.try_send_datagram(datagram(id, 64, 1)).unwrap();
    carrier.send_stream(stream(id, 64, 2)).await.unwrap();
    eventually("both frames reached the sink", 5, || {
        sink.1.got.lock().unwrap().len() >= 2
    })
    .await;
    let got: Vec<u8> = sink.1.got.lock().unwrap().iter().map(tag).collect();
    assert!(got.contains(&1) && got.contains(&2), "{got:?}");
    assert_eq!(got.len(), 2, "each frame once");

    // The guard dropped: the binding and its face go, the relay slot is free again, and the ring
    // is the app's still.
    drop(bound);
    eventually("the binding and the face went", 5, || {
        holder.side().ring_binding(SideId(id)).is_none() && holder.faces() == faces
    })
    .await;
    assert_eq!(holder.side().stats().rings, 0);
    eventually("the relay slot is free", 5, || !view.attached()).await;
    assert!(served_here(&name).unwrap(), "the ring is not the holder's");
    let again = holder
        .host
        .attach_relay(&name, offered.secret, offered.relay_secret, id + 1)
        .await
        .expect("a free slot binds again");
    drop(again);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_ring_that_ends_takes_its_binding_with_it_and_the_guard_drops_quietly() {
    let app = app_host();
    let holder = Holder::new().await;
    let (name, id) = ring_name("relay-ends");
    let offered = app.offer_delegated(&name, 9_000).await.unwrap();
    let bound = holder
        .host
        .attach_relay(&name, offered.secret, offered.relay_secret, id)
        .await
        .unwrap();
    let faces = holder.faces();
    drop(offered);
    eventually("the forwarder read the end and left", 5, || {
        holder.side().ring_binding(SideId(id)).is_none() && holder.faces() == faces - 1
    })
    .await;
    drop(bound);
    assert_eq!(holder.side().stats().rings, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_relay_attach_is_refused_as_an_attach_is_and_leaves_nothing_behind() {
    let app = app_host();
    let holder = Holder::new().await;
    let (name, id) = ring_name("relay-refusals");
    let offered = app.offer_delegated(&name, 9_000).await.unwrap();
    let view = app.ring(&name).unwrap().relay_view().unwrap();
    let faces = holder.faces();

    // No such ring here: the app is on another host, or has ended.
    let (elsewhere, _) = ring_name("relay-elsewhere");
    assert_eq!(
        holder
            .host
            .attach_relay(&elsewhere, [1; 32], [2; 32], id)
            .await
            .err(),
        Some(RingRefused::NotHere)
    );
    // A secret that is not the ring's.
    assert_eq!(
        holder
            .host
            .attach_relay(&name, [9; 32], offered.relay_secret, id)
            .await
            .err(),
        Some(RingRefused::Refused)
    );
    // The audience secret is not the relay's: the owner's words, verbatim, are the answer.
    let wrong = holder
        .host
        .attach_relay(&name, offered.secret, offered.secret, id)
        .await
        .err();
    assert!(
        matches!(&wrong, Some(RingRefused::Declined(why)) if why.contains("relay")),
        "{wrong:?}"
    );
    assert!(!view.attached(), "nothing took the slot");
    assert_eq!(
        (holder.faces(), holder.side().stats().rings),
        (faces, 0),
        "and nothing was added to the forwarder"
    );

    // A route the table has bound already is refused before the owner is asked.
    let first = holder
        .host
        .attach_relay(&name, offered.secret, offered.relay_secret, id)
        .await
        .unwrap();
    // The slot is taken: a second forwarder (another holder) is the owner's refusal, and its words
    // are kept.
    let (other, _) = ring_name("relay-second");
    let second_ring = app.offer_delegated(&other, 9_000).await.unwrap();
    let rival = Holder::new().await;
    let taken = rival
        .host
        .attach_relay(&name, offered.secret, offered.relay_secret, id)
        .await
        .err();
    assert!(
        matches!(&taken, Some(RingRefused::Declined(why)) if why.contains("relay slot")),
        "{taken:?}"
    );
    assert_eq!(rival.side().stats().rings, 0, "the rival bound nothing");
    assert_eq!(taken.unwrap().next(), NextStep::RetryLater);
    let refused = holder
        .host
        .attach_relay(&other, second_ring.secret, second_ring.relay_secret, id)
        .await
        .err();
    assert!(
        matches!(&refused, Some(RingRefused::Unavailable(why))
            if why.contains("forwarder refused the ring's binding")),
        "the id is bound: {refused:?}"
    );
    assert!(
        !app.ring(&other).unwrap().relay_view().unwrap().attached(),
        "the table's refusal came before the owner's slot was taken"
    );
    assert_eq!(holder.side().stats().rings, 1);
    drop(first);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_host_with_no_forwarder_cannot_bind_a_relay_and_says_so() {
    let app = app_host();
    let (name, id) = ring_name("relay-no-engine");
    let offered = app.offer_delegated(&name, 9_000).await.unwrap();
    // The app's own host has no engine: it cannot be the holder's.
    let refused = app
        .attach_relay(&name, offered.secret, offered.relay_secret, id)
        .await
        .err();
    let Some(RingRefused::Unavailable(why)) = &refused else {
        panic!("{refused:?}");
    };
    assert!(
        why.contains("EngineBinding") && why.contains("relay"),
        "{why}"
    );
    assert_eq!(refused.unwrap().next(), NextStep::FixLocal);
    assert!(
        !app.ring(&name).unwrap().relay_view().unwrap().attached(),
        "the slot is untouched"
    );

    let holder = Holder::new().await;
    holder.host.close();
    let closed = holder
        .host
        .attach_relay(&name, offered.secret, offered.relay_secret, id)
        .await
        .err();
    assert!(
        matches!(&closed, Some(RingRefused::Unavailable(why)) if why.contains("was closed")),
        "{closed:?}"
    );
}

/// An owner that accepts and says nothing is not waited for past the ring-attach bound.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_relay_attach_never_waits_past_a_second_for_a_silent_owner() {
    let holder = Holder::new().await;
    let (name, id) = ring_name("relay-silent");
    let dir = RingDir::open(RING_LEAF, true).unwrap().unwrap();
    let file = control_path(&name).unwrap();
    let file = SocketName::new(file.file_name().unwrap().to_str().unwrap()).unwrap();
    let _listener = bind_exclusive(&dir, &file).unwrap();
    let ino = dir.ino(&file).unwrap();
    let start = Instant::now();
    let refused = holder
        .host
        .attach_relay(&name, [1; 32], [2; 32], id)
        .await
        .err();
    let took = start.elapsed();
    dir.remove_if(&file, ino);
    assert_eq!(
        refused,
        Some(RingRefused::NotHere),
        "a silent owner is not serving"
    );
    assert!(took < Duration::from_millis(2_500), "waited {took:?}");
    assert_eq!(holder.side().stats().rings, 0);
}

// ---- offer_relay_ring ----

/// A route of a remote sender at the holder: `source` (a link face) feeds `node` (the holder's
/// node), as the session Data's `SideRoute` installed it.
struct Remote {
    source: (FaceId, Arc<common::SinkState>),
    node: (FaceId, Arc<common::SinkState>),
    route: u64,
}

impl Remote {
    fn on(holder: &Holder, tagname: &str) -> Remote {
        let (_, route) = ring_name(tagname);
        let source = holder.forwarder.sink(9_000);
        let node = holder.forwarder.sink(9_000);
        holder
            .side()
            .install(SideId(route), source.0, node.0, Duration::from_secs(60))
            .unwrap();
        Remote {
            source,
            node,
            route,
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_relay_ring_fans_a_remote_senders_frames_into_both_lanes_for_every_local_reader() {
    let holder = Holder::new().await;
    let readers = app_host();
    let remote = Remote::on(&holder, "relay-ring");
    let (name, _) = ring_name("relay-ring-name");
    let faces = holder.faces();
    let relay = holder
        .host
        .offer_relay_ring(&name, remote.route, 9_000)
        .await
        .expect("a relay ring");
    assert_ne!(relay.secret, [0; 32]);
    assert!(served_here(&name).unwrap());
    assert_eq!(holder.faces(), faces + 1, "the ring's writer is a face");
    let side = holder.side();
    assert_eq!(side.sinks(SideId(remote.route)), 2, "the node and the ring");
    let listed = side.list();
    let info = listed.iter().find(|r| r.id == remote.route).unwrap();
    assert!(
        info.sinks.iter().any(|s| s.pinned),
        "the ring is a pinned sink: it lapses with its face, never by ttl"
    );

    let a = readers
        .attach_ring(&name, relay.secret)
        .await
        .expect("the audience secret attaches")
        .reader;
    let b = readers
        .attach_ring(&name, relay.secret)
        .await
        .unwrap()
        .reader;
    let sent = [
        datagram(remote.route, 80, 1),
        stream(remote.route, 80, 2),
        datagram(remote.route, 80, 3),
        stream(remote.route, 80, 4),
    ];
    for frame in &sent {
        let outcome = holder.frame(remote.source.0, frame.clone());
        assert!(
            matches!(
                outcome,
                SideOutcome::Routed {
                    sinks: 2,
                    delivered: 2,
                    ..
                }
            ),
            "{outcome:?}"
        );
    }
    for reader in [&a, &b] {
        for (stream_lane, want) in [(false, [1u8, 3]), (true, [2u8, 4])] {
            for tagged in want {
                let RingItem::Frame(frame) = next(&**reader, stream_lane, 5).await else {
                    panic!("a frame");
                };
                assert_eq!(tag(&frame), tagged);
                assert!(sent.contains(&frame), "byte for byte");
            }
        }
    }
    assert_eq!(
        remote.node.1.got.lock().unwrap().len(),
        4,
        "the node got them too"
    );

    // A frame of another id from the route's source is not routed, so not into the ring.
    let foreign = holder.frame(remote.source.0, datagram(remote.route ^ 1, 80, 9));
    assert!(matches!(foreign, SideOutcome::Dropped(_)), "{foreign:?}");
    assert!(quiet(&*a, false, 200).await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_relay_ring_has_thirty_one_audience_places_and_goes_with_its_guard() {
    let holder = Holder::new().await;
    let readers = app_host();
    let remote = Remote::on(&holder, "relay-ring-31");
    let (name, _) = ring_name("relay-ring-31-name");
    let relay = holder
        .host
        .offer_relay_ring(&name, remote.route, 9_000)
        .await
        .unwrap();
    let mut attached = Vec::new();
    for i in 0..31 {
        attached.push(
            readers
                .attach_ring(&name, relay.secret)
                .await
                .unwrap_or_else(|e| panic!("audience reader {i}: {e}")),
        );
    }
    let full = readers.attach_ring(&name, relay.secret).await.err();
    assert!(
        matches!(&full, Some(RingRefused::Declined(why)) if why.contains("no free reader slots")),
        "the 32nd is declined with the owner's words: {full:?}"
    );
    assert_eq!(
        readers.attach_ring(&name, [0xAA; 32]).await.err(),
        Some(RingRefused::Refused)
    );

    let side = holder.side();
    let faces = holder.faces();
    drop(relay);
    eventually("the writer's face and the pinned sink went", 5, || {
        side.sinks(SideId(remote.route)) == 1 && holder.faces() == faces - 1
    })
    .await;
    for reader in &attached {
        assert!(
            matches!(next(&*reader.reader, false, 5).await, RingItem::End { .. }),
            "the readers read the ring's end"
        );
        assert!(matches!(
            next(&*reader.reader, true, 5).await,
            RingItem::End { .. }
        ));
    }
    eventually("and the socket and capacity went", 5, || {
        !served_here(&name).unwrap() && holder.host.budget_used() == 0
    })
    .await;
    assert_eq!(side.sinks(SideId(remote.route)), 1, "the node's sink stays");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_relay_ring_is_refused_with_words_and_leaves_nothing_behind() {
    let holder = Holder::new().await;
    let remote = Remote::on(&holder, "relay-ring-refused");
    let (name, _) = ring_name("relay-ring-refused-name");
    let faces = holder.faces();

    // No route for the channel: the session has not passed the forwarder.
    let none = holder
        .host
        .offer_relay_ring(&name, remote.route ^ 7, 9_000)
        .await
        .err();
    let Some(RingRefused::Unavailable(why)) = &none else {
        panic!("{none:?}");
    };
    assert!(why.contains("no route"), "{why}");
    assert_eq!(none.unwrap().next(), NextStep::FixLocal);
    assert!(!served_here(&name).unwrap());

    // The ring's name is served already: the face that was made is taken out again.
    let first = holder
        .host
        .offer_relay_ring(&name, remote.route, 9_000)
        .await
        .unwrap();
    let twice = holder
        .host
        .offer_relay_ring(&name, remote.route, 9_000)
        .await
        .err();
    assert!(
        matches!(&twice, Some(RingRefused::Unavailable(_))),
        "{twice:?}"
    );
    assert_eq!(holder.faces(), faces + 1, "the second left no face");
    assert_eq!(holder.side().sinks(SideId(remote.route)), 2);
    drop(first);

    // A host with no forwarder makes no relay ring.
    let app = app_host();
    let refused = app.offer_relay_ring(&name, remote.route, 9_000).await.err();
    assert!(
        matches!(&refused, Some(RingRefused::Unavailable(why)) if why.contains("EngineBinding")),
        "{refused:?}"
    );

    // The budget and a closed host.
    let tight = RingHost::new(
        RingHostConfig {
            budget: 1_000_000,
            ..RingHostConfig::default()
        },
        Some(EngineBinding {
            engine: holder.forwarder.engine.clone(),
            registrant: holder.registrant,
        }),
    );
    let over = tight
        .offer_relay_ring(&name, remote.route, 9_000)
        .await
        .err();
    assert!(
        matches!(&over, Some(RingRefused::Unavailable(why)) if why.contains("ring budget is spent")),
        "{over:?}"
    );
    holder.host.close();
    let closed = holder
        .host
        .offer_relay_ring(&name, remote.route, 9_000)
        .await
        .err();
    assert!(
        matches!(&closed, Some(RingRefused::Unavailable(why)) if why.contains("was closed")),
        "{closed:?}"
    );
}

/// The stream lane of a relay ring waits for its readers as a link's does, and the writer demotes
/// one that stops reading after 1 s (`RING_RELAY_HOLD_MAX`, under the origin ring's 2 s), told: the
/// source here is an app's ring, whose stream lane the forwarder runs.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_relay_rings_writer_demotes_a_reader_that_stops_reading_within_its_bound() {
    let app = app_host();
    let readers = app_host();
    let holder = Holder::new().await;
    let (origin, route) = ring_name("relay-hold-origin");
    let offered = app.offer_delegated(&origin, 9_000).await.unwrap();
    let _bound = holder
        .host
        .attach_relay(&origin, offered.secret, offered.relay_secret, route)
        .await
        .unwrap();
    let node = holder.forwarder.sink(9_000);
    holder.install_bound(route, node.0);
    let (name, _) = ring_name("relay-hold-ring");
    let relay = holder
        .host
        .offer_relay_ring(&name, route, 9_000)
        .await
        .unwrap();
    let stalled = readers
        .attach_ring(&name, relay.secret)
        .await
        .unwrap()
        .reader;
    let reading = readers
        .attach_ring(&name, relay.secret)
        .await
        .unwrap()
        .reader;
    let carrier = Arc::clone(&offered.carrier);
    carrier.receiver_added(route);
    holder.keep(node.0, route);

    // 100 stream frames: the lane holds 32, so the stalled reader holds the writer until it is
    // demoted; the other reads all of them in order.
    let writer = {
        let carrier = Arc::clone(&carrier);
        tokio::spawn(async move {
            for n in 0..100u8 {
                carrier.send_stream(stream(route, 64, n)).await.unwrap();
            }
        })
    };
    let start = Instant::now();
    for n in 0..100u8 {
        let RingItem::Frame(frame) = next(&*reading, true, 10).await else {
            panic!("frame {n}");
        };
        assert_eq!(tag(&frame), n, "in order, none missing");
    }
    let took = start.elapsed();
    writer.await.unwrap();
    assert!(
        took >= Duration::from_millis(900),
        "the writer waited for the reader that holds it: {took:?}"
    );
    assert!(
        took < Duration::from_millis(1_900),
        "and demoted it at its 1 s bound, not the origin ring's 2 s: {took:?}"
    );
    let mut gap = None;
    for _ in 0..200 {
        match next(&*stalled, true, 5).await {
            RingItem::Gap { missed, why } => {
                gap = Some((missed, why));
                break;
            }
            RingItem::Frame(_) => {}
            RingItem::End { .. } => break,
        }
    }
    let (missed, why) = gap.expect("the demoted reader is told what it lost");
    assert!(missed > 0 && why.contains("demoted"), "{missed} {why}");
}

// ---- bar_route ----

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bar_route_bars_the_nearest_face_of_the_route_once_and_says_when_it_cannot() {
    let holder = Holder::new().await;
    let remote = Remote::on(&holder, "bar");
    let side = holder.side();
    let now = side.now();
    assert!(!side.is_quarantined(remote.source.0, now));

    holder.host.bar_route(remote.route).await.expect("barred");
    assert!(
        side.is_quarantined(remote.source.0, side.now()),
        "the face the frames arrive over"
    );
    assert!(
        !side.is_quarantined(remote.node.0, side.now()),
        "and no other"
    );
    let after = holder.frame(remote.source.0, datagram(remote.route, 80, 1));
    assert_eq!(after, SideOutcome::Dropped(SideDrop::Quarantined));

    // The same incident reported twice is one bar, not a doubling.
    let ends = side.quarantined();
    holder.host.bar_route(remote.route).await.unwrap();
    assert_eq!(side.quarantined(), ends);

    // A route that is gone, and a host with no forwarder.
    assert_eq!(
        holder.host.bar_route(remote.route ^ 3).await.err(),
        Some(RingRefused::NotHere)
    );
    let app = app_host();
    let refused = app.bar_route(remote.route).await.err();
    let Some(RingRefused::Unavailable(why)) = &refused else {
        panic!("{refused:?}");
    };
    assert!(why.contains("EngineBinding"), "{why}");
    assert_eq!(refused.unwrap().next(), NextStep::FixLocal);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bar_route_of_a_delegated_channel_bars_the_apps_ring_face() {
    let app = app_host();
    let holder = Holder::new().await;
    let (name, id) = ring_name("bar-ring");
    let offered = app.offer_delegated(&name, 9_000).await.unwrap();
    let _bound = holder
        .host
        .attach_relay(&name, offered.secret, offered.relay_secret, id)
        .await
        .unwrap();
    let sink = holder.forwarder.sink(9_000);
    holder.install_bound(id, sink.0);
    let ring_face = holder.side().ring_binding(SideId(id)).unwrap().ring;
    holder.host.bar_route(id).await.unwrap();
    assert!(holder.side().is_quarantined(ring_face, holder.side().now()));
}
