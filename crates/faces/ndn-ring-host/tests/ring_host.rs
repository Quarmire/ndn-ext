//! SHAPES-RING stage 4, host level: a `RingHost` over **real rings** (`ndn-face-shm`'s broadcast
//! ring pair, control sockets in the user's `$XDG_RUNTIME_DIR/ndn/ring/`), with a real forwarder
//! where the case needs one. The node-level cases (two `Node`s) are `tests/node_rings.rs`.
//!
//! Another uid: a second user cannot be made without root, and a user namespace does not help (the
//! owner reads `SO_PEERCRED`, which is translated into its own namespace). The case that needs it
//! (`an_attach_by_another_uid_is_declined`) therefore runs a **stand-in owner** that speaks the
//! hand-over as the real owner does for a peer of another user (the real mutual authentication,
//! then the refusal frame with the owner's words), and asserts what the host makes of it. The real
//! owner's refusal and its text are `ndn-face-shm`'s own test
//! (`a_reader_of_another_user_is_told_why_and_given_nothing_whatever_it_proved`, which sets the
//! owner's uid to another number: what the owner compares the peer's credentials with).

#![cfg(target_os = "linux")]

mod common;

use std::io::{Read, Write};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use bytes::Bytes;
use common::{Forwarder, datagram, eventually, next, ring_name, stream, tag};
use ndn_engine::side::SideId;
use ndn_face_shm::ring_carrier::{bind_exclusive, capability_token, control_path, served_here};
use ndn_face_shm::ring_dir::{RING_LEAF, RingDir, SocketName};
use ndn_face_shm::{RingStats, RingTiming};
use ndn_heap::{CarrierHost, CarrierRefused, Name, RingItem, RingOffered, RingRefused};
use ndn_ring_host::{EngineBinding, INGRESS_BASE, RingHost, RingHostConfig};
use ndn_transport::side_header::{UpOp, UpRecord};

const SECRET_NAME: &str = "ring";

fn host() -> Arc<RingHost> {
    Arc::new(RingHost::new(
        RingHostConfig {
            local_only: true,
            ..RingHostConfig::default()
        },
        None,
    ))
}

async fn offer(host: &RingHost, tag: &str) -> (Name, u64, RingOffered) {
    let (name, id) = ring_name(tag);
    let offered = host
        .offer_ring(&name, id, 9_000)
        .await
        .unwrap_or_else(|e| panic!("{tag}: the ring was offered: {e}"));
    (name, id, offered)
}

fn stats_of(host: &RingHost, name: &Name) -> RingStats {
    host.ring(name).expect("the ring is live").stats()
}

// ---- the plain life of a ring ----

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_host_offers_a_ring_and_a_local_reader_reads_both_lanes_then_its_end() {
    let host = host();
    let (name, id, offered) = offer(&host, SECRET_NAME).await;
    assert_ne!(offered.secret, [0; 32], "the ring has a secret");
    assert!(offered.carrier.has_stream());
    assert_eq!(offered.carrier.stream_frame_max(), 131_072);
    assert_eq!(offered.carrier.datagram_max_for(id), 9_000);

    // A reader of another ring's secret is refused; the right one attaches.
    assert_eq!(
        host.attach_ring(&name, [9; 32]).await.err(),
        Some(RingRefused::Refused)
    );
    let a = host
        .attach_ring(&name, offered.secret)
        .await
        .expect("attached");
    let b = host
        .attach_ring(&name, offered.secret)
        .await
        .expect("attached");
    assert!(
        a.ingress >= INGRESS_BASE && b.ingress >= INGRESS_BASE,
        "{:x}",
        a.ingress
    );
    assert_ne!(a.ingress, b.ingress, "one ingress for each ring attached");

    let dgram = datagram(id, 64, 3);
    let strm = stream(id, 64, 4);
    offered.carrier.try_send_datagram(dgram.clone()).unwrap();
    offered.carrier.send_stream(strm.clone()).await.unwrap();
    for reader in [&a.reader, &b.reader] {
        assert_eq!(
            next(&**reader, false, 5).await,
            RingItem::Frame(dgram.clone())
        );
        assert_eq!(
            next(&**reader, true, 5).await,
            RingItem::Frame(strm.clone())
        );
    }

    // The carrier going away is the writer's clean end, on both lanes, and the ring is gone.
    drop(offered);
    for reader in [&a.reader, &b.reader] {
        assert!(matches!(
            next(&**reader, false, 5).await,
            RingItem::End { clean: true }
        ));
        assert!(matches!(
            next(&**reader, true, 5).await,
            RingItem::End { .. }
        ));
        assert!(
            matches!(next(&**reader, false, 5).await, RingItem::End { .. }),
            "and it stays ended"
        );
    }
    assert!(host.ring(&name).is_none());
    assert_eq!(
        host.attach_ring(&name, [1; 32]).await.err(),
        Some(RingRefused::NotHere),
        "a ring that ended is served here no more"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn closing_the_host_ends_its_rings_whoever_still_holds_their_carriers() {
    let host = host();
    let (name, id, offered) = offer(&host, "close").await;
    let reader = host.attach_ring(&name, offered.secret).await.unwrap();
    host.close();
    assert!(matches!(
        next(&*reader.reader, false, 5).await,
        RingItem::End { clean: true }
    ));
    assert_eq!(
        offered.carrier.try_send_datagram(datagram(id, 64, 1)),
        Err(CarrierRefused::Closed)
    );
    assert_eq!(
        offered.carrier.send_stream(stream(id, 64, 1)).await,
        Err(CarrierRefused::Closed)
    );
    let refused = host.offer_ring(&name, id, 9_000).await.err();
    assert!(
        matches!(&refused, Some(RingRefused::Unavailable(why)) if why.contains("closed")),
        "a closed host offers no ring: {refused:?}"
    );
}

// ---- attach, refused ----

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_attach_from_another_host_is_not_here_and_costs_one_connect() {
    let host = host();
    let ring_dir = RingDir::open(RING_LEAF, true).unwrap().unwrap();
    let entries = || {
        // `ndn/`: the ring directory itself holds the sockets of the tests running beside this.
        let probe = SocketName::new("probe.sock").unwrap();
        let ndn = ring_dir.shown_path(&probe);
        std::fs::read_dir(ndn.parent().and_then(std::path::Path::parent).unwrap())
            .unwrap()
            .count()
    };

    // Nobody here serves the ring: there is no socket to connect to, so no connect at all, no
    // socket is made for the attach, and the answer is at once.
    let (name, _) = ring_name("elsewhere");
    assert!(!served_here(&name).unwrap());
    let before = entries();
    let start = Instant::now();
    assert_eq!(
        host.attach_ring(&name, [3; 32]).await.err(),
        Some(RingRefused::NotHere)
    );
    assert!(
        start.elapsed() < Duration::from_millis(300),
        "{:?}",
        start.elapsed()
    );
    assert_eq!(
        entries(),
        before,
        "an attach makes nothing in the ring directory"
    );

    // A socket a crashed owner left: one connect, refused, and the answer is at once (not the
    // two seconds of the attach's own retry loop for an owner that is not accepting yet).
    let (stale, _) = ring_name("stale");
    let sock = control_path(&stale).unwrap();
    let file = SocketName::new(sock.file_name().unwrap().to_str().unwrap()).unwrap();
    let listener = bind_exclusive(&ring_dir, &file).unwrap();
    let ino = ring_dir.ino(&file).unwrap();
    drop(listener); // the process died: the file stays, nobody listens
    assert!(served_here(&stale).unwrap(), "the file is there");
    let start = Instant::now();
    let refused = host.attach_ring(&stale, [3; 32]).await.err();
    let took = start.elapsed();
    ring_dir.remove_if(&file, ino);
    assert_eq!(refused, Some(RingRefused::NotHere));
    assert!(
        took < Duration::from_millis(500),
        "a stale socket cost {took:?}"
    );
}

/// A stand-in owner of `ring`'s control socket for a reader of another user: the real mutual
/// authentication, then the refusal the real owner writes (`REFUSAL 0xEE`, a length, the words).
fn stand_in_owner(ring: &Name, secret: [u8; 32], words: String) -> std::thread::JoinHandle<()> {
    let dir = RingDir::open(RING_LEAF, true).unwrap().unwrap();
    let file = control_path(ring).unwrap();
    let file = SocketName::new(file.file_name().unwrap().to_str().unwrap()).unwrap();
    let listener = bind_exclusive(&dir, &file).unwrap().into_std().unwrap();
    let ino = dir.ino(&file).unwrap();
    let token = capability_token(ring, &secret);
    listener.set_nonblocking(true).unwrap();
    std::thread::spawn(move || {
        let end = Instant::now() + Duration::from_secs(20);
        while Instant::now() < end {
            let Ok((mut s, _)) = listener.accept() else {
                std::thread::sleep(Duration::from_millis(5));
                continue;
            };
            s.set_nonblocking(false).unwrap();
            // A probe (connect and close) fails the authentication; go on to the next.
            if !matches!(
                ndn_face_shm::spsc::mutual_auth_server(&mut s, &token),
                Ok(true)
            ) {
                continue;
            }
            let mut ask = [0u8; 1];
            s.read_exact(&mut ask).unwrap();
            let mut frame = vec![0xEE, words.len() as u8];
            frame.extend_from_slice(words.as_bytes());
            s.write_all(&frame).unwrap();
            break;
        }
        dir.remove_if(&file, ino);
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_attach_by_another_uid_is_declined() {
    let host = host();
    let (name, _) = ring_name("uid");
    let secret = [0x42; 32];
    let words = "ring attach by uid 1001 refused: this ring serves uid 1000 only; run the reader \
                 as the same user"
        .to_owned();
    let owner = stand_in_owner(&name, secret, words.clone());
    let refused = host.attach_ring(&name, secret).await.err();
    owner.join().unwrap();
    assert_eq!(
        refused,
        Some(RingRefused::Declined(words)),
        "the owner's words, verbatim"
    );
    assert_eq!(refused.unwrap().next(), ndn_heap::NextStep::AskOwner);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_full_ring_is_declined_with_the_owners_words_and_a_wrong_secret_is_refused() {
    let host = host();
    let (name, _id, offered) = offer(&host, "full").await;
    let mut readers = Vec::new();
    for i in 0..32 {
        readers.push(
            host.attach_ring(&name, offered.secret)
                .await
                .unwrap_or_else(|e| panic!("reader {i}: {e}")),
        );
    }
    let refused = host.attach_ring(&name, offered.secret).await.err();
    assert!(
        matches!(&refused, Some(RingRefused::Declined(why)) if why.contains("no free reader slots")),
        "{refused:?}"
    );
    assert_eq!(
        host.attach_ring(&name, [0xAA; 32]).await.err(),
        Some(RingRefused::Refused),
        "a secret that is not the ring's"
    );
}

/// The child of `an_unusable_xdg_runtime_dir_is_unavailable_and_says_what_to_do`: it runs with
/// the `XDG_RUNTIME_DIR` its parent gave it and prints what the host answered.
#[test]
fn xdg_child() {
    if std::env::var_os("RING_HOST_XDG_CHILD").is_none() {
        return;
    }
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let host = host();
        let (name, id) = ring_name("xdg");
        let offer = host.offer_ring(&name, id, 9_000).await.err();
        let attach = host.attach_ring(&name, [1; 32]).await.err();
        println!("OFFER={offer:?}");
        println!("ATTACH={attach:?}");
    });
}

#[test]
fn an_unusable_xdg_runtime_dir_is_unavailable_and_says_what_to_do() {
    let exe = std::env::current_exe().unwrap();
    for (what, xdg) in [
        ("unset", None),
        ("relative", Some("relative/run")),
        ("open to others", Some("/tmp")),
    ] {
        let mut cmd = std::process::Command::new(&exe);
        cmd.args(["--exact", "xdg_child", "--nocapture", "--test-threads=1"])
            .env("RING_HOST_XDG_CHILD", "1");
        match xdg {
            Some(dir) => cmd.env("XDG_RUNTIME_DIR", dir),
            None => cmd.env_remove("XDG_RUNTIME_DIR"),
        };
        let out = cmd.output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        for line in ["OFFER=", "ATTACH="] {
            let seen = text.lines().find(|l| l.contains(line)).unwrap_or_else(|| {
                panic!(
                    "{what}: the child printed no {line}: {text}{}",
                    String::from_utf8_lossy(&out.stderr)
                )
            });
            if line == "ATTACH=" {
                // The sender may be on another host, and then the route works: an attach with no
                // usable ring directory is "not here", never a refusal that ends the session.
                assert!(seen.ends_with("Some(NotHere)"), "{what}: {seen}");
                continue;
            }
            assert!(
                seen.contains("Unavailable(") && seen.contains("XDG_RUNTIME_DIR"),
                "{what}: {seen}"
            );
            assert!(
                seen.contains("set XDG_RUNTIME_DIR")
                    || seen.contains("session")
                    || seen.contains("0700"),
                "{what}: it says what to do: {seen}"
            );
        }
    }
}

// ---- the budget ----

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_hosts_ring_budget_refuses_a_ring_past_a_gigabyte() {
    assert_eq!(
        RingHostConfig::default().budget,
        1 << 30,
        "a gigabyte of capacity by default"
    );
    let host = host();
    let mut held = Vec::new();
    let refusal = loop {
        let (name, id) = ring_name("budget");
        match host.offer_ring(&name, id, 9_000).await {
            Ok(offered) => held.push((name, offered)),
            Err(e) => break e,
        }
        assert!(
            held.len() < 1_000,
            "a ring costs capacity: the budget must run out"
        );
    };
    let RingRefused::Unavailable(why) = &refusal else {
        panic!("a spent budget is Unavailable: {refusal:?}");
    };
    assert!(
        why.contains(
            "the host's ring budget is spent: close channels or raise RingHostConfig::budget"
        ),
        "{why}"
    );
    assert_eq!(refusal.next(), ndn_heap::NextStep::FixLocal);
    let used = host.budget_used();
    let per_ring = used / held.len() as u64;
    assert!(
        used <= 1 << 30 && used + per_ring > 1 << 30,
        "{} rings hold {used} octets of {}: one more would pass it",
        held.len(),
        1u64 << 30
    );
    assert!(
        held.len() > 100,
        "a ring of 9,000-octet frames is some megabytes: {}",
        held.len()
    );

    // A closed ring gives its capacity back, and the next one is offered.
    let (gone, kept) = held.pop().unwrap();
    drop(kept);
    assert!(host.ring(&gone).is_none());
    assert_eq!(
        host.budget_used(),
        used - per_ring,
        "the closed ring's capacity is returned"
    );
    let (name, id) = ring_name("budget");
    host.offer_ring(&name, id, 9_000)
        .await
        .expect("room again after a ring closed");
    // A smaller budget is the config's.
    let small = RingHost::new(
        RingHostConfig {
            budget: 10_000_000,
            local_only: true,
            ..RingHostConfig::default()
        },
        None,
    );
    let (n1, i1) = ring_name("small");
    let _one = small
        .offer_ring(&n1, i1, 9_000)
        .await
        .expect("one ring fits 10 MB");
    let (n2, i2) = ring_name("small");
    assert!(matches!(
        small.offer_ring(&n2, i2, 9_000).await.err(),
        Some(RingRefused::Unavailable(_))
    ));
}

// ---- the pass: batch_begin / batch_done ----

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn batch_done_is_called_after_each_pass_and_a_publish_outside_a_pass_notifies_at_once() {
    let host = host();
    let (name, id, offered) = offer(&host, "batch").await;
    let carrier = &offered.carrier;
    let attached = host.attach_ring(&name, offered.secret).await.unwrap();
    // The reader reads in a task of its own, so it parks on the ring's eventfd when idle.
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let reader = Arc::new(attached.reader);
    {
        let reader = Arc::clone(&reader);
        tokio::spawn(async move {
            loop {
                let item = reader.recv_datagram().await;
                let end = matches!(item, RingItem::End { .. });
                if tx.send(item).is_err() || end {
                    return;
                }
            }
        });
    }
    tokio::time::sleep(Duration::from_millis(200)).await; // parked
    let wakes = || stats_of(&host, &name).wakes;
    let base = wakes();

    // A pass of four frames: published, none announced until the pass ends.
    carrier.batch_begin();
    for n in 1..=4 {
        carrier.try_send_datagram(datagram(id, 64, n)).unwrap();
    }
    assert_eq!(stats_of(&host, &name).published, 4);
    assert_eq!(
        wakes(),
        base,
        "a frame published inside a pass wakes nobody"
    );
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        rx.try_recv().is_err(),
        "and the parked reader saw none of them"
    );
    carrier.batch_done();
    assert_eq!(
        wakes(),
        base + 1,
        "the pass ends with one wake for the four frames"
    );
    for n in 1..=4 {
        let item = tokio::time::timeout(Duration::from_secs(3), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(item, RingItem::Frame(datagram(id, 64, n)));
    }

    // A pass that published nothing wakes nobody.
    tokio::time::sleep(Duration::from_millis(100)).await;
    carrier.batch_begin();
    carrier.batch_done();
    assert_eq!(wakes(), base + 1, "an empty pass writes nothing");

    // A publish with no pass open is announced at once: the heap never does it for a datagram,
    // but a caller that forgets the pass must not leave its frame unannounced.
    carrier.try_send_datagram(datagram(id, 64, 5)).unwrap();
    assert_eq!(wakes(), base + 2, "a publish outside a pass wakes at once");
    let item = tokio::time::timeout(Duration::from_secs(3), rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(item, RingItem::Frame(datagram(id, 64, 5)));

    // The stream lane is never batched: a frame there reaches a reader inside an open pass.
    let stream_reader = host.attach_ring(&name, offered.secret).await.unwrap();
    carrier.batch_begin();
    carrier.send_stream(stream(id, 64, 6)).await.unwrap();
    assert_eq!(
        next(&*stream_reader.reader, true, 3).await,
        RingItem::Frame(stream(id, 64, 6))
    );
    carrier.batch_done();
}

// ---- the welcome gate ----

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_late_attach_misses_nothing() {
    let host = host();
    let (name, id, offered) = offer(&host, "late").await;
    let carrier = Arc::clone(&offered.carrier);
    // The answer is sent: a receiver was judged in, and its welcome is queued behind the gate.
    carrier.receiver_added(id);
    let hello = stream(id, 80, 7);
    let sent = {
        let (carrier, hello) = (Arc::clone(&carrier), hello.clone());
        tokio::spawn(async move { carrier.send_stream(hello).await })
    };
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        !sent.is_finished(),
        "the welcome waits for a receiver to attach"
    );
    assert_eq!(
        stats_of(&host, &name).stream_published,
        0,
        "and nothing is written meanwhile"
    );

    // The reader attaches after the answer, 300 ms late: it still gets HELLO.
    let reader = host
        .attach_ring(&name, offered.secret)
        .await
        .unwrap()
        .reader;
    tokio::time::timeout(Duration::from_secs(3), sent)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(next(&*reader, true, 5).await, RingItem::Frame(hello));
    let held = host.ring(&name).unwrap();
    assert_eq!(held.unrouted(), 0, "nothing was dropped");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_welcome_gate_drops_after_a_second_with_no_attach_and_no_keep() {
    let host = host();
    let (name, id, offered) = offer(&host, "gate").await;
    let carrier = &offered.carrier;
    carrier.receiver_added(id);

    let start = Instant::now();
    carrier
        .send_stream(stream(id, 80, 1))
        .await
        .expect("a dropped frame is no error");
    let waited = start.elapsed();
    assert!(
        (Duration::from_millis(900)..Duration::from_millis(1_800)).contains(&waited),
        "the gate waits ROUTE_WAIT (1 s): {waited:?}"
    );
    let ring = host.ring(&name).unwrap();
    assert_eq!(
        (ring.unrouted(), stats_of(&host, &name).stream_published),
        (1, 0)
    );

    // No route, no send: the frames after it are dropped at once until an attach or a keep.
    let start = Instant::now();
    carrier.send_stream(stream(id, 80, 2)).await.unwrap();
    assert!(
        start.elapsed() < Duration::from_millis(200),
        "{:?}",
        start.elapsed()
    );
    assert_eq!(ring.unrouted(), 2);

    // A reader attaching moves the gate: the next frame is written (and the dropped ones are not).
    let reader = host
        .attach_ring(&name, offered.secret)
        .await
        .unwrap()
        .reader;
    carrier.send_stream(stream(id, 80, 3)).await.unwrap();
    assert_eq!(
        next(&*reader, true, 5).await,
        RingItem::Frame(stream(id, 80, 3))
    );
    assert_eq!(ring.unrouted(), 2, "no more were dropped");
}

// ---- with a forwarder ----

/// A host with an engine, its registrant face, and a ring offered for `id`; the route's sink is a
/// face the test controls (installed as the registrant's session Data would).
struct Wired {
    host: Arc<RingHost>,
    forwarder: Forwarder,
    name: Name,
    id: u64,
    offered: RingOffered,
    sink: (ndn_transport::FaceId, Arc<common::SinkState>),
    registrant: ndn_transport::FaceId,
}

impl Wired {
    async fn new(tag: &str, limit: usize) -> Wired {
        let forwarder = Forwarder::new().await;
        let registrant = forwarder.registrant();
        let host = Arc::new(RingHost::new(
            RingHostConfig::default(),
            Some(EngineBinding {
                engine: forwarder.engine.clone(),
                registrant,
            }),
        ));
        let (name, id) = ring_name(tag);
        let offered = host
            .offer_ring(&name, id, 9_000)
            .await
            .expect("offered and bound");
        let sink = forwarder.sink(limit);
        let wired = Wired {
            host,
            forwarder,
            name,
            id,
            offered,
            sink,
            registrant,
        };
        wired.install();
        wired
    }

    /// The session Data of the registrant installs the route toward the sink.
    fn install(&self) {
        let binding = self
            .forwarder
            .engine
            .side()
            .ring_binding(SideId(self.id))
            .expect("bound");
        self.forwarder
            .engine
            .side()
            .install_live(
                SideId(self.id),
                binding.registrant,
                self.sink.0,
                Duration::from_secs(30),
                &self.forwarder.engine.faces(),
            )
            .expect("the registrant's Data installs the route");
    }

    /// A `Keep` from the sink, as its node's would.
    fn keep(&self) {
        let frame = Bytes::copy_from_slice(
            &UpRecord {
                id: self.id,
                op: UpOp::Keep,
            }
            .encode(),
        );
        self.forwarder
            .engine
            .side()
            .on_frame(self.sink.0, frame, &self.forwarder.engine.faces());
    }
}

/// The tail of a clean close: the frames still in the ring when the carrier goes (the `END` and the
/// checkpoint that lists it) must reach the forwarder's sinks; the forwarder's reader face is not
/// unbound and removed under them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_ring_that_closes_at_once_still_delivers_what_it_holds_to_the_forwarders_sinks() {
    for round in 0..20u8 {
        let w = Wired::new("tail", 9_000).await;
        let (id, sink) = (w.id, Arc::clone(&w.sink.1));
        let side = w.forwarder.engine.side();
        w.keep();
        let carrier = Arc::clone(&w.offered.carrier);
        for n in 0..20u8 {
            carrier.send_stream(stream(id, 64, n)).await.unwrap();
        }
        // END and the checkpoint that lists it, then the node closes: the carrier is dropped at once.
        carrier.send_stream(stream(id, 64, 100)).await.unwrap();
        carrier.send_stream(stream(id, 64, 101)).await.unwrap();
        drop(carrier);
        let Wired { offered, .. } = w;
        drop(offered);
        eventually("every frame reached the sink", 5, || {
            sink.got.lock().unwrap().len() >= 22
        })
        .await;
        let got: Vec<u8> = sink.got.lock().unwrap().iter().map(tag).collect();
        assert_eq!(got.len(), 22, "round {round}: {got:?}");
        assert_eq!(&got[20..], &[100, 101], "round {round}: the tail is last");
        eventually("then the binding goes", 5, || {
            side.ring_binding(SideId(id)).is_none()
        })
        .await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_offer_binds_the_ring_at_the_engine_and_the_ring_carries_frames_to_a_sink() {
    let w = Wired::new("bound", 9_000).await;
    let side = w.forwarder.engine.side();
    let binding = side
        .ring_binding(SideId(w.id))
        .expect("the ring is bound for the channel's id");
    assert_eq!(side.stats().rings, 1);
    let carrier = &w.offered.carrier;
    assert_eq!(
        binding.registrant, w.registrant,
        "the node's own face is the registrant"
    );
    // The forwarder reads the ring and hands each lane's frames to the sink once.
    carrier
        .try_send_datagram(datagram(w.id, 64, 1))
        .unwrap_or_else(|e| panic!("{e:?}"));
    w.offered.carrier.receiver_added(w.id);
    w.keep();
    carrier.send_stream(stream(w.id, 64, 2)).await.unwrap();
    eventually("both frames reached the sink", 5, || {
        w.sink.1.got.lock().unwrap().len() >= 2
    })
    .await;
    let got: Vec<u8> = w.sink.1.got.lock().unwrap().iter().map(tag).collect();
    assert!(got.contains(&1) && got.contains(&2), "{got:?}");
    assert_eq!(w.sink.1.got.lock().unwrap().len(), 2, "each frame once");

    // The ring leaving takes the binding with it.
    drop(w.offered);
    eventually("the binding went with the ring", 5, || {
        side.ring_binding(SideId(w.id)).is_none()
    })
    .await;
    assert_eq!(side.stats().rings, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_binding_the_engine_refuses_offers_no_ring_and_costs_no_capacity() {
    let forwarder = Forwarder::new().await;
    let registrant = forwarder.registrant();
    let host = RingHost::new(
        RingHostConfig::default(),
        Some(EngineBinding {
            engine: forwarder.engine.clone(),
            registrant,
        }),
    );
    let (name, id) = ring_name("twice");
    let _first = host.offer_ring(&name, id, 9_000).await.unwrap();
    // The same route id again (another ring): the table already holds it.
    let (other, _) = ring_name("twice-other");
    let used = host.budget_used();
    let refused = host.offer_ring(&other, id, 9_000).await.err();
    assert!(
        matches!(&refused, Some(RingRefused::Unavailable(why)) if why.contains("binding")),
        "{refused:?}"
    );
    assert_eq!(host.budget_used(), used, "the refused ring holds nothing");
    assert!(!served_here(&other).unwrap(), "and serves nothing");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn datagram_max_for_follows_sink_limit() {
    let w = Wired::new("limit", 3_000).await;
    let carrier = &w.offered.carrier;
    // The forwarder told the ring after the install: the smallest limit of the route's sinks.
    eventually("the sink limit reached the ring", 5, || {
        carrier.datagram_max_for(w.id) == 3_000
    })
    .await;
    assert_eq!(carrier.datagram_max(), 3_000);

    // A sink that takes more than the ring's own frame is capped by the ring.
    w.sink.1.limit.store(20_000, Ordering::SeqCst);
    w.keep();
    eventually("a Keep refreshed the limit", 5, || {
        carrier.datagram_max_for(w.id) == 9_000
    })
    .await;

    // Below the table's floor (1,150) the floor stands: a sink that takes less refuses its own copy.
    w.sink.1.limit.store(600, Ordering::SeqCst);
    w.keep();
    eventually("the floor", 5, || carrier.datagram_max_for(w.id) == 1_150).await;

    // A frame over it is refused with what fits, not cut.
    assert_eq!(
        carrier.try_send_datagram(datagram(w.id, 2_000, 1)),
        Err(CarrierRefused::TooLarge { max: 1_150 })
    );
    w.sink.1.limit.store(1_400, Ordering::SeqCst);
    w.keep();
    eventually("a limit between", 5, || {
        carrier.datagram_max_for(w.id) == 1_400
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_ring_with_no_forwarder_sizes_its_datagrams_by_its_own_frame() {
    let host = host();
    let (_name, id, offered) = offer(&host, "nolimit").await;
    assert_eq!(offered.carrier.datagram_max_for(id), 9_000);
    assert_eq!(
        offered.relay_secret, [0; 32],
        "no forwarder: no relay slot, no relay secret"
    );
    assert_eq!(
        offered.carrier.try_send_datagram(datagram(id, 9_001, 1)),
        Err(CarrierRefused::TooLarge { max: 9_000 })
    );
    let small = host
        .offer_ring(&ring_name("small").0, id, 2_000)
        .await
        .unwrap();
    assert_eq!(
        small.carrier.datagram_max_for(id),
        2_000,
        "the request is the frame limit"
    );
    let big = host
        .offer_ring(&ring_name("big").0, id, 100_000)
        .await
        .unwrap();
    assert_eq!(big.carrier.datagram_max_for(id), 9_000, "clamped to 9,000");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sink_without_room_sets_hold_and_the_carrier_refuses_full_until_room_returns() {
    let w = Wired::new("hold", 9_000).await;
    let carrier = &w.offered.carrier;
    w.keep();
    w.sink.1.full.store(true, Ordering::SeqCst);

    // The first frames are written (the ring is lossy and the carrier cannot know yet); the
    // forwarder reads them, finds no room at the sink and drops them, telling the ring.
    let mut refused_at = None;
    for n in 0..200u32 {
        match carrier.try_send_datagram(datagram(w.id, 64, (n % 15) as u8)) {
            Ok(()) => tokio::time::sleep(Duration::from_millis(5)).await,
            Err(CarrierRefused::Full) => {
                refused_at = Some(n);
                break;
            }
            Err(other) => panic!("{other:?}"),
        }
    }
    let at = refused_at.expect("the hold reached the carrier: Full");
    assert!(
        at >= 1,
        "a frame was written before the forwarder could say"
    );
    let side = w.forwarder.engine.side().stats();
    assert!(side.sink_full >= 1 && side.frames_out == 0, "{side:?}");
    assert!(
        w.host
            .ring(&w.name)
            .unwrap()
            .relay_view()
            .unwrap()
            .datagram_held()
    );

    // Room returns: the drain the sender left is called by the carrier's task, once.
    let called = Arc::new(std::sync::atomic::AtomicU32::new(0));
    carrier.on_ready({
        let called = Arc::clone(&called);
        Box::new(move || {
            called.fetch_add(1, Ordering::SeqCst);
        })
    });
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(called.load(Ordering::SeqCst), 0, "no room yet: not called");
    w.sink.1.full.store(false, Ordering::SeqCst);
    // Nothing is sent while held, so it is the forwarder's sweep (1 s) that clears the hold.
    eventually("the drain was called", 5, || {
        called.load(Ordering::SeqCst) == 1
    })
    .await;
    carrier
        .try_send_datagram(datagram(w.id, 64, 1))
        .expect("room: the carrier takes a frame");
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(called.load(Ordering::SeqCst), 1, "once");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_keep_from_a_receiver_behind_the_forwarder_opens_the_welcome_gate() {
    let w = Wired::new("keepgate", 9_000).await;
    let carrier = Arc::clone(&w.offered.carrier);
    let view = w
        .host
        .ring(&w.name)
        .unwrap()
        .relay_view()
        .expect("a relay slot");
    assert_eq!((view.keeps(), view.unsubs()), (0, 0));
    carrier.receiver_added(w.id);
    let hello = stream(w.id, 80, 9);
    let sent = {
        let carrier = Arc::clone(&carrier);
        let hello = hello.clone();
        tokio::spawn(async move { carrier.send_stream(hello).await })
    };
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        !sent.is_finished(),
        "no attach, no keep yet: the gate holds the welcome"
    );
    let start = Instant::now();
    w.keep();
    tokio::time::timeout(Duration::from_secs(2), sent)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(
        start.elapsed() < Duration::from_millis(900),
        "the keep opened it, not the timeout"
    );
    assert_eq!(view.keeps(), 1);
    eventually("the welcome reached the sink", 5, || {
        w.sink.1.got.lock().unwrap().iter().any(|f| tag(f) == 9)
    })
    .await;
    assert_eq!(w.host.ring(&w.name).unwrap().unrouted(), 0);
}

// ---- slow readers ----

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reader_that_does_not_read_is_demoted_and_told_it_was_and_the_writer_goes_on() {
    let timing = RingTiming {
        hold_max: Duration::from_millis(300),
        penalty_base: Duration::from_secs(30),
        ..RingTiming::default()
    };
    let host = RingHost::new(
        RingHostConfig {
            local_only: true,
            timing,
            ..RingHostConfig::default()
        },
        None,
    );
    let (name, id, offered) = offer(&host, "demote").await;
    let slow = host.attach_ring(&name, offered.secret).await.unwrap();
    let carrier = &offered.carrier;

    // 40 stream frames: the lane holds 32 for a reader, then the writer waits for it, and after
    // `hold_max` the reader is demoted and the writer goes on.
    let start = Instant::now();
    for n in 0..40u8 {
        tokio::time::timeout(
            Duration::from_secs(10),
            carrier.send_stream(stream(id, 64, n)),
        )
        .await
        .expect("the writer was not held for ever")
        .unwrap();
    }
    assert!(
        start.elapsed() >= Duration::from_millis(250),
        "the writer waited for the reader first"
    );
    assert_eq!(stats_of(&host, &name).readers_demoted, 1);

    // The reader's next read says it lost frames, why and for how long; then the lane goes on.
    let mut missed_total = 0;
    let mut told = None;
    for _ in 0..40 {
        match next(&*slow.reader, true, 5).await {
            RingItem::Gap { missed, why } => {
                missed_total += missed;
                told = Some(why);
            }
            RingItem::Frame(_) => {}
            RingItem::End { .. } => panic!("the ring did not end"),
        }
        if told.is_some() {
            break;
        }
    }
    let why = told.expect("a demoted reader is told");
    assert!(missed_total > 0, "it says how many");
    assert!(
        why.contains("demoted") && why.contains('s'),
        "it says it was demoted, and for how long: {why}"
    );
    // It is out of the writer's way: the next frame is not waited for.
    let start = Instant::now();
    for n in 0..40u8 {
        carrier.send_stream(stream(id, 64, n)).await.unwrap();
    }
    assert!(
        start.elapsed() < Duration::from_millis(250),
        "{:?}",
        start.elapsed()
    );
}

/// The ring's watchdog (`RING_WATCHDOG`, 250 ms, a task of every ring the host offers) demotes a
/// reader that holds a full lane although the writer is not waiting for room, and the host's
/// rings end with an end-of-stream frame when they drop.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_rings_watchdog_demotes_a_holder_the_writer_is_not_waiting_on() {
    let timing = RingTiming {
        hold_max: Duration::from_millis(300),
        penalty_base: Duration::from_secs(30),
        ..RingTiming::default()
    };
    let host = RingHost::new(
        RingHostConfig {
            local_only: true,
            timing,
            ..RingHostConfig::default()
        },
        None,
    );
    let (name, id, offered) = offer(&host, "watchdog").await;
    let holder = host.attach_ring(&name, offered.secret).await.unwrap();
    // Exactly the lane's 32 frames: the lane is full and the writer has nothing more to write,
    // so no wait for room runs.
    for n in 0..32u8 {
        offered
            .carrier
            .send_stream(stream(id, 64, n))
            .await
            .unwrap();
    }
    eventually("the watchdog demoted the holder", 5, || {
        stats_of(&host, &name).readers_demoted == 1
    })
    .await;
    drop(holder);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_datagram_lap_is_told_as_a_gap_before_the_next_frame() {
    let host = host();
    let (name, id, offered) = offer(&host, "lap").await;
    let slow = host.attach_ring(&name, offered.secret).await.unwrap();
    // 600 frames into a lane of 256 that nobody reads: the reader was lapped.
    for n in 0..600u32 {
        offered
            .carrier
            .try_send_datagram(datagram(id, 64, (n % 15) as u8))
            .unwrap();
    }
    match next(&*slow.reader, false, 5).await {
        RingItem::Gap { missed, why } => {
            assert!(missed >= 300, "{missed}");
            assert!(why.contains("lapped"), "{why}");
        }
        other => panic!("a lapped reader is told first: {other:?}"),
    }
    assert!(
        matches!(next(&*slow.reader, false, 5).await, RingItem::Frame(_)),
        "then the lane goes on"
    );
}

// ---- security review fixes (F3, F5, F7, F8, F10) ----

/// F3: a ring whose receivers are routed (the relay has `Keep`s) and that has no reader on the
/// ring: an owed receiver that never comes costs the wait of one second, then the frame is
/// written (the routed receivers need it) and nothing is dropped, as the link's gate does.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_receiver_that_never_comes_does_not_cost_the_routed_receivers_their_frames() {
    let w = Wired::new("routed", 9_000).await;
    let view = w.host.ring(&w.name).unwrap().relay_view().unwrap();
    w.keep();
    eventually("a routed receiver kept its route", 5, || view.keeps() >= 1).await;
    let carrier = &w.offered.carrier;
    carrier.receiver_added(w.id); // an asker that will never attach nor keep
    let start = Instant::now();
    carrier.send_stream(stream(w.id, 80, 5)).await.unwrap();
    let waited = start.elapsed();
    assert!(
        (Duration::from_millis(900)..Duration::from_millis(1_800)).contains(&waited),
        "the gate waited ROUTE_WAIT for the new receiver: {waited:?}"
    );
    let ring = w.host.ring(&w.name).unwrap();
    assert_eq!(ring.unrouted(), 0, "the frame was written, not dropped");
    eventually("the routed receiver was given the frame", 5, || {
        w.sink.1.got.lock().unwrap().iter().any(|f| tag(f) == 5)
    })
    .await;
    // And the next frames are not held up behind the receiver that did not come.
    let start = Instant::now();
    carrier.send_stream(stream(w.id, 80, 6)).await.unwrap();
    assert!(
        start.elapsed() < Duration::from_millis(300),
        "{:?}",
        start.elapsed()
    );
    assert_eq!(ring.unrouted(), 0);
}

/// F5: two receivers judged in together, A attaches: B's welcome must not be written before B
/// is there (it starts at its registration point and would miss it).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_receivers_judged_in_together_each_get_their_welcome() {
    let host = host();
    let (name, id, offered) = offer(&host, "joiners").await;
    let carrier = Arc::clone(&offered.carrier);
    carrier.receiver_added(id);
    carrier.receiver_added(id);
    let (hello, binds) = (stream(id, 80, 1), stream(id, 80, 2));
    let sent = {
        let (carrier, hello, binds) = (Arc::clone(&carrier), hello.clone(), binds.clone());
        tokio::spawn(async move {
            carrier.send_stream(hello).await.unwrap();
            carrier.send_stream(binds).await.unwrap();
        })
    };
    tokio::time::sleep(Duration::from_millis(200)).await;
    let a = host
        .attach_ring(&name, offered.secret)
        .await
        .unwrap()
        .reader;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        stats_of(&host, &name).stream_published,
        0,
        "one attach is one receiver of the two owed: the welcomes are not written yet"
    );
    let b = host
        .attach_ring(&name, offered.secret)
        .await
        .unwrap()
        .reader;
    tokio::time::timeout(Duration::from_secs(3), sent)
        .await
        .unwrap()
        .unwrap();
    for reader in [&a, &b] {
        assert_eq!(
            next(&**reader, true, 5).await,
            RingItem::Frame(hello.clone())
        );
        assert_eq!(
            next(&**reader, true, 5).await,
            RingItem::Frame(binds.clone())
        );
    }
}

/// F5: a `Keep` is one receiver, however many owed: it opens the gate for the count it supplies.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unrelated_keep_opens_the_gate_only_for_the_count_it_supplies() {
    let w = Wired::new("count", 9_000).await;
    let carrier = Arc::clone(&w.offered.carrier);
    carrier.receiver_added(w.id);
    carrier.receiver_added(w.id);
    let sent = {
        let carrier = Arc::clone(&carrier);
        let frame = stream(w.id, 80, 3);
        tokio::spawn(async move { carrier.send_stream(frame).await })
    };
    w.keep();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        !sent.is_finished(),
        "one keep for two owed receivers does not open the gate"
    );
    w.keep();
    tokio::time::timeout(Duration::from_millis(700), sent)
        .await
        .expect("the second keep opened it")
        .unwrap()
        .unwrap();
    assert_eq!(w.host.ring(&w.name).unwrap().unrouted(), 0);
}

/// F7: no forwarder reads the rings of a host with no binding: the host refuses to offer unless
/// it is told it is local-only, so the channel stays on the fixed carrier.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_host_with_no_forwarder_offers_no_ring_unless_it_is_local_only() {
    let strict = RingHost::new(RingHostConfig::default(), None);
    let (name, id) = ring_name("strict");
    let refused = strict.offer_ring(&name, id, 9_000).await.err();
    let Some(RingRefused::Unavailable(why)) = &refused else {
        panic!("a host that no forwarder serves refuses: {refused:?}");
    };
    assert!(
        why.contains("no forwarder reads this host's rings")
            && why.contains("EngineBinding")
            && why.contains("RingHostConfig::local_only"),
        "{why}"
    );
    assert_eq!(refused.unwrap().next(), ndn_heap::NextStep::FixLocal);
    assert_eq!(strict.budget_used(), 0);
    assert!(!served_here(&name).unwrap(), "and serves nothing");

    let local = host(); // local_only: topology (c), as before
    let (name, id) = ring_name("local");
    local
        .offer_ring(&name, id, 9_000)
        .await
        .expect("a local-only host offers");
}

/// F10: a host near the process's file descriptor limit offers no ring.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_offer_near_the_file_descriptor_limit_is_refused() {
    let tight = RingHost::new(
        RingHostConfig {
            local_only: true,
            fd_limit: Some(10),
            ..RingHostConfig::default()
        },
        None,
    );
    let (name, id) = ring_name("fds");
    let refused = tight.offer_ring(&name, id, 9_000).await.err();
    let Some(RingRefused::Unavailable(why)) = &refused else {
        panic!("near the limit the host refuses: {refused:?}");
    };
    assert!(
        why.contains("the process is near its file descriptor limit (")
            && why.contains(" of 10)")
            && why.contains("close channels or raise RLIMIT_NOFILE"),
        "{why}"
    );
    assert_eq!(tight.budget_used(), 0);
    assert!(!served_here(&name).unwrap());

    let roomy = RingHost::new(
        RingHostConfig {
            local_only: true,
            fd_limit: Some(1_000_000),
            ..RingHostConfig::default()
        },
        None,
    );
    let (name, id) = ring_name("fds-roomy");
    roomy
        .offer_ring(&name, id, 9_000)
        .await
        .expect("room for a ring");
}

/// F8: the owner's words go to the user verbatim, whatever is in them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_owners_words_with_control_characters_reach_the_user_verbatim() {
    let host = host();
    let (name, _) = ring_name("words");
    let secret = [0x43; 32];
    let words = "no slot \u{1b}[31mfor you\u{7}\nrun it as the owner".to_owned();
    let owner = stand_in_owner(&name, secret, words.clone());
    let refused = host.attach_ring(&name, secret).await.err();
    owner.join().unwrap();
    assert_eq!(refused, Some(RingRefused::Declined(words)));
}

/// The holder tells a ring's author (`RECEIVER_ADDED`) and its reader (`READ_OPENED`) over two
/// links, so the reader can attach before the author hears of it: the welcome's gate is a
/// **state** (SHAPES-RING §9, "the frame goes if an audience reader is attached"), and a reader
/// that is there already is the receiver the welcome is for, not one to wait a second for.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reader_that_attached_before_its_welcome_was_queued_holds_nothing_up() {
    let host = host();
    let (name, id, offered) = offer(&host, "early").await;
    let reader = host
        .attach_ring(&name, offered.secret)
        .await
        .unwrap()
        .reader;
    tokio::time::sleep(Duration::from_millis(60)).await;
    let carrier = &offered.carrier;
    carrier.receiver_added(id);
    let (hello, binds) = (stream(id, 80, 1), stream(id, 80, 2));
    let start = Instant::now();
    carrier.send_stream(hello.clone()).await.unwrap();
    carrier.send_stream(binds.clone()).await.unwrap();
    assert!(
        start.elapsed() < Duration::from_millis(300),
        "the welcome waited {:?} for a reader that was attached",
        start.elapsed()
    );
    assert_eq!(host.ring(&name).unwrap().unrouted(), 0);
    assert_eq!(next(&*reader, true, 5).await, RingItem::Frame(hello));
    assert_eq!(next(&*reader, true, 5).await, RingItem::Frame(binds));
}

/// An attach is the receiver of the welcome that follows it closely, and no other: one that was
/// there for longer (the holder's witness, a reader whose welcome went long ago) pays for nothing,
/// and the welcome waits for the receiver it is for, which starts at its registration point.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_attach_from_long_before_does_not_pay_for_a_welcome() {
    let host = host();
    let (name, id, offered) = offer(&host, "stale").await;
    let first = host
        .attach_ring(&name, offered.secret)
        .await
        .unwrap()
        .reader;
    tokio::time::sleep(Duration::from_millis(700)).await;
    let carrier = Arc::clone(&offered.carrier);
    carrier.receiver_added(id);
    let welcome = stream(id, 80, 7);
    let sent = {
        let (carrier, welcome) = (Arc::clone(&carrier), welcome.clone());
        tokio::spawn(async move { carrier.send_stream(welcome).await.unwrap() })
    };
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert_eq!(
        stats_of(&host, &name).stream_published,
        0,
        "a reader attached 700 ms before is not the receiver this welcome is for"
    );
    let second = host
        .attach_ring(&name, offered.secret)
        .await
        .unwrap()
        .reader;
    tokio::time::timeout(Duration::from_secs(3), sent)
        .await
        .expect("the second reader's attach opened the gate")
        .unwrap();
    assert_eq!(
        next(&*second, true, 5).await,
        RingItem::Frame(welcome.clone())
    );
    assert_eq!(next(&*first, true, 5).await, RingItem::Frame(welcome));
}
