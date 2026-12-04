//! SHAPES-RING stage 4, node level: two data-layer `Node`s (`ndn-heap`) in one process, each on a
//! forwarder of its own (`ndn-engine`), joined by a real QUIC link, and the **real ring** between
//! the sender and the receiver that are on one host.
//!
//! The sender (bob) has a `RingHost` **bound at its forwarder**: its engine reads each ring it
//! offers and carries the frames to links. The receiver (carol) has a `RingHost` of its own with
//! no engine: it attaches the rings of its host's senders and reads both lanes itself. A third
//! node (dave) is on bob's forwarder, with no ring host: an ordinary route receiver, reached
//! through the forwarder that reads bob's ring.

#![cfg(target_os = "linux")]

mod common;
#[path = "../../ndn-face-quic/examples/common/pair.rs"]
#[allow(dead_code)]
mod pair;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use bytes::Bytes;
use common::eventually;
use ndn_app::{AppError, Connection, EngineAppExt, LpInfo};
use ndn_engine::side::SideId;
use ndn_engine::{EngineBuilder, EngineConfig, ForwarderEngine};
use ndn_face_quic::{LinkEndpoint, LinkHandle, LinkTransportConfig};
use ndn_face_shm::RingTiming;
use ndn_heap::{
    CHECKPOINT_DEFAULT, ChannelInfo, ChannelMode, Config, EmitOptions, GetNotice, GetOptions, Got,
    Heap, Items, Name, Node, Readers, Select, Share, Transport, Window,
};
use ndn_ring_host::{EngineBinding, RingHost, RingHostConfig};
use ndn_security::{
    Certificate, SecurityManager, SecurityProfile, SignedTrustContext, TrustSchema, Validator,
};
use ndn_sync::{DataStore, MemoryStore};
use ndn_transport::{Face, FaceId, FacePersistency, SideClass, SideRefused};
use tokio_util::sync::CancellationToken;

const PEOPLE: [&str; 3] = ["/bob", "/carol", "/dave"];
const DEVICES: [&str; 3] = ["/bob/phone", "/carol/tablet", "/dave/watch"];

fn name(uri: &str) -> Name {
    uri.parse().expect("a valid name")
}

fn space() -> Name {
    name("/bob/32=data/bench")
}

struct Dev {
    name: Name,
    keys: Arc<SecurityManager>,
    validator: Arc<Validator>,
}

/// Each device's key is certified by its namespace's root; every validator holds every anchor and
/// every certificate.
async fn world(devices: &[&str]) -> Vec<Dev> {
    let ns_of = |n: &Name| Name::from_components(n.components()[..1].iter().cloned());
    let mut roots: Vec<(Name, SecurityManager, Name, Certificate)> = Vec::new();
    for d in devices {
        let ns = ns_of(&name(d));
        if roots.iter().any(|(r, ..)| *r == ns) {
            continue;
        }
        let mgr = SecurityManager::new();
        let key = ns.clone().append("KEY").append("root");
        mgr.generate_ed25519(key.clone()).unwrap();
        let pk = mgr.get_signer_sync(&key).unwrap().public_key().unwrap();
        let anchor = mgr.issue_self_signed(&key, pk, u64::MAX).unwrap();
        roots.push((ns, mgr, key, anchor));
    }
    let mut made = Vec::new();
    for d in devices {
        let device = name(d);
        let ns = ns_of(&device);
        let (_, root, root_key, _) = roots.iter().find(|(r, ..)| *r == ns).unwrap();
        let keys = Arc::new(SecurityManager::new());
        let key = keys
            .generate_ed25519(device.clone().append("KEY").append("1"))
            .unwrap();
        let public = keys.get_signer_sync(&key).unwrap().public_key().unwrap();
        let cert = root
            .certify(&key, public, root_key, 365 * 24 * 3600 * 1000)
            .await
            .unwrap();
        made.push((device, keys, cert));
    }
    let validator = || {
        let validator = Arc::new(Validator::new(TrustSchema::hierarchical()));
        for (ns, _, _, anchor) in &roots {
            let ctx = SignedTrustContext::hierarchical(ns.clone());
            assert!(ctx.add_anchor(anchor.clone()));
            validator.adopt_context(Arc::new(ctx)).unwrap();
        }
        for (_, _, cert) in &made {
            validator.cert_cache().insert(cert.clone());
        }
        validator
    };
    made.iter()
        .map(|(device, keys, _)| Dev {
            name: device.clone(),
            keys: Arc::clone(keys),
            validator: validator(),
        })
        .collect()
}

fn config() -> Config {
    let mut c = Config::new();
    c.settle = Duration::from_secs(3);
    c.svs.jitter_ms = 20;
    c.svs.suppression_period = Duration::from_millis(30);
    c.svs.sync_interval = Duration::from_secs(1);
    c.channel.checkpoint = CHECKPOINT_DEFAULT;
    c
}

/// A node's connection to its forwarder with a switch: while `stall` is set its side frames are
/// not read, so the forwarder's face for it fills and has no room for a datagram.
struct Stalled {
    inner: Arc<dyn Connection>,
    stall: Arc<AtomicBool>,
}

#[async_trait]
impl Connection for Stalled {
    async fn send(&self, wire: Bytes) -> Result<(), AppError> {
        self.inner.send(wire).await
    }
    async fn recv(&self) -> Option<Bytes> {
        self.inner.recv().await
    }
    async fn recv_with_meta(&self) -> Option<(Bytes, LpInfo)> {
        self.inner.recv_with_meta().await
    }
    async fn register_prefix(&self, prefix: &Name) -> Result<(), AppError> {
        self.inner.register_prefix(prefix).await
    }
    fn side_frame_max(&self) -> usize {
        self.inner.side_frame_max()
    }
    async fn send_side(&self, frame: Bytes, class: SideClass) -> Result<(), AppError> {
        self.inner.send_side(frame, class).await
    }
    fn try_send_side(&self, frame: Bytes, class: SideClass) -> Result<(), SideRefused> {
        self.inner.try_send_side(frame, class)
    }
    async fn side_ready(&self) {
        self.inner.side_ready().await;
    }
    async fn recv_side(&self) -> Option<(Bytes, FaceId)> {
        while self.stall.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        self.inner.recv_side().await
    }
    async fn side_quarantine(&self, face: FaceId) -> Result<Duration, AppError> {
        self.inner.side_quarantine(face).await
    }
    fn side_carries(&self, face: FaceId, class: SideClass) -> bool {
        self.inner.side_carries(face, class)
    }
    fn side_carries_here(&self, class: SideClass) -> bool {
        self.inner.side_carries_here(class)
    }
    fn side_sink_limit(&self, channel: u64) -> Option<usize> {
        self.inner.side_sink_limit(channel)
    }
    fn open_side(&self) {
        self.inner.open_side();
    }
}

/// A forwarder and the token that ends everything attached to it.
struct Site {
    engine: ForwarderEngine,
    cancel: CancellationToken,
}

impl Drop for Site {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

impl Site {
    async fn start() -> Site {
        let (engine, shutdown) = EngineBuilder::new(EngineConfig::default())
            .security_profile(SecurityProfile::Disabled)
            .build()
            .await
            .expect("an engine");
        shutdown.detach();
        for person in PEOPLE {
            ndn_namespace::sync_group::carry(&engine, &name(person));
        }
        Site {
            engine,
            cancel: CancellationToken::new(),
        }
    }

    fn route(&self, people: &[usize], face: FaceId) {
        let fib = self.engine.fib();
        for &p in people {
            let person = name(PEOPLE[p]);
            fib.add_nexthop(&person, face, 1);
            fib.add_nexthop(&ndn_security::sync_group(&person), face, 1);
        }
    }

    /// A node on this forwarder; its face id, which `app_face` gives with the connection, is the
    /// registrant of a ring bound here. With `stall`, the node's connection can be told to stop
    /// reading its side frames.
    async fn node(
        &self,
        dev: &Dev,
        store: Arc<dyn DataStore>,
        stall: Option<Arc<AtomicBool>>,
    ) -> Party {
        let sync = self.engine.app_face(self.cancel.child_token()).connection;
        let own = self.engine.app_face(self.cancel.child_token());
        let conn: Arc<dyn Connection> = match stall {
            None => own.connection,
            Some(stall) => Arc::new(Stalled {
                inner: own.connection,
                stall,
            }),
        };
        let (conn, face) = (ndn_app::Node::from_connection(conn), own.id);
        let node = Node::start(
            Transport { sync, node: conn },
            dev.name.clone(),
            Arc::clone(&dev.keys),
            Arc::clone(&dev.validator),
            store,
            config(),
        )
        .await
        .expect("the node starts");
        node.attach_forwarder()
            .expect("the engine's app face carries channel frames");
        Party { node, face }
    }
}

struct Party {
    node: Node,
    /// The node's own face on its forwarder.
    face: FaceId,
}

/// What a test asks the rig for.
#[derive(Clone, Default)]
struct Options {
    /// Bob's host reads its rings at his forwarder (`true`) or has no engine; `None`: no host.
    bob_host: Option<bool>,
    /// Carol has a host (it attaches rings).
    carol_host: bool,
    /// Dave is on bob's forwarder, with no host.
    dave: bool,
    /// Dave's connection can be stalled.
    dave_stall: bool,
    /// The flow-control clocks of bob's rings.
    timing: Option<RingTiming>,
}

impl Options {
    fn ringed() -> Options {
        Options {
            bob_host: Some(true),
            carol_host: true,
            ..Options::default()
        }
    }
}

struct Rig {
    s: Site,
    r: Site,
    bob: Party,
    carol: Party,
    dave: Option<Party>,
    dave_stall: Arc<AtomicBool>,
    host_s: Option<Arc<RingHost>>,
    _host_r: Option<Arc<RingHost>>,
    bob_heap: Heap,
    carol_heap: Heap,
    dave_heap: Option<Heap>,
    _links: (LinkHandle, LinkHandle, [Arc<LinkEndpoint>; 2]),
}

impl Rig {
    async fn new(options: Options) -> Rig {
        static TRACING: std::sync::Once = std::sync::Once::new();
        TRACING.call_once(|| {
            let _ = tracing_subscriber::fmt()
                .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
                .with_test_writer()
                .try_init();
        });
        let mut devs = world(&DEVICES).await;
        let s = Site::start().await;
        let r = Site::start().await;

        // One link between the two forwarders: `a` is carol's side, `b` bob's.
        let (id_a, id_b) = (r.engine.faces().alloc_id(), s.engine.faces().alloc_id());
        let (la, lb, eps) = pair::connect_ids(
            &LinkTransportConfig::default(),
            &tokio::runtime::Handle::current(),
            &tokio::runtime::Handle::current(),
            id_a,
            id_b,
        )
        .await;
        let (ha, hb) = (la.handle.clone(), lb.handle.clone());
        let (face_a, face_b) = (Face::from_transport(la.face), Face::from_transport(lb.face));
        r.engine
            .add_composed_face(face_a, r.cancel.child_token(), FacePersistency::Persistent);
        s.engine
            .add_composed_face(face_b, s.cancel.child_token(), FacePersistency::Persistent);
        let all = [0usize, 1, 2];
        s.route(&[1], id_b);
        for p in all {
            s.engine
                .fib()
                .add_nexthop(&ndn_security::sync_group(&name(PEOPLE[p])), id_b, 1);
            r.engine
                .fib()
                .add_nexthop(&ndn_security::sync_group(&name(PEOPLE[p])), id_a, 1);
        }
        r.route(&[0, 2], id_a);

        let dave_stall = Arc::new(AtomicBool::new(false));
        let dev_dave = devs.pop().unwrap();
        let dev_carol = devs.pop().unwrap();
        let dev_bob = devs.pop().unwrap();
        let store = || Arc::new(MemoryStore::new()) as Arc<dyn DataStore>;
        let bob = s.node(&dev_bob, store(), None).await;
        let carol = r.node(&dev_carol, store(), None).await;
        let dave = if options.dave {
            let stall = options.dave_stall.then(|| Arc::clone(&dave_stall));
            Some(s.node(&dev_dave, store(), stall).await)
        } else {
            None
        };

        let host_s = options.bob_host.map(|engine| {
            let mut cfg = RingHostConfig {
                local_only: true,
                ..RingHostConfig::default()
            };
            if let Some(timing) = options.timing {
                cfg.timing = timing;
            }
            let binding = engine.then(|| EngineBinding {
                engine: s.engine.clone(),
                registrant: bob.face,
            });
            Arc::new(RingHost::new(cfg, binding))
        });
        if let Some(host) = &host_s {
            bob.node
                .handle()
                .attach_ring_host(Arc::clone(host) as Arc<_>);
        }
        let host_r = options.carol_host.then(|| {
            Arc::new(RingHost::new(
                RingHostConfig {
                    local_only: true,
                    ..RingHostConfig::default()
                },
                None,
            ))
        });
        if let Some(host) = &host_r {
            carol
                .node
                .handle()
                .attach_ring_host(Arc::clone(host) as Arc<_>);
        }

        let share = Share {
            readers: Readers::Persons(PEOPLE.iter().map(|p| name(p)).collect()),
            writers: vec![name(PEOPLE[0])],
        };
        let bob_heap = bob.node.create(&space(), share).await.unwrap();
        let carol_heap = carol.node.open(&space()).await.unwrap();
        let dave_heap = match &dave {
            Some(d) => Some(d.node.open(&space()).await.unwrap()),
            None => None,
        };
        Rig {
            s,
            r,
            bob,
            carol,
            dave,
            dave_stall,
            host_s,
            _host_r: host_r,
            bob_heap,
            carol_heap,
            dave_heap,
            _links: (ha, hb, eps),
        }
    }
}

// ---- helpers ----

fn live(heap: &Heap) -> Items {
    heap.get(
        Select::Prefix(Name::root()),
        GetOptions {
            kept: false,
            ..GetOptions::default()
        },
    )
    .expect("a member of the space")
}

/// `asker` asks `sender`'s device for its channel of `mode` until it answers (the space's record
/// takes a moment to reach the asker, over the link).
async fn ask(asker: &Node, sender: &Node, mode: ChannelMode) -> ChannelInfo {
    let (asker, sender) = (asker.handle(), sender.name().clone());
    let start = Instant::now();
    loop {
        match asker.ask_channel_in(&space(), &sender, mode).await {
            Ok(info) => return info,
            Err(_) if start.elapsed() < Duration::from_secs(30) => {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            Err(e) => panic!(
                "{} asked {sender} for a channel: {e} ({:?})",
                asker.name(),
                e.next()
            ),
        }
    }
}

async fn next_or_notice(items: &mut Items) -> Result<Got, GetNotice> {
    tokio::time::timeout(Duration::from_secs(20), items.next())
        .await
        .expect("an item within 20 s")
        .expect("the items did not end")
}

async fn next_item(items: &mut Items) -> Got {
    next_or_notice(items)
        .await
        .unwrap_or_else(|notice| panic!("a notice where a message was due: {notice:?}"))
}

/// Carol reads bob's ring: wait until her route is given up at both forwarders (bob's keeps
/// `others` sinks of other receivers) and stays so for 1.5 s. Her explicit ask and the ask her node
/// makes when bob announces the channel are both answered, and each answer's Data installs her
/// face as a sink on its way; each is given up with an `Unsub`. What the test sends next must find
/// none of it standing.
async fn on_the_ring(rig: &Rig, info: &ChannelInfo, others: usize) {
    let channel = SideId(info.channel);
    let (s, r) = (rig.s.engine.side(), rig.r.engine.side());
    let (start, mut quiet_since) = (Instant::now(), None::<Instant>);
    loop {
        if (s.sinks(channel), r.sinks(channel)) == (others, 0) {
            let since = *quiet_since.get_or_insert_with(Instant::now);
            if since.elapsed() >= Duration::from_millis(1_500) {
                return;
            }
        } else {
            quiet_since = None;
        }
        assert!(
            start.elapsed() < Duration::from_secs(30),
            "carol's route was not given up: at bob's forwarder {} sink(s) {:?}, at hers {} sink(s) {:?}",
            s.sinks(channel),
            s.stats(),
            r.sinks(channel),
            r.stats()
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

fn ring_of(rig: &Rig, info: &ChannelInfo) -> Arc<ndn_ring_host::RingCarrier> {
    let ring = ndn_heap::wire::ring_name(rig.bob.node.name(), info.channel, &[0; 8]);
    rig.host_s
        .as_ref()
        .expect("bob has a host")
        .ring(&ring)
        .expect("bob's channel has a ring on his host")
}

/// A payload of `size` octets that says which message it is and is all that number's octet after
/// the first four.
fn payload(i: u32, size: usize) -> Bytes {
    let mut p = vec![(i % 251) as u8; size];
    p[..4].copy_from_slice(&i.to_be_bytes());
    Bytes::from(p)
}

fn number(bytes: &[u8]) -> u32 {
    u32::from_be_bytes(bytes[..4].try_into().unwrap())
}

fn whole(bytes: &[u8], size: usize) -> bool {
    let i = number(bytes);
    bytes.len() == size && bytes[4..].iter().all(|b| *b == (i % 251) as u8)
}

/// `count` `Latest` emissions of `size` octets on `path`, read as they come: each one that
/// arrives is whole and newer than the one before, and the newest arrives.
async fn latest_run(bob: &Heap, items: &mut Items, path: &Name, size: usize, count: u32) -> u32 {
    let emitting = async {
        for i in 0..count {
            bob.emit(path, payload(i, size), EmitOptions::latest())
                .await
                .unwrap();
            if i % 20 == 19 {
                tokio::task::yield_now().await;
            }
        }
    };
    let reading = async {
        let (mut last, mut got) = (None::<u32>, 0u32);
        loop {
            // A lossy lane may lap a reader that is slower than the writer: it is told, and goes on.
            let item = match next_or_notice(items).await {
                Ok(item) => item,
                Err(GetNotice::Lagged { .. }) => continue,
                Err(other) => panic!("{other:?}"),
            };
            assert_eq!(&item.path, path);
            assert!(
                whole(&item.bytes, size),
                "message {} is torn",
                number(&item.bytes)
            );
            let i = number(&item.bytes);
            assert!(
                last.is_none_or(|l| i > l),
                "{i} came after {last:?}: out of order"
            );
            last = Some(i);
            got += 1;
            if i == count - 1 {
                return got;
            }
        }
    };
    let ((), got) = tokio::join!(emitting, reading);
    got
}

// ---- Latest, both sizes ----

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn latest_64_bytes_and_64_kib_cross_a_real_ring_and_the_reader_nodes_table_sees_no_channel_frame()
 {
    let rig = Rig::new(Options::ringed()).await;
    let mut items = live(&rig.carol_heap);
    let info = ask(&rig.carol.node, &rig.bob.node, ChannelMode::Latest).await;
    common::eventually("HELLO", 20, || items.hello_seen()).await;
    on_the_ring(&rig, &info, 0).await;

    // Carol attached to bob's ring (the one audience reader), and told the route once and no more.
    let ring = ring_of(&rig, &info);
    assert_eq!(ring.attaches(), 1, "carol attached to bob's ring");
    let view = ring
        .relay_view()
        .expect("bob's engine holds the ring's relay slot");
    eventually("bob's engine was told an Unsub", 10, || view.unsubs() >= 1).await;
    assert!(
        view.unsubs() <= 2,
        "one Unsub for each answer, no more: {}",
        view.unsubs()
    );
    assert_eq!(view.keeps(), 0, "and no Keep");

    // Carol gave her route up with an Unsub for each answer to her asks (her explicit ask and the
    // one her node makes when bob announces the channel: one or two), which her own forwarder has
    // taken. The welcome's
    // frames and the Unsub race (the sender writes them as soon as she attached, she sends it as
    // soon as she did), so a frame or two of the welcome may have come by the route before it;
    // after it, none can.
    eventually("her forwarder took the Unsub", 10, || {
        rig.r.engine.side().stats().unsubs >= 1
    })
    .await;
    let before = rig.r.engine.side().stats();

    let small = latest_run(&rig.bob_heap, &mut items, &name("/m"), 64, 1_000).await;
    let big = latest_run(&rig.bob_heap, &mut items, &name("/big"), 64 * 1024, 40).await;
    eprintln!("received {small} of 1000 messages of 64 B, {big} of 40 of 64 KiB");
    assert!(small >= 1 && big >= 1);

    // Carol's own forwarder saw no channel frame of these 1,040 emissions: they came over the
    // ring, not over her face. It saw the Unsub of her attach, and no Keep.
    let side = rig.r.engine.side().stats();
    assert_eq!(side.frames_out, before.frames_out, "{side:?}");
    assert_eq!(side.keeps, 0, "no Keep: {side:?}");
    assert_eq!(
        side.unsubs, before.unsubs,
        "no Unsub after the last answer's: {side:?}"
    );
    assert_eq!(
        rig.r.engine.side().sinks(SideId(info.channel)),
        0,
        "no route of hers is left"
    );
    assert_eq!(ring.unrouted(), 0);
}

// ---- Reliable, Window, a fragmented message ----

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reliable_1_kib_in_order_with_a_slow_items_makes_the_writer_wait_and_drops_nothing() {
    let rig = Rig::new(Options::ringed()).await;
    let mut items = live(&rig.carol_heap);
    let info = ask(&rig.carol.node, &rig.bob.node, ChannelMode::Reliable).await;
    common::eventually("HELLO", 20, || items.hello_seen()).await;
    on_the_ring(&rig, &info, 0).await;
    let ring = ring_of(&rig, &info);
    let path = name("/r");
    let total = 20_000u32;
    let emitted = AtomicU64::new(0);

    let emitting = async {
        for i in 0..total {
            rig.bob_heap
                .emit(&path, payload(i, 1024), EmitOptions::reliable())
                .await
                .expect("bob is a writer");
            emitted.fetch_add(1, Ordering::SeqCst);
        }
    };
    let reading = async {
        // Nothing is read: 20 MB fits no queue between the writer and the reader (the items'
        // 1 MiB, the receiver's pipeline, the ring's 32 frames), so the reader's pipeline stops,
        // its cursor stops, and the writer waits.
        let (mut last, mut still) = (u64::MAX, 0);
        while still < 8 {
            tokio::time::sleep(Duration::from_millis(100)).await;
            let now = emitted.load(Ordering::SeqCst);
            if now == last {
                still += 1;
            } else {
                (last, still) = (now, 0);
            }
        }
        assert!(
            last < total as u64,
            "the writer waited for the slow reader ({last} of {total} written)"
        );
        for expected in 0..total {
            let got = match next_or_notice(&mut items).await {
                Ok(got) => got,
                Err(notice) => panic!(
                    "message {expected}: {notice:?}; the ring: {:?}, unrouted {}, emitted {}",
                    ring.stats(),
                    ring.unrouted(),
                    emitted.load(Ordering::SeqCst)
                ),
            };
            assert!(whole(&got.bytes, 1024), "message {expected} is torn");
            assert_eq!(number(&got.bytes), expected, "in order, none dropped");
        }
    };
    tokio::time::timeout(Duration::from_secs(120), async {
        tokio::join!(emitting, reading)
    })
    .await
    .expect("the writer resumes as the reader reads");
    let stats = ring.stats();
    assert_eq!(stats.readers_demoted, 0, "{stats:?}");
    assert_eq!(ring.unrouted(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_window_joiner_gets_its_replay_over_the_ring_and_a_fragmented_message_arrives_whole() {
    let rig = Rig::new(Options::ringed()).await;
    let path = name("/w");
    for i in 0..5u32 {
        rig.bob_heap
            .emit(&path, payload(i, 100), EmitOptions::window(Window::DEFAULT))
            .await
            .unwrap();
    }
    let mut items = live(&rig.carol_heap);
    let info = ask(&rig.carol.node, &rig.bob.node, ChannelMode::Window).await;
    for i in 0..5u32 {
        let got = next_item(&mut items).await;
        assert_eq!(
            (number(&got.bytes), got.bytes.len()),
            (i, 100),
            "replayed in order"
        );
    }
    on_the_ring(&rig, &info, 0).await;
    let ring = ring_of(&rig, &info);
    assert_eq!(ring.attaches(), 1);
    rig.bob_heap
        .emit(&path, payload(5, 100), EmitOptions::window(Window::DEFAULT))
        .await
        .unwrap();
    assert_eq!(
        number(&next_item(&mut items).await.bytes),
        5,
        "and the live ones follow"
    );

    // 600 KiB is a run of fragments, each a stream frame of the ring, put together whole.
    let rig = Rig::new(Options::ringed()).await;
    let mut items = live(&rig.carol_heap);
    let info = ask(&rig.carol.node, &rig.bob.node, ChannelMode::Reliable).await;
    common::eventually("HELLO", 20, || items.hello_seen()).await;
    on_the_ring(&rig, &info, 0).await;
    let big: Vec<u8> = (0..600 * 1024).map(|i| (i % 251) as u8).collect();
    rig.bob_heap
        .emit(
            &name("/big"),
            Bytes::from(big.clone()),
            EmitOptions::reliable(),
        )
        .await
        .unwrap();
    let got = next_item(&mut items).await;
    assert_eq!(got.bytes.len(), big.len());
    assert_eq!(&got.bytes[..], &big[..], "whole and unchanged");
    assert!(
        ring_of(&rig, &info).stats().stream_published >= 5,
        "a run of stream frames"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_demoted_reader_is_told_lagged_and_the_writer_goes_on() {
    let timing = RingTiming {
        hold_max: Duration::from_millis(400),
        penalty_base: Duration::from_secs(60),
        ..RingTiming::default()
    };
    let rig = Rig::new(Options {
        timing: Some(timing),
        ..Options::ringed()
    })
    .await;
    let mut items = live(&rig.carol_heap);
    let info = ask(&rig.carol.node, &rig.bob.node, ChannelMode::Reliable).await;
    common::eventually("HELLO", 20, || items.hello_seen()).await;
    on_the_ring(&rig, &info, 0).await;
    let ring = ring_of(&rig, &info);
    let path = name("/lag");
    let total = 60u32;

    // Carol's items are not read: 6 MB is more than the items' queue, her pipeline and the lane's
    // 32 frames hold, so the writer waits for her, and after 400 ms demotes her and goes on.
    let start = Instant::now();
    for i in 0..total {
        tokio::time::timeout(
            Duration::from_secs(30),
            rig.bob_heap
                .emit(&path, payload(i, 100 * 1024), EmitOptions::reliable()),
        )
        .await
        .expect("the writer was not held for ever")
        .unwrap();
    }
    assert!(
        start.elapsed() >= Duration::from_millis(300),
        "it waited for her first"
    );
    assert_eq!(ring.stats().readers_demoted, 1);

    // She reads: what she had, a notice that says frames were lost, and then the newest.
    let (mut seen, mut lagged) = (Vec::new(), 0u64);
    while seen.last() != Some(&(total - 1)) {
        match next_or_notice(&mut items).await {
            Ok(got) => {
                assert!(whole(&got.bytes, 100 * 1024));
                seen.push(number(&got.bytes));
            }
            Err(GetNotice::Lagged { missed }) => lagged += missed,
            Err(other) => panic!("{other:?}"),
        }
    }
    assert!(lagged > 0, "the demoted reader is told it lost frames");
    assert!(
        seen.windows(2).all(|w| w[0] < w[1]),
        "what she got is in order: {seen:?}"
    );
    assert!(
        (seen.len() as u32) < total,
        "she lost some of them: {}",
        seen.len()
    );
}

// ---- the forwarder and the ring: no duplicates ----

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_receiver_on_the_ring_and_one_behind_the_forwarder_each_get_every_message_once() {
    let rig = Rig::new(Options {
        dave: true,
        ..Options::ringed()
    })
    .await;
    let (mut carol, mut dave) = (live(&rig.carol_heap), live(rig.dave_heap.as_ref().unwrap()));
    let on_ring = ask(&rig.carol.node, &rig.bob.node, ChannelMode::Reliable).await;
    let behind = ask(
        &rig.dave.as_ref().unwrap().node,
        &rig.bob.node,
        ChannelMode::Reliable,
    )
    .await;
    assert_eq!(
        on_ring.channel, behind.channel,
        "one channel of bob's, two receivers"
    );
    common::eventually("HELLO at carol", 20, || carol.hello_seen()).await;
    common::eventually("HELLO at dave", 20, || dave.hello_seen()).await;
    let ring = ring_of(&rig, &on_ring);
    let view = ring.relay_view().unwrap();
    let channel = SideId(on_ring.channel);
    assert_eq!(
        ring.attaches(),
        1,
        "carol is the ring's reader, dave is not"
    );
    eventually("dave's Keep reached the ring's relay page", 10, || {
        view.keeps() >= 1
    })
    .await;
    eventually("only dave's route is left at bob's forwarder", 10, || {
        rig.s.engine.side().sinks(channel) == 1
    })
    .await;

    let total = 300u32;
    let path = name("/dup");
    for i in 0..total {
        rig.bob_heap
            .emit(&path, payload(i, 512), EmitOptions::reliable())
            .await
            .unwrap();
    }
    for (who, items) in [("carol", &mut carol), ("dave", &mut dave)] {
        for expected in 0..total {
            let got = next_item(items).await;
            assert_eq!(number(&got.bytes), expected, "{who}: in order, none twice");
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(500), items.next())
                .await
                .is_err(),
            "{who} was given nothing after the last message"
        );
    }
    let side = rig.s.engine.side().stats();
    assert!(
        side.frames_out >= 1 && side.bytes_out >= total as u64 * 512,
        "the forwarder carried the frames to dave: {side:?}"
    );
}

// ---- the ring ends ----

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_ring_that_ends_makes_the_receiver_ask_again_and_fall_back_to_the_route() {
    let rig = Rig::new(Options::ringed()).await;
    let items = live(&rig.carol_heap);
    let info = ask(&rig.carol.node, &rig.bob.node, ChannelMode::Latest).await;
    common::eventually("HELLO", 20, || items.hello_seen()).await;
    let ring_name = ndn_heap::wire::ring_name(rig.bob.node.name(), info.channel, &[0; 8]);
    let host = rig.host_s.as_ref().unwrap();
    let side = rig.s.engine.side();
    let channel = SideId(info.channel);
    assert!(host.ring(&ring_name).is_some());
    // Carol is on the ring: her Unsub takes her route out of bob's forwarder, and she sends no Keep.
    let start = Instant::now();
    while side.sinks(channel) != 0 {
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "her route is still at bob's forwarder: {:?} {:?} / hers: {:?}",
            side.stats(),
            side.list(),
            rig.r.engine.side().stats()
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(side.stats().keeps, 0);

    // The ring's writer leaves. Carol's reader reads the end, she asks bob again at once, and the
    // answer (the same channel, its ring gone) is not attached to again: she is an ordinary
    // receiver of the route now, with a route and Keeps.
    assert!(host.end_ring(&ring_name), "the ring was live and is ended");
    // (A route that stands is not yet a Keep: the first one goes out when the answer is taken
    // in, and the maintenance pass sends the rest every 10 s.)
    eventually("carol is a receiver of the route", 20, || {
        side.sinks(channel) >= 1
    })
    .await;
    let start = Instant::now();
    while side.stats().keeps < 1 {
        assert!(
            start.elapsed() < Duration::from_secs(25),
            "no Keep reached bob's forwarder: {:?} {:?} / hers: {:?} {:?}",
            side.stats(),
            side.list(),
            rig.r.engine.side().stats(),
            rig.r.engine.side().list()
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(host.ring(&ring_name).is_none());
}

// ---- a sink without room ----

/// What a run of `Latest` emissions into a sink that does not read came to.
struct Coalesced {
    received: Vec<u32>,
    /// Datagrams the carrier refused `Full` (the ring carrier counts them; the link's refusals are
    /// the engine's `held_back`).
    full: u64,
    held_back: u64,
    sink_full: u64,
    /// What the ring and the forwarder said at the end of the emissions (for a failure's message).
    detail: String,
    /// Datagrams the ring carrier wrote.
    published: u64,
}

async fn latest_into_a_sink_with_no_room(ring: bool) -> Coalesced {
    let rig = Rig::new(Options {
        bob_host: ring.then_some(true),
        dave: true,
        dave_stall: true,
        ..Options::default()
    })
    .await;
    let dave = rig.dave_heap.as_ref().unwrap();
    let mut items = live(dave);
    let info = ask(
        &rig.dave.as_ref().unwrap().node,
        &rig.bob.node,
        ChannelMode::Latest,
    )
    .await;
    common::eventually("HELLO", 20, || items.hello_seen()).await;
    // Dave's connection stops reading: his face's queue fills, and the route's sink has no room.
    rig.dave_stall.store(true, Ordering::SeqCst);
    let total = 5_000u32;
    let path = name("/c");
    for i in 0..total {
        rig.bob_heap
            .emit(&path, payload(i, 64), EmitOptions::latest())
            .await
            .unwrap();
        if i % 10 == 9 {
            tokio::task::yield_now().await;
        }
        if i % 250 == 249 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
    let published = if ring {
        ring_of(&rig, &info).stats().published
    } else {
        0
    };
    let detail = if ring {
        let carrier = ring_of(&rig, &info);
        format!(
            "{:?} held {:?} limit {:?}, forwarder {:?}",
            carrier.stats(),
            carrier.relay_view().map(|v| v.datagram_held()),
            carrier.relay_view().map(|v| v.sink_limit()),
            rig.s.engine.side().stats()
        )
    } else {
        String::new()
    };
    let full = if ring {
        ring_of(&rig, &info).refused_full()
    } else {
        0
    };
    rig.dave_stall.store(false, Ordering::SeqCst);
    let mut received = Vec::new();
    loop {
        match next_or_notice(&mut items).await {
            Ok(got) => {
                received.push(number(&got.bytes));
                if number(&got.bytes) == total - 1 {
                    break;
                }
            }
            Err(GetNotice::Lagged { .. }) => {}
            Err(other) => panic!("{other:?}"),
        }
    }
    let side = rig.s.engine.side().stats();
    Coalesced {
        received,
        full,
        held_back: side.held_back,
        sink_full: side.sink_full,
        detail,
        published,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sink_without_room_sets_hold_and_the_senders_latest_queue_coalesces() {
    let link = latest_into_a_sink_with_no_room(false).await;
    let ring = latest_into_a_sink_with_no_room(true).await;
    eprintln!(
        "link: {} received, held_back {}, sink_full {}\nring: {} received, carrier Full {}, held_back {}, sink_full {}",
        link.received.len(),
        link.held_back,
        link.sink_full,
        ring.received.len(),
        ring.full,
        ring.held_back,
        ring.sink_full
    );
    for (what, run) in [("link", &link), ("ring", &ring)] {
        assert!(
            run.received.windows(2).all(|w| w[0] < w[1]),
            "{what}: in order"
        );
        assert_eq!(
            run.received.last(),
            Some(&4_999),
            "{what}: the newest arrives"
        );
        assert!(
            run.received.len() < 2_500,
            "{what}: a sink with no room coalesced the Latest queue, not 5,000 delivered: {}",
            run.received.len()
        );
    }
    // The same coalescing: what a sink with no room lets through is what its queue held, whichever
    // carrier the frames came by (both ran the same 5,000 emissions into the same sink).
    let (r, l) = (ring.received.len(), link.received.len());
    assert!(
        r >= 1 && r <= 2 * l + 64 && l <= 2 * r + 64,
        "the ring delivered {r} messages and the link {l}: a sink's queue holds what it holds, \
         whichever carrier fills it"
    );
    // The hold reached the carrier as `Full`, and the engine dropped what it could not hand on.
    let said = format!(
        "ring: {} received, carrier Full {}, held_back {}, sink_full {}; link: {} received, \
         held_back {}, sink_full {}; {}",
        ring.received.len(),
        ring.full,
        ring.held_back,
        ring.sink_full,
        link.received.len(),
        link.held_back,
        link.sink_full,
        ring.detail
    );
    // The hold reaches the sender as `Full` when it tries and as a wait for room (`on_ready`) when
    // it asked to be called back: either way it stops writing. The ring got a few hundred frames
    // (what the sink's queue took, and what the writer wrote before it read the hold), not the
    // thousands the emissions would make if nothing held the sender.
    assert!(
        ring.published > 0 && ring.published < 2_500,
        "the hold stopped the sender: {said}"
    );
    // The forwarder's ring reader held the datagram no sink had room for (it read no more of the
    // ring until room returned) rather than dropping it.
    assert!(
        ring.held_back > 0,
        "the forwarder held datagrams at the full sink: {said}"
    );
    assert!(link.held_back > 0, "the link carrier was held back: {said}");
}

// ---- the route is given up for every answer ----

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_second_answer_to_a_ring_attached_session_is_given_up_again() {
    let rig = Rig::new(Options::ringed()).await;
    let items = live(&rig.carol_heap);
    let info = ask(&rig.carol.node, &rig.bob.node, ChannelMode::Latest).await;
    common::eventually("HELLO", 20, || items.hello_seen()).await;
    let ring = ring_of(&rig, &info);
    // Asked again (an announce-driven ask racing the explicit one, a renewal: both happen), bob
    // answers again, and each answer's Data installs carol's face as a sink at every forwarder it
    // passes. Carol is on the ring: each answer is given up with an Unsub, and none is kept.
    for _ in 0..4 {
        let again = ask(&rig.carol.node, &rig.bob.node, ChannelMode::Latest).await;
        assert_eq!(again.channel, info.channel, "the same channel");
    }
    let channel = SideId(info.channel);
    let (s, r) = (rig.s.engine.side(), rig.r.engine.side());
    let start = Instant::now();
    while s.sinks(channel) != 0 || r.sinks(channel) != 0 {
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "carol reads the ring, yet a route of hers stands: at bob's forwarder {} sink(s) {:?}, \
             at hers {} sink(s) {:?}",
            s.sinks(channel),
            s.stats(),
            r.sinks(channel),
            r.stats()
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(
        (s.sinks(channel), r.sinks(channel)),
        (0, 0),
        "and it stays given up"
    );
    assert_eq!(
        (s.stats().keeps, r.stats().keeps),
        (0, 0),
        "no Keep for the route"
    );
    assert_eq!(ring.attaches(), 1, "she attached the ring once");
}

// ---- a flood to a receiver behind the link, with and without bob's ring host ----

/// What a flood to carol (no host: she reads by the route, over the QUIC link, whose datagram
/// queue is bounded) came to.
struct Flood {
    emitted: u32,
    received: u32,
    /// The highest message number carol got: `emitted - 1` when the newest arrived.
    newest: Option<u32>,
    /// What the forwarder and bob's ring said at the end (for a failure's message).
    detail: String,
}

/// Bob floods messages of `mode` and `size` octets over `names` names, round robin, for `run`,
/// with his ring host bound at his forwarder (`host`: the origin ring carries his frames to the
/// forwarder) or with none (his node sends by its own face). Carol counts what arrives, each
/// message whole, until 2 s pass with nothing new after the run. The N2 (`Latest`) and N2R
/// (`Reliable`) shapes of channel.md §16, each with and without a ring host.
async fn flood(host: bool, mode: ChannelMode, size: usize, names: u32, run: Duration) -> Flood {
    let rig = Rig::new(Options {
        bob_host: host.then_some(true),
        ..Options::default()
    })
    .await;
    let mut items = live(&rig.carol_heap);
    let info = ask(&rig.carol.node, &rig.bob.node, mode).await;
    common::eventually("HELLO", 20, || items.hello_seen()).await;
    let paths: Vec<Name> = (0..names).map(|n| name(&format!("/f/{n}"))).collect();
    let emit = match mode {
        ChannelMode::Latest => EmitOptions::latest(),
        _ => EmitOptions::reliable(),
    };
    let (emitted, done) = (AtomicU64::new(0), AtomicBool::new(false));
    let emitting = async {
        let end = Instant::now() + run;
        let mut i = 0u32;
        while Instant::now() < end {
            let path = &paths[(i % names) as usize];
            rig.bob_heap
                .emit(path, payload(i, size), emit)
                .await
                .unwrap();
            i += 1;
            emitted.store(u64::from(i), Ordering::Relaxed);
            if i.is_multiple_of(20) {
                tokio::task::yield_now().await;
            }
        }
        done.store(true, Ordering::SeqCst);
    };
    let reading = async {
        let (mut got, mut newest) = (0u32, None::<u32>);
        let quiet = Duration::from_secs(2);
        // Until a whole 2 s window that began after the last emission passes with nothing new.
        loop {
            let after = done.load(Ordering::SeqCst);
            match tokio::time::timeout(quiet, items.next()).await {
                Ok(Some(Ok(item))) => {
                    assert!(
                        whole(&item.bytes, size),
                        "message {} is torn",
                        number(&item.bytes)
                    );
                    got += 1;
                    newest = newest.max(Some(number(&item.bytes)));
                }
                Ok(Some(Err(GetNotice::Lagged { .. }))) => {}
                Ok(Some(Err(other))) => panic!("{other:?}"),
                Ok(None) => panic!("the items ended"),
                Err(_) if after => return (got, newest),
                Err(_) => {}
            }
        }
    };
    let ((), (received, newest)) = tokio::join!(emitting, reading);
    let detail = format!(
        "forwarder {:?}; ring {:?}",
        rig.s.engine.side().stats(),
        host.then(|| {
            let ring = ring_of(&rig, &info);
            (
                ring.stats(),
                ring.refused_full(),
                ring.relay_view()
                    .map(|v| (v.datagram_held(), v.sink_limit())),
            )
        })
    );
    Flood {
        emitted: emitted.load(Ordering::Relaxed) as u32,
        received,
        newest,
        detail,
    }
}

/// A 1 MiB `Latest` message is fragmented on the stream (channel.md §19): with bob's ring host
/// bound, the ring's stream lane (128 KiB frames: nine fragments and a checkpoint between them)
/// carries the fragments to his forwarder and on over the link. However many emissions a newer
/// one replaced, the newest arrives whole (R33: nothing arrived, the stream lane was busy writing
/// the checkpoints of runs that had been replaced).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_1_mib_latest_flood_over_the_origin_ring_delivers_the_newest() {
    let ring = flood(
        true,
        ChannelMode::Latest,
        1 << 20,
        256,
        Duration::from_secs(2),
    )
    .await;
    eprintln!(
        "1 MiB Latest, ring host bound: {} of {} received, newest {:?}; {}",
        ring.received, ring.emitted, ring.newest, ring.detail
    );
    assert_eq!(
        ring.newest,
        Some(ring.emitted - 1),
        "the newest of {} 1 MiB Latest messages did not arrive over the ring ({} did): {}",
        ring.emitted,
        ring.received,
        ring.detail
    );
}

/// Measurement (timing-sensitive, so not a default test): N2 (`Latest`) and N2R (`Reliable`) at
/// 1 KiB, 8 KiB, 64 KiB and 1 MiB over 256 names for 2 s each, with no ring host and with bob's
/// bound. Every row is printed first; then: every row delivers, and 1 KiB and 8 KiB `Latest`
/// arrive at least half as fast with the ring host as with none.
/// `cargo test --release -p ndn-ring-host --test node_rings -- --ignored --nocapture
/// flood_with_and_without` prints the rows (channel.md §16, "no ring host").
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "measurement: throughput depends on the host's load"]
async fn flood_with_and_without_a_ring_host() {
    let run = Duration::from_secs(2);
    let mut rows = Vec::new();
    for mode in [ChannelMode::Latest, ChannelMode::Reliable] {
        for size in [1usize << 10, 8 << 10, 64 << 10, 1 << 20] {
            let plain = flood(false, mode, size, 256, run).await;
            let ring = flood(true, mode, size, 256, run).await;
            eprintln!(
                "{mode:?} {size} B: no host {} of {} received ({:.0}/s); ring host {} of {} \
                 received ({:.0}/s), {:.0} %\n  no host: {}\n  ring: {}",
                plain.received,
                plain.emitted,
                f64::from(plain.received) / run.as_secs_f64(),
                ring.received,
                ring.emitted,
                f64::from(ring.received) / run.as_secs_f64(),
                100.0 * f64::from(ring.received) / f64::from(plain.received.max(1)),
                plain.detail,
                ring.detail
            );
            rows.push((mode, size, plain.received, ring.received));
        }
    }
    for (mode, size, plain, ring) in rows {
        assert!(ring >= 1 && plain >= 1, "{mode:?} {size} B delivers");
        if mode == ChannelMode::Latest && size <= 8 << 10 {
            assert!(
                2 * ring >= plain,
                "{size} B Latest: the ring host delivered {ring} and no host {plain}: under half"
            );
        }
    }
}
