//! SHAPES-RING stage 4, end to end: ONE sender (bob) with a [`RingHost`] bound at its forwarder
//! (E1), TWO local readers (carol, dave) on that forwarder that attach to the sender's ring (each
//! with a host of its own, none bound), and a REMOTE node (erin) with a forwarder of her own (E2),
//! joined to E1 by a real QUIC link, that gets the same frames through E1's forwarder reading the
//! ring.
//!
//! What the tests hold: the frames leave the sender once (the ring's writer count, E1's route
//! counter and the one sink of E1's route agree, the local readers are no sink), `Reliable` is
//! every message in order once on all three paths (and a 600 KiB message whole), `Latest` keeps the
//! newest per path with a paced writer, every item is `Trust::Verified` (a checkpoint listed it
//! before it was given) on the ring and over the link, tampered and hand-built frames put into the
//! ring reach nobody, a reader that stops reading is demoted and told `Lagged` while the others
//! read on, and a sender that leaves ends the channel at every reader and takes the route, the
//! binding and the ring's socket with it.
//!
//! The node harness (keys and trust for the link's signed asks, the QUIC pair, the sites) is the one
//! of `node_rings.rs`; a sender-side [`CarrierHost`] wraps the ring host and counts every frame the
//! heap hands to the ring's carrier, and puts frames of its own into the ring on request.

#![cfg(target_os = "linux")]

mod common;
#[path = "../../ndn-face-quic/examples/common/pair.rs"]
#[allow(dead_code)]
mod pair;

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use ndn_app::EngineAppExt;
use ndn_engine::side::SideId;
use ndn_engine::{EngineBuilder, EngineConfig, ForwarderEngine};
use ndn_face_quic::{LinkEndpoint, LinkHandle, LinkTransportConfig};
use ndn_face_shm::RingTiming;
use ndn_face_shm::ring_carrier::served_here;
use ndn_heap::{
    CHECKPOINT_DEFAULT, Carrier, CarrierFuture, CarrierHost, CarrierRefused, ChannelInfo,
    ChannelMode, Config, EmitOptions, EndReason, GetNotice, GetOptions, Got, Heap, Items, Kind,
    LiveEnd, Name, Node, Readers, RingAttached, RingOffered, RingRefused, Select, Share, Transport,
    Trust,
};
use ndn_ring_host::{EngineBinding, RingHost, RingHostConfig};
use ndn_security::{
    Certificate, SecurityManager, SecurityProfile, SignedTrustContext, TrustSchema, Validator,
};
use ndn_sync::{DataStore, MemoryStore};
use ndn_transport::{Face, FaceId, FacePersistency};
use tokio_util::sync::CancellationToken;

const PEOPLE: [&str; 4] = ["/bob", "/carol", "/dave", "/erin"];
const DEVICES: [&str; 4] = ["/bob/phone", "/carol/tablet", "/dave/watch", "/erin/laptop"];

fn name(uri: &str) -> Name {
    uri.parse().expect("a valid name")
}

fn space() -> Name {
    name("/bob/32=data/e2e")
}

struct Dev {
    name: Name,
    keys: Arc<SecurityManager>,
    validator: Arc<Validator>,
}

/// Each device's key is certified by its namespace's root; every validator holds every anchor and
/// every certificate (the plumbing the link's signed asks and the channel's session Data need).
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

// ---- the tap: what the heap hands to the sender's ring ----

/// Every frame the heap handed to the ring's carrier and the ring took, by what it is, and the
/// frames this test put into the ring itself.
struct Counts {
    route: u64,
    /// Frames the carrier took from the heap (data, checkpoint, control; either lane).
    frames: AtomicU64,
    /// `DATA` frames, and the messages they carry (the count octet of the header).
    data: AtomicU64,
    messages: AtomicU64,
    checkpoints: AtomicU64,
    control: AtomicU64,
    /// Frames this test wrote into the ring itself (tampered, hand-built), taken by the ring.
    injected: AtomicU64,
    /// How many of the next `DATA` datagrams are each preceded by forged frames.
    forge: AtomicU64,
    /// The highest sequence of a checkpoint sent, and the stream data frames sent after a
    /// checkpoint that was numbered later than they were (a checkpoint ahead of the frames it covers).
    last_checkpoint: AtomicU64,
    reordered: AtomicU64,
    /// The stream frames in the order they were taken: octet 1 of each header (0x30 data, 0x31
    /// checkpoint, 0x32 control).
    stream_kinds: Mutex<Vec<u8>>,
}

impl Counts {
    fn new(route: u64) -> Counts {
        Counts {
            route,
            frames: AtomicU64::new(0),
            data: AtomicU64::new(0),
            messages: AtomicU64::new(0),
            checkpoints: AtomicU64::new(0),
            control: AtomicU64::new(0),
            injected: AtomicU64::new(0),
            forge: AtomicU64::new(0),
            last_checkpoint: AtomicU64::new(0),
            reordered: AtomicU64::new(0),
            stream_kinds: Mutex::new(Vec::new()),
        }
    }

    fn note(&self, frame: &[u8]) {
        let seq0 = u64::from_be_bytes(frame[11..19].try_into().unwrap());
        if frame[1] & 0x10 != 0 {
            self.stream_kinds.lock().unwrap().push(frame[1]);
        }
        match frame[1] {
            0x31 => {
                self.last_checkpoint.fetch_max(seq0, Ordering::SeqCst);
            }
            0x30 if seq0 < self.last_checkpoint.load(Ordering::SeqCst) => {
                self.reordered.fetch_add(1, Ordering::SeqCst);
            }
            _ => {}
        }
        self.frames.fetch_add(1, Ordering::SeqCst);
        match frame[1] & 0x0f {
            0 => {
                self.data.fetch_add(1, Ordering::SeqCst);
                self.messages.fetch_add(frame[19] as u64, Ordering::SeqCst);
            }
            1 => {
                self.checkpoints.fetch_add(1, Ordering::SeqCst);
            }
            _ => {
                self.control.fetch_add(1, Ordering::SeqCst);
            }
        }
    }

    /// What the ring's writer must have published: every frame the heap gave it, and ours.
    fn written(&self) -> u64 {
        self.frames.load(Ordering::SeqCst) + self.injected.load(Ordering::SeqCst)
    }
}

struct Tap {
    inner: Arc<dyn Carrier>,
    counts: Arc<Counts>,
}

impl Tap {
    /// The frames put into the ring in front of a genuine `DATA` datagram: a copy with one octet of
    /// the tag changed, one of the ciphertext, one of the authenticated header (the sequence), and
    /// a frame built by hand with a header that names the channel and a body that was never sealed
    /// under its key.
    fn forgeries(genuine: &[u8]) -> Vec<Bytes> {
        let flip = |at: usize| {
            let mut v = genuine.to_vec();
            let at = at.min(v.len() - 1);
            v[at] ^= 0x5a;
            Bytes::from(v)
        };
        let mut built = genuine[..20].to_vec();
        let seq0 = u64::from_be_bytes(genuine[11..19].try_into().unwrap()) + 1_000;
        built[11..19].copy_from_slice(&seq0.to_be_bytes());
        built[19] = 1;
        built.extend((0..64u8).map(|i| i.wrapping_mul(37).wrapping_add(11)));
        vec![
            flip(genuine.len() - 1),
            flip(genuine.len() / 2),
            flip(15),
            Bytes::from(built),
        ]
    }
}

impl Carrier for Tap {
    fn datagram_max(&self) -> usize {
        self.inner.datagram_max()
    }
    fn datagram_max_for(&self, channel: u64) -> usize {
        self.inner.datagram_max_for(channel)
    }
    fn has_stream(&self) -> bool {
        self.inner.has_stream()
    }
    fn stream_frame_max(&self) -> usize {
        self.inner.stream_frame_max()
    }
    fn try_send_datagram(&self, frame: Bytes) -> Result<(), CarrierRefused> {
        let c = &self.counts;
        if frame[1] & 0x0f == 0
            && c.forge
                .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                .is_ok()
        {
            for forged in Tap::forgeries(&frame) {
                if self.inner.try_send_datagram(forged).is_ok() {
                    c.injected.fetch_add(1, Ordering::SeqCst);
                }
            }
        }
        let sent = self.inner.try_send_datagram(frame.clone());
        if sent.is_ok() {
            c.note(&frame);
        }
        sent
    }
    fn send_stream(&self, frame: Bytes) -> CarrierFuture<'_, Result<(), CarrierRefused>> {
        Box::pin(async move {
            let sent = self.inner.send_stream(frame.clone()).await;
            if sent.is_ok() {
                self.counts.note(&frame);
            }
            sent
        })
    }
    fn on_ready(&self, drain: Box<dyn FnOnce() + Send>) {
        self.inner.on_ready(drain);
    }
    fn receiver_added(&self, channel: u64) {
        self.inner.receiver_added(channel);
    }
    fn batch_begin(&self) {
        self.inner.batch_begin();
    }
    fn batch_done(&self) {
        self.inner.batch_done();
    }
}

/// The sender's host as the heap sees it: the ring host, its carriers wrapped in a [`Tap`].
struct TapHost {
    host: Arc<RingHost>,
    taps: Mutex<Vec<Arc<Counts>>>,
}

impl TapHost {
    fn counts(&self, channel: u64) -> Arc<Counts> {
        self.taps
            .lock()
            .unwrap()
            .iter()
            .find(|c| c.route == channel)
            .cloned()
            .expect("the heap offered a ring for this channel")
    }
}

impl CarrierHost for TapHost {
    fn offer_ring(
        &self,
        ring: &Name,
        route: u64,
        frame_max: usize,
    ) -> CarrierFuture<'_, Result<RingOffered, RingRefused>> {
        let ring = ring.clone();
        Box::pin(async move {
            let mut offered = self.host.offer_ring(&ring, route, frame_max).await?;
            let counts = Arc::new(Counts::new(route));
            self.taps.lock().unwrap().push(Arc::clone(&counts));
            offered.carrier = Arc::new(Tap {
                inner: Arc::clone(&offered.carrier),
                counts,
            });
            Ok(offered)
        })
    }

    fn attach_ring(
        &self,
        ring: &Name,
        secret: [u8; 32],
    ) -> CarrierFuture<'_, Result<RingAttached, RingRefused>> {
        self.host.attach_ring(ring, secret)
    }
}

// ---- the rig ----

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

    /// A node on this forwarder; its face id is the registrant of a ring bound here.
    async fn node(&self, dev: &Dev) -> Party {
        let sync = self.engine.app_face(self.cancel.child_token()).connection;
        let before = self.engine.faces().face_ids();
        let conn = self.engine.app_node(self.cancel.child_token());
        let new: Vec<_> = self
            .engine
            .faces()
            .face_ids()
            .into_iter()
            .filter(|id| !before.contains(id))
            .collect();
        assert_eq!(
            new.len(),
            1,
            "one face for the node's own connection: {new:?}"
        );
        let store: Arc<dyn DataStore> = Arc::new(MemoryStore::new());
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
        Party { node, face: new[0] }
    }
}

struct Party {
    node: Node,
    /// The node's own face on its forwarder.
    face: FaceId,
}

/// The whole of it: E1 (`s`) with bob, carol and dave; E2 (`t`) with erin; one QUIC link.
struct Rig {
    s: Site,
    t: Site,
    bob: Party,
    carol: Party,
    dave: Party,
    erin: Party,
    /// E1's end of the link: the one sink of every route of bob's channels at E1.
    link_at_s: FaceId,
    /// E2's end of it.
    link_at_t: FaceId,
    sender: Arc<TapHost>,
    _readers: [Arc<RingHost>; 2],
    bob_heap: Heap,
    carol_heap: Heap,
    dave_heap: Heap,
    erin_heap: Heap,
    _links: (LinkHandle, LinkHandle, [Arc<LinkEndpoint>; 2]),
}

impl Rig {
    async fn new(timing: Option<RingTiming>) -> Rig {
        static TRACING: std::sync::Once = std::sync::Once::new();
        TRACING.call_once(|| {
            let _ = tracing_subscriber::fmt()
                .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
                .with_test_writer()
                .try_init();
        });
        let mut devs = world(&DEVICES).await;
        let s = Site::start().await;
        let t = Site::start().await;

        // One QUIC link between the two forwarders: `a` is erin's side, `b` bob's.
        let (id_a, id_b) = (t.engine.faces().alloc_id(), s.engine.faces().alloc_id());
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
        t.engine
            .add_composed_face(face_a, t.cancel.child_token(), FacePersistency::Persistent);
        s.engine
            .add_composed_face(face_b, s.cancel.child_token(), FacePersistency::Persistent);
        s.route(&[3], id_b);
        for person in PEOPLE {
            let group = ndn_security::sync_group(&name(person));
            s.engine.fib().add_nexthop(&group, id_b, 1);
            t.engine.fib().add_nexthop(&group, id_a, 1);
        }
        t.route(&[0, 1, 2], id_a);

        let dev_erin = devs.pop().unwrap();
        let dev_dave = devs.pop().unwrap();
        let dev_carol = devs.pop().unwrap();
        let dev_bob = devs.pop().unwrap();
        let bob = s.node(&dev_bob).await;
        let carol = s.node(&dev_carol).await;
        let dave = s.node(&dev_dave).await;
        let erin = t.node(&dev_erin).await;

        // Bob's host reads his rings at his forwarder; the two local readers have hosts of their
        // own that attach rings and read them (no engine); erin has none: she is across the link.
        let mut cfg = RingHostConfig::default();
        if let Some(timing) = timing {
            cfg.timing = timing;
        }
        let sender = Arc::new(TapHost {
            host: Arc::new(RingHost::new(
                cfg,
                Some(EngineBinding {
                    engine: s.engine.clone(),
                    registrant: bob.face,
                }),
            )),
            taps: Mutex::new(Vec::new()),
        });
        bob.node
            .handle()
            .attach_ring_host(Arc::clone(&sender) as Arc<dyn CarrierHost>);
        let readers = [(); 2].map(|()| Arc::new(RingHost::new(RingHostConfig::default(), None)));
        carol
            .node
            .handle()
            .attach_ring_host(Arc::clone(&readers[0]) as Arc<dyn CarrierHost>);
        dave.node
            .handle()
            .attach_ring_host(Arc::clone(&readers[1]) as Arc<dyn CarrierHost>);

        let share = Share {
            readers: Readers::Persons(PEOPLE.iter().map(|p| name(p)).collect()),
            writers: vec![name(PEOPLE[0])],
        };
        let bob_heap = bob.node.create(&space(), share).await.unwrap();
        let carol_heap = carol.node.open(&space()).await.unwrap();
        let dave_heap = dave.node.open(&space()).await.unwrap();
        let erin_heap = erin.node.open(&space()).await.unwrap();
        Rig {
            s,
            t,
            bob,
            carol,
            dave,
            erin,
            link_at_s: id_b,
            link_at_t: id_a,
            sender,
            _readers: readers,
            bob_heap,
            carol_heap,
            dave_heap,
            erin_heap,
            _links: (ha, hb, eps),
        }
    }
}

// ---- helpers ----

fn live(heap: &Heap, trust: Trust) -> Items {
    heap.get(
        Select::Prefix(Name::root()),
        GetOptions {
            kept: false,
            trust,
            ..GetOptions::default()
        },
    )
    .expect("a member of the space")
}

/// The three readers' items, all `Trust::Verified`.
fn verified_items(rig: &Rig) -> [Items; 3] {
    [
        live(&rig.carol_heap, Trust::Verified),
        live(&rig.dave_heap, Trust::Verified),
        live(&rig.erin_heap, Trust::Verified),
    ]
}

/// `asker` asks `sender`'s device for its channel of `mode` until it answers (the space's record
/// takes a moment to reach the asker).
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

/// All three readers ask for `mode`; returns the one channel they share.
async fn ask_all(rig: &Rig, mode: ChannelMode) -> ChannelInfo {
    let carol = ask(&rig.carol.node, &rig.bob.node, mode).await;
    let dave = ask(&rig.dave.node, &rig.bob.node, mode).await;
    let erin = ask(&rig.erin.node, &rig.bob.node, mode).await;
    assert_eq!(carol.channel, dave.channel);
    assert_eq!(carol.channel, erin.channel, "one channel, three readers");
    carol
}

async fn next_or_notice(items: &mut Items) -> Result<Got, GetNotice> {
    tokio::time::timeout(Duration::from_secs(30), items.next())
        .await
        .expect("an item within 30 s")
        .expect("the items did not end")
}

async fn next_item(who: &str, items: &mut Items) -> Got {
    next_or_notice(items)
        .await
        .unwrap_or_else(|notice| panic!("{who}: a notice where a message was due: {notice:?}"))
}

/// A checkpoint listed the item before it was given.
fn verified(got: &Got) -> bool {
    matches!(&got.kind, Kind::Emitted(e) if e.verified)
}

/// The ring is the readers' path and the link carries the one route: wait until both local readers
/// have given their routes up (E1 keeps one sink: erin's link) and so have stayed for 1.5 s, and
/// erin's forwarder has her one sink. What is sent next must find nothing else standing.
async fn settled(rig: &Rig, info: &ChannelInfo) {
    let channel = SideId(info.channel);
    let (s, t) = (rig.s.engine.side(), rig.t.engine.side());
    let (start, mut quiet_since) = (Instant::now(), None::<Instant>);
    loop {
        if (s.sinks(channel), t.sinks(channel)) == (1, 1) {
            let since = *quiet_since.get_or_insert_with(Instant::now);
            if since.elapsed() >= Duration::from_millis(1_500) {
                return;
            }
        } else {
            quiet_since = None;
        }
        assert!(
            start.elapsed() < Duration::from_secs(30),
            "the local readers' routes were not given up: E1 {} sink(s) {:?} {:?}, E2 {} sink(s) {:?}",
            s.sinks(channel),
            s.stats(),
            s.list(),
            t.sinks(channel),
            t.stats()
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

fn ring_name(rig: &Rig, info: &ChannelInfo) -> Name {
    ndn_heap::wire::ring_name(rig.bob.node.name(), info.channel, &[0; 8])
}

fn ring_of(rig: &Rig, info: &ChannelInfo) -> Arc<ndn_ring_host::RingCarrier> {
    rig.sender
        .host
        .ring(&ring_name(rig, info))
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

/// Wait for `done`, at most `secs` (the numbers it reads are counters other tasks advance).
async fn until(what: &str, secs: u64, done: impl FnMut() -> bool) {
    common::eventually(what, secs, done).await;
}

/// Side frames a forwarder took in on `face` (the face reader's own count).
fn side_in(engine: &ForwarderEngine, face: FaceId) -> u64 {
    engine
        .face_states()
        .get(&face)
        .map(|state| state.counters.in_side_frames.load(Ordering::SeqCst))
        .unwrap_or_else(|| panic!("no face {face:?} at the forwarder"))
}

/// Where the frames of a channel went: the sender's ring, E1's face for the ring and E1's route and
/// sink, the link, E2's route and sink, and what the two local readers sent E1. Counters are totals
/// since the engines started: a run is measured as the [`Flow::since`] of two readings.
#[derive(Clone, Debug, Default)]
struct Flow {
    /// Frames the heap handed the ring's carrier and the ring took, and ours.
    written: u64,
    /// The ring writer's own counts (datagram lane, stream lane).
    published: u64,
    stream_published: u64,
    /// Side frames E1 took in from the ring's face.
    ring_in: u64,
    /// E1's route of the channel: frames routed, and datagrams E1 dropped for want of room at a sink.
    route_frames: u64,
    sink_full_s: u64,
    /// Frames E1 handed to sinks, in all.
    frames_out_s: u64,
    /// Side frames E2 took in over the link.
    link_in_t: u64,
    /// E2's route of the channel, and the frames E2 handed to sinks.
    route_frames_t: u64,
    frames_out_t: u64,
    /// E1's sinks of the route (a level, not a count).
    sinks_at_s: Vec<FaceId>,
}

impl Flow {
    fn since(&self, base: &Flow) -> Flow {
        Flow {
            written: self.written - base.written,
            published: self.published - base.published,
            stream_published: self.stream_published - base.stream_published,
            ring_in: self.ring_in - base.ring_in,
            route_frames: self.route_frames - base.route_frames,
            sink_full_s: self.sink_full_s - base.sink_full_s,
            frames_out_s: self.frames_out_s - base.frames_out_s,
            link_in_t: self.link_in_t - base.link_in_t,
            route_frames_t: self.route_frames_t - base.route_frames_t,
            frames_out_t: self.frames_out_t - base.frames_out_t,
            sinks_at_s: self.sinks_at_s.clone(),
        }
    }

    /// The same reading with the counters that move with the ring's own traffic as they were.
    fn same_counters(&self, other: &Flow) -> bool {
        let zero = other.since(self);
        zero.written == 0
            && zero.ring_in == 0
            && zero.route_frames == 0
            && zero.frames_out_s == 0
            && zero.link_in_t == 0
            && zero.route_frames_t == 0
            && zero.frames_out_t == 0
    }
}

fn flow(rig: &Rig, info: &ChannelInfo) -> Flow {
    let counts = rig.sender.counts(info.channel);
    let carrier = ring_of(rig, info);
    let ring = carrier.stats();
    let (s, t) = (rig.s.engine.side(), rig.t.engine.side());
    let route_at = |label: &str, side: &ndn_engine::side::SideTable| {
        let list = side.list();
        list.iter()
            .find(|r| r.id == info.channel)
            .cloned()
            .unwrap_or_else(|| {
                panic!(
                    "the channel's route does not stand at {label}: {list:?} {:?}",
                    side.stats()
                )
            })
    };
    let (rs, rt) = (route_at("E1", &s), route_at("E2", &t));
    Flow {
        written: counts.written(),
        published: ring.published,
        stream_published: ring.stream_published,
        ring_in: side_in(
            &rig.s.engine,
            carrier.engine_face().expect("E1 reads the ring"),
        ),
        route_frames: rs.frames,
        sink_full_s: s.stats().sink_full,
        frames_out_s: s.stats().frames_out,
        link_in_t: side_in(&rig.t.engine, rig.link_at_t),
        route_frames_t: rt.frames,
        frames_out_t: t.stats().frames_out,
        sinks_at_s: rs.sinks.iter().map(|k| k.face).collect(),
    }
}

/// The reading once nothing has moved for 400 ms: what the channel's start (its welcomes, its
/// HELLO, the readers' Unsubs) left. What a test sends next is measured from here.
async fn baseline(rig: &Rig, info: &ChannelInfo) -> Flow {
    let (start, mut last, mut still) = (Instant::now(), flow(rig, info), 0);
    while still < 4 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        let now = flow(rig, info);
        if last.same_counters(&now) {
            still += 1;
        } else {
            still = 0;
        }
        last = now;
        assert!(
            start.elapsed() < Duration::from_secs(30),
            "the channel's counters never came to rest: {last:?}"
        );
    }
    last
}

/// What moved since `base`, read until E1 took in every frame the ring's writer was given and
/// routed it (or dropped it for want of room at a sink), and E2 got every frame E1 routed
/// (`with_t`); a failure says where they stood.
async fn converged(rig: &Rig, info: &ChannelInfo, base: &Flow, with_t: bool) -> Flow {
    let start = Instant::now();
    loop {
        let f = flow(rig, info).since(base);
        if f.ring_in == f.written
            && f.route_frames + f.sink_full_s == f.written
            && (!with_t || f.route_frames_t == f.route_frames)
        {
            return f;
        }
        assert!(
            start.elapsed() < Duration::from_secs(20),
            "the forwarders did not take in and route every frame written into the ring: {f:?}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

// ---- the frames leave the sender once ----

/// What "the frames left the sender once" says, of what moved since the channel's start (read at
/// rest) once `f` (`converged`) has everything: the ring's writer published each frame the heap
/// gave it, once; E1 took each in from the ring and routed it, once; E1's one sink is the link, so
/// one copy of each left E1 (none to a local reader, whose face and route are not a sink); the
/// link carried each frame once and E2 handed erin each. `emitted` is how many messages the test
/// emitted.
fn assert_left_once(rig: &Rig, info: &ChannelInfo, f: &Flow, emitted: u64) {
    let counts = rig.sender.counts(info.channel);
    let ring = ring_of(rig, info);
    let said = |what: &str| {
        format!(
            "{what}: {f:?}; the heap gave the ring {} frames ({} data with {} messages, {} \
             checkpoints, {} control), ring {:?}, E1 {:?}, E2 {:?}",
            counts.frames.load(Ordering::SeqCst),
            counts.data.load(Ordering::SeqCst),
            counts.messages.load(Ordering::SeqCst),
            counts.checkpoints.load(Ordering::SeqCst),
            counts.control.load(Ordering::SeqCst),
            ring.stats(),
            rig.s.engine.side().stats(),
            rig.t.engine.side().stats()
        )
    };
    assert_eq!(counts.injected.load(Ordering::SeqCst), 0);
    assert_eq!(
        counts.frames.load(Ordering::SeqCst),
        counts.data.load(Ordering::SeqCst)
            + counts.checkpoints.load(Ordering::SeqCst)
            + counts.control.load(Ordering::SeqCst)
    );
    assert!(
        counts.messages.load(Ordering::SeqCst) >= emitted,
        "{}",
        said("every message is in a data frame")
    );
    assert!(
        counts.checkpoints.load(Ordering::SeqCst) >= 1,
        "{}",
        said("checkpoints rode the ring")
    );
    assert_eq!(
        counts.reordered.load(Ordering::SeqCst),
        0,
        "{}",
        said("no stream frame reached the ring after a checkpoint numbered later than it")
    );
    assert_eq!(
        f.published + f.stream_published,
        f.written,
        "{}",
        said("the ring's writer published every frame the heap gave it, once")
    );
    assert_eq!(
        f.ring_in,
        f.written,
        "{}",
        said("E1 took each in from the ring")
    );
    assert_eq!(f.route_frames, f.written, "{}", said("E1 routed each once"));
    assert_eq!(f.sink_full_s, 0, "{}", said("E1 dropped nothing at a sink"));
    assert_eq!(
        f.sinks_at_s,
        vec![rig.link_at_s],
        "{}",
        said("E1's one sink of the route is the link: no local reader is one")
    );
    assert_eq!(
        f.frames_out_s,
        f.route_frames,
        "{}",
        said("one copy of each frame left E1, over the link: none to the local readers")
    );
    let s = rig.s.engine.side().stats();
    assert_eq!(
        s.sink_error + s.stream_stalled + s.stream_demoted + s.held_back,
        0,
        "{}",
        said("nothing was held back or demoted at E1")
    );
    assert_eq!(rig.t.engine.side().sinks(SideId(info.channel)), 1);
    assert_eq!(
        f.link_in_t,
        f.written,
        "{}",
        said("the link carried each frame once")
    );
    assert_eq!(
        f.route_frames_t,
        f.written,
        "{}",
        said("E2 routed each once")
    );
    assert_eq!(f.frames_out_t, f.written, "{}", said("E2 handed erin each"));
    assert_eq!(ring.unrouted(), 0);
    assert_eq!(ring.stats().readers_demoted, 0);
}

/// `who` reads messages `range` of `path` from `items`, each whole, in order, none twice; with
/// `verified_only`, each was listed by a checkpoint before it was given. Hands the items back: a
/// node whose `Items` are gone gives its route up.
async fn read_run(
    who: &str,
    mut items: Items,
    path: &Name,
    size: usize,
    range: std::ops::Range<u32>,
    verified_only: bool,
) -> Items {
    for expected in range {
        let got = match next_or_notice(&mut items).await {
            Ok(got) => got,
            Err(notice) => panic!("{who}: message {expected}: {notice:?}"),
        };
        assert_eq!(&got.path, path, "{who}: message {expected}'s path");
        assert!(whole(&got.bytes, size), "{who}: message {expected} is torn");
        assert_eq!(
            number(&got.bytes),
            expected,
            "{who}: in order, none dropped, none twice"
        );
        assert!(
            !verified_only || verified(&got),
            "{who}: message {expected} was given before a checkpoint listed it: {:?}",
            got.kind
        );
    }
    items
}

/// Nothing more comes to `items` within 700 ms.
async fn nothing_more(who: &str, items: &mut Items) {
    assert!(
        tokio::time::timeout(Duration::from_millis(700), items.next())
            .await
            .is_err(),
        "{who} was given something after the last message"
    );
}

// ---- Reliable, 1 KiB x 2,000 and a fragmented 600 KiB message, every item verified ----

/// `Trust::Verified` readers hold what no checkpoint has listed yet: the sealed copy a checkpoint
/// judges and the opened frame waiting to be given, each counted against its own 4 MiB (ndn-heap
/// `verify.rs`, channel.md §15.4), and the sender cuts a checkpoint every 512 KiB it writes, so
/// what an honest sender leaves uncovered always fits. The writer is **unpaced**: 2,000 messages
/// back to back, then a fragmented 600 KiB one, and every reader has all of them, each listed by a
/// checkpoint before it was given. (Before that cure the reader shed the oldest frames past about
/// 1 MiB uncovered, told `Lagged`, and this test paced its writer in waves of 400 messages:
/// channel.md §13.12 item 82.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reliable_verified_reaches_two_local_readers_and_a_remote_node_in_order_once_and_leaves_the_sender_once()
 {
    let total = 2_000u32;
    let big_size = 600 * 1024;
    let rig = Rig::new(None).await;
    let items = verified_items(&rig);
    let info = ask_all(&rig, ChannelMode::Reliable).await;
    for (who, it) in ["carol", "dave", "erin"].into_iter().zip(&items) {
        common::eventually(who, 20, || it.hello_seen()).await;
    }
    settled(&rig, &info).await;

    let ring = ring_of(&rig, &info);
    let view = ring.relay_view().expect("E1 holds the ring's relay slot");
    assert_eq!(ring.attaches(), 2, "carol and dave attached to bob's ring");
    // Erin's Keeps (one for each answer she took) reached E1's relay page: she is the route
    // receiver. The local readers sent none: E1's one sink below is the link.
    assert!(
        view.keeps() >= 1,
        "erin's Keep reached E1's relay page: {}",
        view.keeps()
    );
    let base = baseline(&rig, &info).await;

    let path = name("/r");
    let started = Instant::now();
    let emitting = async {
        for i in 0..total {
            rig.bob_heap
                .emit(&path, payload(i, 1024), EmitOptions::reliable())
                .await
                .expect("bob is a writer");
        }
    };
    let [carol, dave, erin] = items;
    let ((), mut carol, mut dave, mut erin) =
        tokio::time::timeout(Duration::from_secs(80), async {
            tokio::join!(
                emitting,
                read_run("carol", carol, &path, 1024, 0..total, true),
                read_run("dave", dave, &path, 1024, 0..total, true),
                read_run("erin", erin, &path, 1024, 0..total, true)
            )
        })
        .await
        .expect("every reader has every message, none told lost");
    let mut items = [&mut carol, &mut dave, &mut erin];

    // 600 KiB is a run of fragments, each a stream frame of the ring, put together whole at all
    // three, each checked.
    let big: Vec<u8> = (0..big_size).map(|i| (i % 251) as u8).collect();
    rig.bob_heap
        .emit(
            &name("/big"),
            Bytes::from(big.clone()),
            EmitOptions::reliable(),
        )
        .await
        .expect("bob is a writer");
    for (who, it) in ["carol", "dave", "erin"].into_iter().zip(items.iter_mut()) {
        let got = next_item(who, it).await;
        assert_eq!(got.path, name("/big"), "{who}");
        assert_eq!(got.bytes.len(), big.len(), "{who}: the 600 KiB message");
        assert_eq!(&got.bytes[..], &big[..], "{who}: whole and unchanged");
        assert!(verified(&got), "{who}: the big message was not verified");
        nothing_more(who, it).await;
    }
    eprintln!(
        "reliable (verified): {total} x 1 KiB and a 600 KiB message to 3 readers in {:?}",
        started.elapsed()
    );

    let f = converged(&rig, &info, &base, true).await;
    assert_left_once(&rig, &info, &f, total as u64 + 1);
    assert!(
        ring.stats().stream_published >= 5,
        "the big message is a run of stream frames: {:?}",
        ring.stats()
    );
}

/// The same channel, unpaced: 5,000 messages back to back are every message, in order, once, at
/// the two local readers and over the link, as `trust` takes them (`Prompt` delivers at once,
/// `Verified` after a checkpoint listed each: the same frames, the same count).
async fn reliable_burst_of_5000(trust: Trust) {
    let total = 5_000u32;
    let rig = Rig::new(None).await;
    let items = [
        live(&rig.carol_heap, trust),
        live(&rig.dave_heap, trust),
        live(&rig.erin_heap, trust),
    ];
    let info = ask_all(&rig, ChannelMode::Reliable).await;
    for (who, it) in ["carol", "dave", "erin"].into_iter().zip(&items) {
        common::eventually(who, 20, || it.hello_seen()).await;
    }
    settled(&rig, &info).await;
    let base = baseline(&rig, &info).await;

    let path = name("/r");
    let verified_only = trust == Trust::Verified;
    let emitting = async {
        for i in 0..total {
            rig.bob_heap
                .emit(&path, payload(i, 1024), EmitOptions::reliable())
                .await
                .expect("bob is a writer");
        }
    };
    let [carol, dave, erin] = items;
    let started = Instant::now();
    let ((), mut carol, mut dave, mut erin) =
        tokio::time::timeout(Duration::from_secs(80), async {
            tokio::join!(
                emitting,
                read_run("carol", carol, &path, 1024, 0..total, verified_only),
                read_run("dave", dave, &path, 1024, 0..total, verified_only),
                read_run("erin", erin, &path, 1024, 0..total, verified_only)
            )
        })
        .await
        .expect("every reader has every message");
    eprintln!(
        "reliable (burst, {trust:?}): {total} x 1 KiB to 3 readers in {:?}",
        started.elapsed()
    );
    for (who, it) in [
        ("carol", &mut carol),
        ("dave", &mut dave),
        ("erin", &mut erin),
    ] {
        nothing_more(who, it).await;
    }
    let f = converged(&rig, &info, &base, true).await;
    assert_left_once(&rig, &info, &f, total as u64);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reliable_burst_of_5000_reaches_two_local_readers_and_a_remote_node_in_order_once_and_leaves_the_sender_once()
 {
    reliable_burst_of_5000(Trust::Prompt).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reliable_verified_burst_of_5000_reaches_two_local_readers_and_a_remote_node_in_order_once_and_leaves_the_sender_once()
 {
    reliable_burst_of_5000(Trust::Verified).await;
}

// ---- Latest, 64 B and 64 KiB, a paced writer; frames put into the ring that are not the sender's ----

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn latest_arrives_newest_per_path_in_order_and_frames_put_into_the_ring_reach_nobody() {
    let rig = Rig::new(None).await;
    let items = verified_items(&rig);
    let info = ask_all(&rig, ChannelMode::Latest).await;
    for (who, it) in ["carol", "dave", "erin"].into_iter().zip(&items) {
        common::eventually(who, 20, || it.hello_seen()).await;
    }
    settled(&rig, &info).await;
    let base = baseline(&rig, &info).await;
    let counts = rig.sender.counts(info.channel);
    let ring = ring_of(&rig, &info);

    // Each of the next 10 `DATA` datagrams is preceded in the ring by four frames that are not the
    // sender's: three copies of it with an octet of its tag, ciphertext and header changed, and one
    // built by hand under the channel's id.
    const FORGED: u64 = 10;
    counts.forge.store(FORGED, Ordering::SeqCst);

    let (small, big) = (name("/s"), name("/b"));
    let (small_count, big_count) = (300u32, 37u32);
    let emitting = async {
        for i in 0..small_count {
            rig.bob_heap
                .emit(&small, payload(i, 64), EmitOptions::latest())
                .await
                .unwrap();
            if i % 8 == 7 {
                rig.bob_heap
                    .emit(&big, payload(i / 8, 64 * 1024), EmitOptions::latest())
                    .await
                    .unwrap();
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    };
    let read = |who: &'static str, mut items: Items| {
        let (small, big) = (small.clone(), big.clone());
        async move {
            let (mut last_small, mut last_big) = (None::<u32>, None::<u32>);
            let (mut got_small, mut got_big) = (0u32, 0u32);
            while last_small != Some(small_count - 1) || last_big != Some(big_count - 1) {
                // A lossy lane may lap a reader or a sink without room: it is told, and goes on.
                let item = match next_or_notice(&mut items).await {
                    Ok(item) => item,
                    Err(GetNotice::Lagged { .. }) => continue,
                    Err(other) => panic!("{who}: {other:?}"),
                };
                assert!(verified(&item), "{who}: unchecked: {:?}", item.kind);
                let i = number(&item.bytes);
                let (last, got, size) = if item.path == small {
                    (&mut last_small, &mut got_small, 64)
                } else if item.path == big {
                    (&mut last_big, &mut got_big, 64 * 1024)
                } else {
                    panic!("{who}: an item of a path nobody wrote: {}", item.path);
                };
                assert!(whole(&item.bytes, size), "{who}: {} {i} is torn", item.path);
                assert!(
                    last.is_none_or(|l| i > l),
                    "{who}: {} {i} came after {last:?}: out of order",
                    item.path
                );
                *last = Some(i);
                *got += 1;
            }
            ((got_small, got_big), items)
        }
    };
    let [carol, dave, erin] = items;
    let ((), (carol, _carol), (dave, _dave), (erin, _erin)) =
        tokio::time::timeout(Duration::from_secs(80), async {
            tokio::join!(
                emitting,
                read("carol", carol),
                read("dave", dave),
                read("erin", erin)
            )
        })
        .await
        .expect("every reader has the newest of each path");
    eprintln!(
        "latest: of {small_count} x 64 B and {big_count} x 64 KiB: carol {carol:?}, dave {dave:?}, erin {erin:?}"
    );

    // The frames that were not the sender's were written into the ring, went to E1 and over the
    // link like any other, and nobody was given them: every item above was whole, in order and
    // checked, and the channel went on.
    let f = converged(&rig, &info, &base, false).await;
    assert_eq!(
        counts.injected.load(Ordering::SeqCst),
        FORGED * 4,
        "the ring took all of them"
    );
    assert_eq!(
        f.published + f.stream_published,
        f.written,
        "the ring's writer published what the heap gave it and the forged frames, once each: {f:?}"
    );
    assert_eq!(f.ring_in, f.written, "E1 took each in from the ring: {f:?}");
    assert_eq!(f.sinks_at_s, vec![rig.link_at_s], "{f:?}");
    assert_eq!(
        f.frames_out_s, f.route_frames,
        "one copy of each routed frame left E1, over the link: {f:?}"
    );
    assert_eq!(
        f.route_frames_t, f.route_frames,
        "and the link lost none of them: {f:?}"
    );
    assert_eq!(ring.unrouted(), 0);
    assert!(counts.checkpoints.load(Ordering::SeqCst) >= 1);
}

// ---- a reader that stops reading ----

/// One local reader stops reading a `Reliable` channel. The writer waits for it, and with **the
/// ring's default hold** (2 s, below the receivers' 3 s silence bound: channel.md §14.9, §15.7)
/// demotes it and goes on: the other local reader (on the ring) and the remote node behind the
/// forwarder (over the link) lose neither their session nor a message, every item is listed by a
/// checkpoint before it was given, and they **keep receiving after the demotion** (40 messages
/// more). The stalled reader is counted, told `Lagged`, and stays demoted. (With the hold at 10 s
/// the other readers ended `Unverifiable` at 3 s, because the writer writes no checkpoint while it
/// waits: channel.md §13.12 item 83.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_local_reader_that_stops_reading_is_told_lagged_and_the_others_read_on() {
    let rig = Rig::new(None).await;
    let mut stopped = live(&rig.carol_heap, Trust::Prompt);
    let dave = live(&rig.dave_heap, Trust::Verified);
    let erin = live(&rig.erin_heap, Trust::Verified);
    let info = ask_all(&rig, ChannelMode::Reliable).await;
    common::eventually("HELLO", 20, || stopped.hello_seen()).await;
    settled(&rig, &info).await;
    let ring = ring_of(&rig, &info);
    let path = name("/lag");
    let (stall, after) = (60u32, 40u32);
    let total = stall + after;
    let size = 100 * 1024;

    // Carol reads nothing: 6 MB is more than her items' queue, her pipeline and the lane's frames
    // hold, so the writer waits for her and, after 2 s, demotes her and goes on. Dave (on the
    // ring) and erin (over the link) read every message meanwhile, and the 40 after it.
    let emitting = async {
        let start = Instant::now();
        let mut waited = Duration::ZERO;
        for i in 0..total {
            tokio::time::timeout(
                Duration::from_secs(60),
                rig.bob_heap
                    .emit(&path, payload(i, size), EmitOptions::reliable()),
            )
            .await
            .expect("the writer was not held for ever")
            .unwrap();
            if i + 1 == stall {
                waited = start.elapsed();
            }
        }
        waited
    };
    let read = |who: &'static str, mut items: Items| async move {
        for expected in 0..total {
            let got = next_item(who, &mut items).await;
            assert!(whole(&got.bytes, size), "{who}: message {expected} is torn");
            assert_eq!(number(&got.bytes), expected, "{who}: in order, none lost");
            assert!(
                verified(&got),
                "{who}: message {expected} was given before a checkpoint listed it"
            );
        }
        items
    };
    let (waited, mut dave, mut erin) = tokio::time::timeout(Duration::from_secs(90), async {
        tokio::join!(emitting, read("dave", dave), read("erin", erin))
    })
    .await
    .expect("the others read on");
    assert!(
        waited >= Duration::from_millis(1_500),
        "the writer waited for carol first, for the ring's 2 s: {waited:?}"
    );
    assert_eq!(ring.stats().readers_demoted, 1, "carol, and no one else");
    for (who, it) in [("dave", &mut dave), ("erin", &mut erin)] {
        nothing_more(who, it).await;
        assert!(
            tokio::time::timeout(Duration::from_millis(10), it.next())
                .await
                .is_err(),
            "{who}'s session did not end"
        );
    }

    // She reads: what she had, a notice that says frames were lost, and then the newest.
    let (mut seen, mut lagged) = (Vec::new(), 0u64);
    while seen.last() != Some(&(total - 1)) {
        match next_or_notice(&mut stopped).await {
            Ok(got) => {
                assert!(whole(&got.bytes, size));
                seen.push(number(&got.bytes));
            }
            Err(GetNotice::Lagged { missed }) => lagged += missed,
            Err(other) => panic!("carol: {other:?}"),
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

// ---- the sender leaves ----

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sender_that_leaves_ends_the_channel_at_every_reader_and_takes_route_binding_and_socket()
{
    let rig = Rig::new(None).await;
    let mut items = verified_items(&rig);
    let info = ask_all(&rig, ChannelMode::Reliable).await;
    for (who, it) in ["carol", "dave", "erin"].into_iter().zip(&items) {
        common::eventually(who, 20, || it.hello_seen()).await;
    }
    settled(&rig, &info).await;
    for i in 0..5u32 {
        rig.bob_heap
            .emit(&name("/x"), payload(i, 256), EmitOptions::reliable())
            .await
            .unwrap();
    }
    for (who, it) in ["carol", "dave", "erin"].into_iter().zip(items.iter_mut()) {
        for i in 0..5u32 {
            assert_eq!(number(&next_item(who, it).await.bytes), i);
        }
    }

    let ring = ring_name(&rig, &info);
    let side = rig.s.engine.side();
    assert!(served_here(&ring).unwrap(), "the ring is served");
    assert!(rig.sender.host.ring(&ring).is_some());
    assert_eq!(side.list().len(), 1, "{:?}", side.list());
    assert_eq!(side.rings().len(), 1);
    assert_eq!(side.stats().rings, 1);

    // Bob leaves: his handle on the space goes, then the node (it ends each channel it sends on with
    // an END on the ring's stream and stops). His host is still alive, held by this test.
    let Rig {
        bob_heap,
        bob,
        sender,
        s,
        carol_heap,
        dave_heap,
        erin_heap,
        ..
    } = rig;
    drop(bob_heap);
    bob.node.close().await;
    let kinds = sender
        .counts(info.channel)
        .stream_kinds
        .lock()
        .unwrap()
        .clone();
    assert!(
        kinds.ends_with(&[0x32, 0x31]),
        "the last stream frames written were not an END and the checkpoint that lists it: {:02x?}",
        &kinds[kinds.len().saturating_sub(6)..]
    );

    for (who, it) in ["carol", "dave", "erin"].into_iter().zip(items.iter_mut()) {
        let ended = tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                match it.next().await {
                    Some(Err(GetNotice::LiveEnded(end))) => return end,
                    Some(_) => continue,
                    None => panic!("{who}: the items ended without telling the channel ended"),
                }
            }
        })
        .await
        .unwrap_or_else(|_| panic!("{who} was not told the channel ended"));
        match ended {
            LiveEnd::Ended { writer, reason } => {
                assert_eq!(&writer, &name("/bob/phone"), "{who}");
                assert_eq!(reason, EndReason::Closed, "{who}");
            }
            other => panic!("{who}: {other:?}"),
        }
    }

    // The route and the binding are gone from E1's table, the ring's socket from the directory, and
    // the host knows no ring.
    let side = s.engine.side();
    until("E1's side table is empty", 20, || {
        side.list().is_empty() && side.rings().is_empty() && side.stats().rings == 0
    })
    .await;
    until("the ring's socket is gone", 20, || {
        !served_here(&ring).unwrap()
    })
    .await;
    assert!(sender.host.ring(&ring).is_none());
    assert!(sender.host.rings().is_empty());
    assert_eq!(sender.host.budget_used(), 0, "the ring's budget is back");
    drop((carol_heap, dave_heap, erin_heap));
}

/// A reader that is behind when the sender leaves still gets everything the sender emitted before
/// it left, and then the end: the ring's end of stream is read on the datagram lane at once, and
/// what the stream lane still holds is not lost to it. Carol reads nothing while bob emits 3 MiB
/// (her items hold 1 MiB, the rest waits in the stream lane's slots) and closes; dave and erin
/// read as it comes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reader_that_is_behind_when_the_sender_leaves_still_gets_every_message_and_the_end() {
    let (total, size) = (30u32, 100 * 1024);
    let rig = Rig::new(None).await;
    let behind = live(&rig.carol_heap, Trust::Prompt);
    let dave = live(&rig.dave_heap, Trust::Prompt);
    let erin = live(&rig.erin_heap, Trust::Prompt);
    let info = ask_all(&rig, ChannelMode::Reliable).await;
    common::eventually("HELLO", 20, || behind.hello_seen()).await;
    settled(&rig, &info).await;
    let path = name("/tail");

    let Rig {
        bob_heap,
        bob,
        sender,
        ..
    } = rig;
    let readers = async {
        tokio::join!(
            read_run("dave", dave, &path, size, 0..total, false),
            read_run("erin", erin, &path, size, 0..total, false)
        )
    };
    let leaving = async {
        for i in 0..total {
            bob_heap
                .emit(&path, payload(i, size), EmitOptions::reliable())
                .await
                .expect("bob is a writer");
        }
        drop(bob_heap);
        bob.node.close().await;
    };
    let ((mut dave, mut erin), ()) = tokio::time::timeout(Duration::from_secs(60), async {
        let (readers, ()) = tokio::join!(readers, leaving);
        (readers, ())
    })
    .await
    .expect("bob emitted, left, and the others read it all");
    drop(sender);

    for (who, items) in [("dave", &mut dave), ("erin", &mut erin)] {
        let end = until_ended(who, items).await;
        assert_eq!(end, EndReason::Closed, "{who}");
    }
    // Carol was behind: she has all of it, in order, and then the end.
    let mut behind = read_run("carol", behind, &path, size, 0..total, false).await;
    let end = until_ended("carol", &mut behind).await;
    assert_eq!(end, EndReason::Closed, "carol");
}

/// The reason the channel ended at `items`, told within 30 s.
async fn until_ended(who: &str, items: &mut Items) -> EndReason {
    let end = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            match items.next().await {
                Some(Err(GetNotice::LiveEnded(end))) => return end,
                Some(Ok(got)) => panic!("{who}: an item after the last message: {:?}", got.path),
                Some(Err(_)) => continue,
                None => panic!("{who}: the items ended without telling the channel ended"),
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{who} was not told the channel ended"));
    match end {
        LiveEnd::Ended { writer, reason } => {
            assert_eq!(&writer, &name("/bob/phone"), "{who}");
            reason
        }
        other => panic!("{who}: {other:?}"),
    }
}
