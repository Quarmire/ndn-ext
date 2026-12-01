//! R9 end to end over **real rings** (SHAPES-RING §10 stage 8, SHAPES-ATTACH §9 A6): attached apps
//! write and read channels through the real holder dispatcher, the real [`RingHost`] at the
//! holder's forwarder and a real QUIC link to a stock remote node.
//!
//! ```text
//!  app-A ─┐ (AttachedNode, chan-only, RingHost without engine)        ┌─ R (stock Node, own forwarder)
//!  app-B ─┤ loopback attach link (the production AttachLink is ndn-agent's)   │
//!         └── H: Node + Dispatcher + RingHost bound at H's forwarder ═ QUIC ═══┘
//!                     rings: A's ring pair (D, S) is read by H's forwarder (relay slot) and by B
//! ```
//!
//! H is a node `/bob/phone` with a `RingHost` bound at its own engine; an attached app's host has no
//! binding and no forwarder (delegated mode). The harness (keys and trust for the link's signed asks,
//! the QUIC pair, the sites) is the one of `e2e_quic.rs`. Every wait is bounded.

#![cfg(target_os = "linux")]
// The rig keeps handles the tests of one file do not all read (the harness is one piece).
#![allow(dead_code, clippy::type_complexity)]

mod common;
#[path = "../../ndn-face-quic/examples/common/pair.rs"]
#[allow(dead_code)]
mod pair;

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use bytes::Bytes;
use ndn_app::EngineAppExt;
use ndn_engine::side::SideId;
use ndn_engine::{EngineBuilder, EngineConfig, ForwarderEngine};
use ndn_face_quic::{LinkEndpoint, LinkHandle, LinkTransportConfig};
use ndn_face_shm::ring_carrier::served_here;
use ndn_heap::attach::auth::{
    AppGrant, AttachAuth, AuthError, HolderSpaces, KnownBy, OfferRequest, Right,
};
use ndn_heap::attach::holder::Dispatcher;
use ndn_heap::attach::limits::{DelegateLimits, DispatcherLimits, Rate};
use ndn_heap::attach::link::{AttachLink, CloseWhy, ClosedFuture, Peer, RecvFuture, SendFuture};
use ndn_heap::attach::node::{AttachedConfig, AttachedNode};
use ndn_heap::attach::test_kit::pair_with;
use ndn_heap::host::NodeHandle;
use ndn_heap::{
    CHECKPOINT_DEFAULT, Carrier, ChannelInfo, ChannelMode, Config, EmitOptions, GetNotice,
    GetOptions, Got, Heap, HeapError, HeldHeap, Items, Kind, Name, Node, Readers, Select, Share,
    Transport, Trust, Window,
};
use ndn_ring_host::{EngineBinding, RingCarrier, RingHost, RingHostConfig};
use ndn_security::{
    Certificate, SecurityManager, SecurityProfile, SignedTrustContext, TrustSchema, Validator,
};
use ndn_sync::{DataStore, MemoryStore};
use ndn_transport::{Face, FaceId, FacePersistency};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

const PEOPLE: [&str; 2] = ["/bob", "/erin"];
const DEVICES: [&str; 2] = ["/bob/phone", "/erin/laptop"];
const WAIT: Duration = Duration::from_secs(30);

fn name(uri: &str) -> Name {
    uri.parse().expect("a valid name")
}

fn space() -> Name {
    name("/bob/32=data/attach")
}

struct Dev {
    name: Name,
    keys: Arc<SecurityManager>,
    validator: Arc<Validator>,
    store: Arc<dyn DataStore>,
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
            store: Arc::new(MemoryStore::new()),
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

// ---- the sites and their nodes ----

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

struct Party {
    node: Node,
    /// The node's own face on its forwarder.
    face: FaceId,
    /// Ends the node's faces.
    stop: CancellationToken,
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

    /// A node of `dev` on this forwarder; its face id is the registrant of a ring bound here.
    async fn node(&self, dev: &Dev) -> Party {
        let stop = self.cancel.child_token();
        let sync = self.engine.app_face(stop.child_token());
        let before = self.engine.faces().face_ids();
        let conn = self.engine.app_node(stop.child_token());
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
        let node = Node::start(
            Transport { sync, node: conn },
            dev.name.clone(),
            Arc::clone(&dev.keys),
            Arc::clone(&dev.validator),
            Arc::clone(&dev.store),
            config(),
        )
        .await
        .expect("the node starts");
        node.attach_forwarder()
            .expect("the engine's app face carries channel frames");
        Party {
            node,
            face: new[0],
            stop,
        }
    }
}

// ---- the holder's side of the attach link ----

/// The grants: a table the test edits.
struct Auth {
    table: Mutex<Vec<(String, Vec<(Name, Right)>, bool)>>,
    generation: watch::Sender<u64>,
}

impl Auth {
    fn new() -> Arc<Auth> {
        Arc::new(Auth {
            table: Mutex::new(Vec::new()),
            generation: watch::Sender::new(1),
        })
    }

    fn set(&self, app: &str, spaces: &[(Name, Right)], witness: bool) {
        let mut table = self.table.lock().unwrap();
        table.retain(|(a, ..)| a != app);
        table.push((app.to_owned(), spaces.to_vec(), witness));
        drop(table);
        self.generation.send_modify(|g| *g += 1);
    }
}

impl AttachAuth for Auth {
    fn grant(&self, peer: &Peer) -> Arc<AppGrant> {
        let (spaces, witness) = self
            .table
            .lock()
            .unwrap()
            .iter()
            .find(|(a, ..)| *a == peer.claimed)
            .map(|(_, s, w)| (s.clone(), *w))
            .unwrap_or_default();
        Arc::new(AppGrant {
            app: peer.claimed.clone(),
            known_by: KnownBy::Claimed,
            spaces,
            witness,
            generation: *self.generation.borrow(),
        })
    }

    fn own(&self, _peer: &Peer, _space: &Name) -> Result<(), AuthError> {
        Ok(())
    }

    fn asked(&self, _peer: &Peer, _space: &Name, _right: Right) {}

    fn may_make(&self, _peer: &Peer) -> Result<(), AuthError> {
        Ok(())
    }

    fn changes(&self) -> watch::Receiver<u64> {
        self.generation.subscribe()
    }
}

/// The holder's spaces: the node it runs; this test makes and joins none through the link.
struct Spaces(NodeHandle);

#[async_trait]
impl HolderSpaces for Spaces {
    fn node(&self) -> NodeHandle {
        self.0.clone()
    }

    async fn create(&self, _sharing: u8) -> Result<HeldHeap, HeapError> {
        Err(HeapError::Local {
            reason: "this test's holder makes no spaces".into(),
        })
    }

    async fn invite(&self, _space: &HeldHeap, _offer: OfferRequest) -> Result<String, HeapError> {
        Err(HeapError::Local {
            reason: "this test's holder invites to nothing".into(),
        })
    }

    async fn join(&self, _code: &str) -> Result<HeldHeap, HeapError> {
        Err(HeapError::Local {
            reason: "this test's holder joins nothing".into(),
        })
    }
}

/// What the holder read from one app: the holder's end of the link, counting every record. A
/// frame is not a record: what the holder handles of a delegated channel is the app's requests.
struct Counted {
    inner: Arc<dyn AttachLink>,
    records: AtomicU64,
    octets: AtomicU64,
    biggest: AtomicUsize,
    blobs: AtomicU64,
}

impl Counted {
    fn new(inner: Arc<dyn AttachLink>) -> Arc<Counted> {
        Arc::new(Counted {
            inner,
            records: AtomicU64::new(0),
            octets: AtomicU64::new(0),
            biggest: AtomicUsize::new(0),
            blobs: AtomicU64::new(0),
        })
    }
}

impl AttachLink for Counted {
    fn peer(&self) -> &Peer {
        self.inner.peer()
    }

    fn send(&self, record: Bytes) -> SendFuture<'_> {
        self.inner.send(record)
    }

    fn send_with_blob(&self, record: Bytes, blob: Bytes) -> SendFuture<'_> {
        self.inner.send_with_blob(record, blob)
    }

    fn recv(&self) -> RecvFuture<'_> {
        Box::pin(async move {
            let received = self.inner.recv().await;
            if let Ok(r) = &received {
                self.records.fetch_add(1, Ordering::Relaxed);
                self.octets
                    .fetch_add(r.record.len() as u64, Ordering::Relaxed);
                self.biggest.fetch_max(r.record.len(), Ordering::Relaxed);
                if r.blob.is_some() {
                    self.blobs.fetch_add(1, Ordering::Relaxed);
                }
            }
            received
        })
    }

    fn close(&self, why: CloseWhy) {
        self.inner.close(why);
    }

    fn closed(&self) -> ClosedFuture<'_> {
        self.inner.closed()
    }
}

fn limits() -> DispatcherLimits {
    DispatcherLimits {
        delegate: Some(DelegateLimits::default()),
        record_rate: Rate {
            per_second: 1_000_000,
            burst: 100_000,
        },
        ..DispatcherLimits::default()
    }
}

fn peer_of(app: &str) -> Peer {
    Peer {
        uid: 1000,
        pid: 4242,
        claimed: app.to_owned(),
        flatpak: None,
    }
}

/// The holder: bob's phone with a node, a ring host bound at its forwarder, and the dispatcher.
struct Holder {
    party: Party,
    host: Arc<RingHost>,
    auth: Arc<Auth>,
    dispatcher: Arc<Dispatcher>,
    heap: Heap,
}

/// An attached app: its node over the loopback link, the ring host it makes rings with, and the
/// holder's end of the link that counts what the holder read.
struct App {
    node: AttachedNode,
    heap: Heap,
    host: Arc<RingHost>,
    holder_end: Arc<Counted>,
    app_end: Arc<dyn AttachLink>,
}

impl App {
    /// The ring this app's host made (an app here writes one channel).
    fn ring(&self) -> Arc<RingCarrier> {
        let mut rings = self.host.rings();
        assert_eq!(rings.len(), 1, "the app has made one ring");
        rings.pop().unwrap()
    }

    /// The app's own end of the link is cut, as a dying process's is.
    fn die(&self) {
        self.app_end.close(CloseWhy::Normal);
    }
}

/// The whole of it: E1 (`s`) with H, E2 (`t`) with R, one QUIC link.
struct Rig {
    s: Site,
    t: Site,
    h: Holder,
    r: Party,
    r_heap: Heap,
    /// E1's end of the link, E2's.
    link_at_s: FaceId,
    link_at_t: FaceId,
    bob: Dev,
    _links: (LinkHandle, LinkHandle, [Arc<LinkEndpoint>; 2]),
}

impl Rig {
    async fn new() -> Rig {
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

        // One QUIC link between the two forwarders: `a` is R's side, `b` H's.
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
        s.route(&[1], id_b);
        for person in PEOPLE {
            let group = ndn_security::sync_group(&name(person));
            s.engine.fib().add_nexthop(&group, id_b, 1);
            t.engine.fib().add_nexthop(&group, id_a, 1);
        }
        t.route(&[0], id_a);

        let dev_erin = devs.pop().unwrap();
        let dev_bob = devs.pop().unwrap();
        let bob = Site::node(&s, &dev_bob).await;
        let share = Share {
            readers: Readers::Persons(PEOPLE.iter().map(|p| name(p)).collect()),
            writers: vec![name(PEOPLE[0])],
        };
        let heap = bob.node.create(&space(), share).await.unwrap();
        let h = Rig::holder(&s, bob, heap);
        let r = Site::node(&t, &dev_erin).await;
        let r_heap = r.node.open(&space()).await.unwrap();
        Rig {
            s,
            t,
            h,
            r,
            r_heap,
            link_at_s: id_b,
            link_at_t: id_a,
            bob: dev_bob,
            _links: (ha, hb, eps),
        }
    }

    /// A holder over `party` (a node of bob's phone): a ring host bound at its forwarder and the
    /// real dispatcher.
    fn holder(site: &Site, party: Party, heap: Heap) -> Holder {
        let host = Arc::new(RingHost::new(
            RingHostConfig::default(),
            Some(EngineBinding {
                engine: site.engine.clone(),
                registrant: party.face,
            }),
        ));
        party
            .node
            .handle()
            .attach_ring_host(Arc::clone(&host) as Arc<dyn ndn_heap::CarrierHost>);
        let auth = Auth::new();
        let dispatcher = Arc::new(Dispatcher::new(
            Arc::new(Spaces(party.node.handle())) as Arc<dyn HolderSpaces>,
            Arc::clone(&auth) as Arc<dyn AttachAuth>,
            limits(),
        ));
        Holder {
            party,
            host,
            auth,
            dispatcher,
            heap,
        }
    }
}

fn person() -> Name {
    name("/bob")
}

fn device() -> Name {
    name("/bob/phone")
}

impl Rig {
    /// An attached app of the holder, its space open, with a delegated-mode host (no engine).
    async fn app(&self, app: &str, witness: bool) -> App {
        self.h.auth.set(app, &[(space(), Right::Write)], witness);
        let (holder_end, app_end) = pair_with(peer_of(app), peer_of("the-holder"));
        let holder_end = Counted::new(Arc::new(holder_end));
        let dispatcher = Arc::clone(&self.h.dispatcher);
        let link: Arc<dyn AttachLink> = Arc::clone(&holder_end) as Arc<dyn AttachLink>;
        tokio::spawn(async move { dispatcher.run(link).await });
        let app_end: Arc<dyn AttachLink> = Arc::new(app_end);
        let node = AttachedNode::new(
            Arc::clone(&app_end),
            AttachedConfig::new(app).welcomed(person(), device()),
        );
        let host = Arc::new(RingHost::new(RingHostConfig::default(), None));
        node.attach_ring_host(Arc::clone(&host) as Arc<dyn ndn_heap::CarrierHost>);
        let heap = node
            .open(&space())
            .await
            .expect("the grant names the space");
        App {
            node,
            heap,
            host,
            holder_end,
            app_end,
        }
    }

    /// R asks H's device for its channel of `mode` until it answers.
    async fn ask(&self, mode: ChannelMode) -> ChannelInfo {
        ask(&self.r.node, &device(), mode).await
    }

    /// Wait until H's forwarder carries the channel to R (the link is the route's one sink).
    async fn routed(&self, info: &ChannelInfo) {
        let side = self.s.engine.side();
        until("the holder's forwarder routes the channel to R", 20, || {
            side.sinks(SideId(info.channel)) >= 1
        })
        .await;
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
}

async fn ask(asker: &Node, sender: &Name, mode: ChannelMode) -> ChannelInfo {
    let (asker, sender) = (asker.handle(), sender.clone());
    let start = Instant::now();
    loop {
        match asker.ask_channel_in(&space(), &sender, mode).await {
            Ok(info) => return info,
            Err(_) if start.elapsed() < WAIT => {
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

/// Wait for `done`, at most `secs`.
async fn until(what: &str, secs: u64, done: impl FnMut() -> bool) {
    common::eventually(what, secs, done).await;
}

fn options(mode: ChannelMode) -> EmitOptions {
    match mode {
        ChannelMode::Latest => EmitOptions::latest(),
        ChannelMode::Reliable => EmitOptions::reliable(),
        _ => EmitOptions::window(Window::DEFAULT),
    }
}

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

/// The next item, within `WAIT`; a notice is returned as `Err`.
async fn next_or_notice(items: &mut Items) -> Result<Got, GetNotice> {
    tokio::time::timeout(WAIT, items.next())
        .await
        .expect("an item within 30 s")
        .expect("the items did not end")
}

fn text(got: &Got) -> String {
    String::from_utf8_lossy(&got.bytes).into_owned()
}

/// `(slot, verified)` of an emission.
fn emitted(got: &Got) -> (u16, bool) {
    match &got.kind {
        Kind::Emitted(e) => (e.slot, e.verified),
        other => panic!("an emission was expected: {other:?}"),
    }
}

/// The next `want` items whose text starts with `m`, as `(text, slot, verified)`; the others
/// (the opening emission) are skipped, notices are told.
async fn messages(who: &str, items: &mut Items, want: usize) -> Vec<(String, u16, bool)> {
    let mut got = Vec::new();
    while got.len() < want {
        match next_or_notice(items).await {
            Ok(item) if text(&item).starts_with('m') => {
                let (slot, verified) = emitted(&item);
                got.push((text(&item), slot, verified));
            }
            Ok(_) => {}
            Err(GetNotice::Lagged { .. }) => {}
            Err(notice) => panic!("{who}: a notice where a message was due: {notice:?}"),
        }
    }
    got
}

async fn emit_run(app: &App, mode: ChannelMode, from: usize, to: usize) {
    for i in from..to {
        app.heap
            .emit(
                &name(&format!("/m/{i}")),
                Bytes::from(format!("m{i}")),
                options(mode),
            )
            .await
            .unwrap_or_else(|e| panic!("emit {i}: {e}"));
    }
}

// ---- the emit side, through the holder's signature ----

/// An attached app emits; R (a stock node over a real QUIC link, receiver code untouched) gets
/// every message verified (`Trust::Verified`) and, as a `Prompt` reader, the same messages
/// unverified; the checkpoints that verify them are H's signature of the app's 92-octet message;
/// and a sibling app of H reads the same messages through the origin ring, verified by the
/// checkpoint rule.
async fn emits_and_a_remote_device_gets_verified_items(mode: ChannelMode) {
    let rig = Rig::new().await;
    let a = rig.app("app-a", false).await;
    let b = rig.app("app-b", false).await;
    let mut prompt = live(&rig.r_heap, Trust::Prompt);
    let mut verified = live(&rig.r_heap, Trust::Verified);
    let mut sibling = live(&b.heap, Trust::Verified);
    // The first emission opens the channel (the holder issues it, binds the ring, tells the sibling).
    a.heap
        .emit(&name("/open"), Bytes::from_static(b"open"), options(mode))
        .await
        .expect("the first emission opens the channel");
    let ring = a.ring();
    until("the sibling attached the app's ring", 20, || {
        ring.attaches() >= 1
    })
    .await;
    let info = rig.ask(mode).await;
    assert!(info.delegated, "the session says the channel is delegated");
    assert_eq!(info.slot, 1);
    rig.routed(&info).await;

    const N: usize = 12;
    emit_run(&a, mode, 0, N).await;

    let at_r = messages("R verified", &mut verified, N).await;
    let unverified = messages("R prompt", &mut prompt, N).await;
    let at_b = messages("B verified", &mut sibling, N).await;
    let mut want: Vec<String> = (0..N).map(|i| format!("m{i}")).collect();
    let texts = |v: &[(String, u16, bool)]| {
        let mut t: Vec<String> = v.iter().map(|(t, ..)| t.clone()).collect();
        if mode == ChannelMode::Latest {
            t.sort_by_key(|t| t[1..].parse::<usize>().unwrap());
        }
        t
    };
    want.sort_by_key(|t| t[1..].parse::<usize>().unwrap());
    assert_eq!(texts(&at_r), want, "R, verified, gets every message");
    assert_eq!(texts(&unverified), want, "and R, prompt, the same");
    assert_eq!(texts(&at_b), want, "the sibling reads what R got");
    assert!(
        at_r.iter().all(|(_, slot, ok)| *slot == 1 && *ok),
        "slot 1, each listed by a checkpoint before it was given: {at_r:?}"
    );
    assert!(
        unverified.iter().all(|(_, slot, ok)| *slot == 1 && !ok),
        "a Prompt item is given before its checkpoint: {unverified:?}"
    );
    assert!(
        at_b.iter().all(|(_, slot, ok)| *slot == 1 && *ok),
        "the sibling's items are verified by the checkpoint rule: {at_b:?}"
    );
    assert!(
        rig.h.dispatcher.stats().ckpt_signed >= 1,
        "the checkpoints R verified are the holder's signature"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_attached_app_emits_and_a_remote_device_gets_verified_items_through_the_holders_signature_latest()
 {
    emits_and_a_remote_device_gets_verified_items(ChannelMode::Latest).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_attached_app_emits_and_a_remote_device_gets_verified_items_through_the_holders_signature_reliable()
 {
    emits_and_a_remote_device_gets_verified_items(ChannelMode::Reliable).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_attached_app_emits_and_a_remote_device_gets_verified_items_through_the_holders_signature_window()
 {
    emits_and_a_remote_device_gets_verified_items(ChannelMode::Window).await;
}

/// What a node's receiver counted, by name (node-wide).
fn counter(handle: &NodeHandle, which: &str) -> u64 {
    handle
        .adversary_rx_counters()
        .into_iter()
        .find(|(name, _)| *name == which)
        .map(|(_, n)| n)
        .unwrap_or_else(|| panic!("no counter {which}"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_attached_apps_frames_never_cross_the_holder() {
    let rig = Rig::new().await;
    let a = rig.app("app-a", false).await;
    let mut verified = live(&rig.r_heap, Trust::Verified);
    a.heap
        .emit(
            &name("/open"),
            Bytes::from_static(b"open"),
            EmitOptions::reliable(),
        )
        .await
        .unwrap();
    let info = rig.ask(ChannelMode::Reliable).await;
    rig.routed(&info).await;
    let side = rig.s.engine.side();
    let (frames_before, octets_before) = (side.stats().frames_in, side.stats().bytes_in);

    const N: usize = 300;
    let value = |i: usize| {
        let mut v = format!("m{i}:").into_bytes();
        v.resize(1_000, b'.');
        Bytes::from(v)
    };
    for i in 0..N {
        a.heap
            .emit(&name(&format!("/m/{i}")), value(i), EmitOptions::reliable())
            .await
            .unwrap();
    }
    let mut got = 0;
    while got < N {
        if let Ok(item) = next_or_notice(&mut verified).await
            && text(&item).starts_with('m')
        {
            got += 1;
        }
    }

    // The frames crossed H's FORWARDER (it reads the app's ring and carries them to the link): and
    // they crossed nothing of the holder: its node took no frame and sent none (checkpoints
    // included), and the dispatcher read the app's requests, 92 octets of message each.
    let carried = side.stats().frames_in - frames_before;
    let octets = side.stats().bytes_in - octets_before;
    assert!(
        carried >= N as u64 / 8 && octets >= (N * 1_000) as u64,
        "H's forwarder carried the ring's frames: {carried} frames, {octets} octets"
    );
    let holder = rig.h.party.node.handle();
    assert_eq!(
        (
            counter(&holder, "frames"),
            counter(&holder, "checkpoints"),
            counter(&holder, "accepted")
        ),
        (0, 0, 0),
        "the holder's node took no frame of the channel, no checkpoint either"
    );
    let states = rig.s.engine.face_states();
    let node_face = states.get(&rig.h.party.face).expect("the node's face");
    assert_eq!(
        node_face.counters.in_side_frames.load(Ordering::Relaxed),
        0,
        "and the node's own face sent the forwarder none"
    );
    assert!(
        counter(&rig.r.node.handle(), "frames") >= carried / 2,
        "R, behind the link, took them"
    );
    assert!(
        rig.h.dispatcher.stats().ckpt_signed >= 1,
        "the checkpoints are the holder's signature"
    );
    let (records, read, biggest, blobs) = (
        a.holder_end.records.load(Ordering::Relaxed),
        a.holder_end.octets.load(Ordering::Relaxed),
        a.holder_end.biggest.load(Ordering::Relaxed),
        a.holder_end.blobs.load(Ordering::Relaxed),
    );
    assert!(
        records < 60 && biggest < 400 && blobs == 0 && read < 20_000,
        "the holder read {records} records of at most {biggest} octets ({read} in all, {blobs} \
         blobs) for 300 messages of 1,000 octets"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_attached_app_holds_no_connection_to_a_forwarder() {
    let rig = Rig::new().await;
    let faces = rig.s.engine.faces().face_ids().len();
    let a = rig.app("app-a", false).await;
    a.heap
        .emit(
            &name("/me"),
            Bytes::from_static(b"x"),
            EmitOptions::latest(),
        )
        .await
        .unwrap();
    // The app's host: no engine binding (`Debug` shows it), a ring whose forwarder face is none.
    assert!(
        format!("{:?}", a.host).contains("binding: None"),
        "{:?}",
        a.host
    );
    let ring = a.ring();
    assert_eq!(ring.engine_face(), None, "no engine reads the app's ring");
    assert!(
        served_here(ring.name()).unwrap(),
        "its control socket is the app's"
    );
    // H's forwarder gained one face for the app's channel: the relay reader the HOLDER bound; the
    // app brought none, and its link to the holder is a record link, not a face.
    until("the holder bound the app's ring", 10, || {
        rig.s.engine.side().stats().rings == 1
    })
    .await;
    assert_eq!(rig.s.engine.faces().face_ids().len(), faces + 1);
    let binding = rig
        .s
        .engine
        .side()
        .rings()
        .pop()
        .expect("the one bound ring");
    assert_eq!(
        binding.registrant, rig.h.party.face,
        "the holder's node face"
    );
    assert_ne!(binding.ring, rig.h.party.face);
    assert_eq!(
        rig.t.engine.side().stats().rings,
        0,
        "and nothing of the app is at R's forwarder"
    );
    assert_eq!(rig.h.dispatcher.stats().channels, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_attached_apps_two_slots_a_remote_receiver_holds_both() {
    let rig = Rig::new().await;
    let one = rig.app("app-one", false).await;
    let two = rig.app("app-two", false).await;
    let mut items = live(&rig.r_heap, Trust::Verified);
    for app in [&one, &two] {
        app.heap
            .emit(
                &name("/open"),
                Bytes::from_static(b"open"),
                EmitOptions::latest(),
            )
            .await
            .unwrap();
    }
    // R asks once: the answer names the siblings, and R asks the slot it does not hold.
    let info = rig.ask(ChannelMode::Latest).await;
    assert_eq!(info.slots, vec![1, 2]);
    rig.routed(&info).await;

    // The same path from both: Latest is per (slot, path), so both deliver.
    let mut seen: BTreeSet<(u16, String)> = BTreeSet::new();
    let start = Instant::now();
    let mut k = 0;
    while seen.len() < 2 && start.elapsed() < WAIT {
        for (n, app) in [&one, &two].into_iter().enumerate() {
            app.heap
                .emit(
                    &name("/p"),
                    Bytes::from(format!("m{k}-{}", n + 1)),
                    EmitOptions::latest(),
                )
                .await
                .unwrap();
        }
        k += 1;
        while let Ok(Some(Ok(got))) =
            tokio::time::timeout(Duration::from_millis(200), items.next()).await
        {
            if text(&got).starts_with('m') {
                seen.insert((emitted(&got).0, got.path.to_string()));
            }
        }
    }
    assert_eq!(
        seen,
        BTreeSet::from([(1, "/p".to_owned()), (2, "/p".to_owned())]),
        "R holds both slots of one sender, one item per (slot, path)"
    );
    // The newest of each is delivered after the first: slot 1's value never replaces slot 2's.
    for (n, app) in [&one, &two].into_iter().enumerate() {
        app.heap
            .emit(
                &name("/p"),
                Bytes::from(format!("mlast-{}", n + 1)),
                EmitOptions::latest(),
            )
            .await
            .unwrap();
    }
    let mut last = BTreeSet::new();
    let start = Instant::now();
    while last.len() < 2 && start.elapsed() < WAIT {
        if let Ok(got) = next_or_notice(&mut items).await
            && text(&got).starts_with("mlast")
        {
            last.insert((emitted(&got).0, text(&got)));
        }
    }
    assert_eq!(
        last,
        BTreeSet::from([(1, "mlast-1".to_owned()), (2, "mlast-2".to_owned())])
    );
}

// ---- what the app can write into its own ring ----

/// The app writes frames into its ring that are not its channel's: a frame of another channel id
/// (the ring is bound to ONE id at the holder's forwarder: `wrong_source`, never routed) and a
/// frame of its own id that is not sealed under the channel's key (it travels, and R refuses it).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_forged_frame_from_the_app_outside_its_channel_is_refused() {
    let rig = Rig::new().await;
    let a = rig.app("app-a", false).await;
    let mut items = live(&rig.r_heap, Trust::Prompt);
    a.heap
        .emit(
            &name("/open"),
            Bytes::from_static(b"open"),
            EmitOptions::latest(),
        )
        .await
        .unwrap();
    let info = rig.ask(ChannelMode::Latest).await;
    rig.routed(&info).await;
    let ring = a.ring();
    let side = rig.s.engine.side();
    let r = rig.r.node.handle();

    // Another channel's id.
    let before = (side.stats().wrong_source, counter(&r, "frames"));
    ring.try_send_datagram(common::datagram(info.channel ^ 1, 120, 1))
        .expect("the ring takes it: it is the forwarder's to refuse");
    until("the forwarder refused a frame of another id", 10, || {
        side.stats().wrong_source > before.0
    })
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        counter(&r, "frames"),
        before.1,
        "a frame of another channel's id never reached R"
    );

    // Its own id, not sealed under K: carried, refused at R, delivered to nobody.
    let before = (counter(&r, "frames"), counter(&r, "accepted"));
    ring.try_send_datagram(common::datagram(info.channel, 120, 2))
        .unwrap();
    until("R took the frame and refused it", 10, || {
        counter(&r, "frames") > before.0
    })
    .await;
    assert_eq!(counter(&r, "accepted"), before.1, "R accepted nothing");
    assert!(
        counter(&r, "unauthentic") + counter(&r, "unknown_epoch") >= 1,
        "it did not open under the channel's key: {:?}",
        r.adversary_rx_counters()
    );
    // A message of the app's own after all that is still delivered: nothing was poisoned.
    a.heap
        .emit(
            &name("/m/ok"),
            Bytes::from_static(b"mfine"),
            EmitOptions::latest(),
        )
        .await
        .unwrap();
    let mut texts = Vec::new();
    let start = Instant::now();
    while !texts.iter().any(|t: &String| t == "mfine") && start.elapsed() < WAIT {
        if let Ok(got) = next_or_notice(&mut items).await {
            texts.push(text(&got));
        }
    }
    assert!(
        texts.iter().all(|t| t == "open" || t == "mfine"),
        "nothing forged was delivered: {texts:?}"
    );
}

/// The framing attack (SHAPES-RING §6.4): the app seals a frame under K at a position its checkpoint
/// does not list. R is a key holder too, so its node stands in for the compromised app: it seals
/// a frame under the channel's key at the sequence the app's next message takes and the test
/// writes it into the app's ring ahead of that message.
///
/// **Default mode** (the holder reads no ring and signs the app's list): R takes the forged frame,
/// then the checkpoint lists the honest frame's hash at that sequence: a `Mismatch`, evidence, and
/// R bars the face the frames came over (its link to H, shared with H's other apps: the residual).
/// **Witness mode** (the holder reads the ring as an audience reader): the app's list omits the
/// frame the holder read, so it refuses to sign (`ListDiffers`): no checkpoint covers the range,
/// R raises no evidence and bars nothing.
async fn framing(witness: bool) -> Framing {
    let rig = Rig::new().await;
    let a = rig.app("app-a", witness).await;
    let mut items = live(&rig.r_heap, Trust::Verified);
    a.heap
        .emit(
            &name("/open"),
            Bytes::from_static(b"open"),
            EmitOptions::reliable(),
        )
        .await
        .unwrap();
    let info = rig.ask(ChannelMode::Reliable).await;
    rig.routed(&info).await;
    let r = rig.r.node.handle();
    // An honest message first, covered by a checkpoint (witness or not): the channel works.
    a.heap
        .emit(
            &name("/m/pre"),
            Bytes::from_static(b"mpre"),
            EmitOptions::reliable(),
        )
        .await
        .unwrap();
    let opening = loop {
        match next_or_notice(&mut items).await {
            Ok(got) => break got,
            Err(GetNotice::Lagged { .. }) => {}
            Err(notice) => panic!("a notice before the first message: {notice:?}"),
        }
    };
    assert_eq!(text(&opening), "mpre");
    // The app's next message takes the sequence after the one it just sent.
    let next = match &opening.kind {
        Kind::Emitted(e) => e.seq + 1,
        other => panic!("an emission: {other:?}"),
    };
    assert!(
        r.adversary_next_seq(info.channel).is_some(),
        "R holds a session of the channel"
    );
    // The sequences the app's next message may take: its checkpoint for `mpre` took one of the
    // channel's sequences too, so the next is the second after `mpre` (the frames written at
    // the others are in the same range or past it).
    let signed = rig.h.dispatcher.stats().ckpt_signed;
    for seq in next..next + 4 {
        let forged = r
            .adversary_data_frame(info.channel, seq, 99, &name("/forged"), b"framed")
            .expect("a frame sealed under the channel's key");
        a.ring()
            .send_stream(forged)
            .await
            .expect("the app writes it to its ring");
    }
    // The app's next message takes the same sequence; its checkpoint lists this one.
    a.heap
        .emit(
            &name("/m/0"),
            Bytes::from_static(b"m0"),
            EmitOptions::reliable(),
        )
        .await
        .unwrap();
    Framing {
        rig,
        _a: a,
        items,
        signed,
        link_at_r: info.channel,
    }
}

struct Framing {
    rig: Rig,
    _a: App,
    items: Items,
    /// Checkpoints the holder had signed when the frame was written.
    signed: u64,
    #[allow(dead_code)]
    link_at_r: u64,
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_framing_attack_in_default_mode_is_a_mismatch_and_a_bar_and_the_witness_mode_has_none()
{
    use ndn_heap::EvidenceKind;
    // Default mode: a mismatch, evidence, and the link barred at R.
    let mut f = framing(false).await;
    let r = f.rig.r.node.handle();
    until("a mismatch is evidence at R", 30, || {
        r.channel_evidence()
            .iter()
            .any(|e| e.kind == EvidenceKind::Mismatch)
    })
    .await;
    let evidence = r.channel_evidence();
    let kinds: Vec<_> = evidence.iter().map(|e| e.kind).collect();
    assert!(kinds.contains(&EvidenceKind::Mismatch), "{kinds:?}");
    let barred = |rig: &Rig| rig.t.engine.side().quarantined();
    until("R bars the face the frames came over", 30, || {
        !barred(&f.rig).is_empty()
    })
    .await;
    let bars = barred(&f.rig);
    assert_eq!(
        bars.iter().map(|(face, _)| *face).collect::<Vec<_>>(),
        vec![f.rig.link_at_t],
        "the link to the holder, shared with the holder's other apps: {bars:?}"
    );
    assert!(
        f.rig.h.dispatcher.stats().ckpt_signed > f.signed,
        "the holder signed what the app listed"
    );
    let mut texts = Vec::new();
    while let Ok(Some(Ok(got))) =
        tokio::time::timeout(Duration::from_millis(500), f.items.next()).await
    {
        texts.push(text(&got));
    }
    assert!(
        !texts.iter().any(|t| t == "framed"),
        "the frame the signature does not list is not delivered as the sender's: {texts:?}"
    );
    eprintln!(
        "framing, default mode: evidence {:?} ingress {:?}, bars {bars:?}, items after {texts:?}",
        kinds, evidence[0].ingress
    );

    // Witness mode: the holder refuses the list that omits the frame it read.
    let mut f = framing(true).await;
    let r = f.rig.r.node.handle();
    until("the holder refused the list", 30, || {
        f.rig.h.dispatcher.stats().ckpt_refused >= 1
    })
    .await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    let kinds: Vec<_> = r.channel_evidence().iter().map(|e| e.kind).collect();
    assert!(
        !kinds.contains(&EvidenceKind::Mismatch),
        "the holder signed no list that omits a frame, so no signature is contradicted: {kinds:?}"
    );
    assert!(
        barred(&f.rig).is_empty(),
        "no face is barred at R: {:?}",
        barred(&f.rig)
    );
    assert_eq!(
        f.rig.h.dispatcher.stats().ckpt_signed,
        f.signed,
        "and the holder signed nothing for the range with the frame it read and the app left out"
    );
    // What R does see is the equivocation itself: two frames sealed under the key at one
    // sequence (the stock app reuses the sequence the test forged at): `Conflict`, which bars
    // nothing. A hostile app that skipped a sequence would leave no `Conflict` at all.
    eprintln!(
        "framing, witness mode: evidence {kinds:?}, bars {:?}",
        barred(&f.rig)
    );
    let mut texts = Vec::new();
    while let Ok(Some(Ok(got))) =
        tokio::time::timeout(Duration::from_millis(500), f.items.next()).await
    {
        texts.push(text(&got));
    }
    assert!(
        texts.iter().all(|t| t != "framed" && t != "m0"),
        "a Verified reader is given nothing of a range no checkpoint covers: {texts:?}"
    );
    eprintln!(
        "framing, witness mode: signed {} (was {}), refused {}, items {texts:?}",
        f.rig.h.dispatcher.stats().ckpt_signed,
        f.signed,
        f.rig.h.dispatcher.stats().ckpt_refused
    );
}
