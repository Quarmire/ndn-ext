//! The host's link mode for a device is the authority, whoever dials and whichever entry a dial is made as (ndn-rs
//! `ndn-link.md` §16.1, §17C.2 rule 8), on real QUIC and real forwarders: a device turned `off` is not dialled from the
//! link memory, a dial under way as it is turned off makes no link, a link up closes whoever made it, and what the
//! device dials in is refused. What the host does want is linked as before. And a device has one link: neither a code's
//! dial nor the memory's takes the place of the one the host's entry made, and the memory keeps no device the host lists.
//!
//! What else ends a link ends one that is coming up as well: its device is revoked, its peer removed, this device
//! offline.
//!
//! No case waits for a race to happen: a dial is held where it is to be overtaken, in its handshake ([`Slow`]) or
//! between its admission and the link table ([`Gate`]).

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime};

use bytes::Bytes;
use ndn_app::EngineAppExt as _;
use ndn_engine::{EngineBuilder, EngineConfig, ShutdownHandle};
use ndn_face_quic::{KeyFingerprint, LinkEndpoint, LinkKey, LinkKeySource, LinkTransportConfig};
use ndn_link::{
    ConfiguredEndpoints, Direction, EngineFaces, FaceSink, HoldLimits, HostCandidates, LinkMemory,
    LinkMode, LinkSetup, LinkTrust, Links, MemoryFuture, MemoryOptions, PathKind, PeerId,
    PeerRecord, PeerSpec, RelayService, RelaySource, RelayUse, RememberedState, Route,
};
use ndn_packet::Name;
use ndn_packet::encode::{DataBuilder, InterestBuilder};
use ndn_security::{
    AdvertisedRelay, Certificate, Keyring, SecurityManager, SecurityProfile, SignedTrustContext,
};
use ndn_transport::{Face, FaceId};
use parking_lot::Mutex;
use tokio::net::UdpSocket;
use tokio_util::sync::CancellationToken;

const NS: &str = "/home";
const ANN: &str = "/home/member/ann";
const LONG: Duration = Duration::from_secs(20);
/// Longer than the memory's first redials (0.5 s, 1 s) and an entry's: a link that comes back by itself is back by then.
const STAYS: Duration = Duration::from_secs(3);

fn n(s: &str) -> Name {
    s.parse().unwrap()
}

// ---- the rig ------------------------------------------------------------------------------------

struct Home {
    name: Name,
    root: SecurityManager,
    root_key: Name,
    anchor: Certificate,
    context: Arc<SignedTrustContext>,
}

impl Home {
    fn new() -> Self {
        Self::of(NS)
    }

    fn of(name: &str) -> Self {
        let name = n(name);
        let root = SecurityManager::new();
        let root_key = name.clone().append("KEY").append("root");
        root.generate_ed25519(root_key.clone()).unwrap();
        let signer = root.get_signer_sync(&root_key).unwrap();
        let anchor = root
            .issue_self_signed(&root_key, signer.public_key().unwrap(), u64::MAX)
            .unwrap();
        let context = SignedTrustContext::hierarchical(name.clone()).with_version(1);
        context.add_anchor(anchor.clone());
        Self {
            name,
            root,
            root_key,
            anchor,
            context: Arc::new(context),
        }
    }

    /// The next version of its trust context, which advertises `relay` at `endpoint`.
    fn advertising(&self, relay: &Device, endpoint: SocketAddr) -> Arc<SignedTrustContext> {
        let context = SignedTrustContext::hierarchical(self.name.clone())
            .with_version(2)
            .with_relays(vec![AdvertisedRelay {
                device: relay.name.clone(),
                key: Some(relay.key.0),
                endpoints: vec![endpoint.to_string()],
                preference: 0,
            }]);
        context.add_anchor(self.anchor.clone());
        Arc::new(context)
    }

    /// The next version of its trust context, which revokes `device`'s key.
    fn revoking(&self, device: &Device) -> Arc<SignedTrustContext> {
        let context = SignedTrustContext::hierarchical(self.name.clone())
            .with_version(2)
            .with_revocation(device.key_name.clone());
        context.add_anchor(self.anchor.clone());
        Arc::new(context)
    }
}

/// The certificates a device knows, whoever showed them.
type Known = Arc<Mutex<Vec<Certificate>>>;

struct Trust {
    known: Known,
    keyring: Arc<Keyring>,
    chain: Vec<Bytes>,
}

impl LinkTrust for Trust {
    fn keyring(&self) -> &Arc<Keyring> {
        &self.keyring
    }
    fn own_chain(&self) -> Vec<Bytes> {
        self.chain.clone()
    }
    fn known_certificate(&self, _: &Name) -> Option<Certificate> {
        None
    }
    fn known_certificate_of_key(&self, key: &KeyFingerprint) -> Option<Certificate> {
        let known = self.known.lock();
        let of_key = |c: &&Certificate| KeyFingerprint::of_ndn_key(&c.public_key) == *key;
        known.iter().find(of_key).cloned()
    }
}

/// The forwarder's faces; once [`shut`](Self::shut), the next link waits where it gets its face: admitted, and not yet in
/// the link table. Once [`shut_at_face`](Self::shut_at_face), it waits where its face goes to the forwarder.
struct Gate {
    faces: EngineFaces,
    /// The faces given to the forwarder: a link gets its own once it is in the table, however soon it closes.
    given: AtomicUsize,
    /// The links admitted, whether or not the table took them.
    admitted: AtomicUsize,
    shut: AtomicBool,
    shut_at_face: AtomicBool,
    held: AtomicBool,
    open: AtomicBool,
}

impl Gate {
    fn shut(&self) {
        self.shut.store(true, Ordering::SeqCst);
    }
    fn shut_at_face(&self) {
        self.shut_at_face.store(true, Ordering::SeqCst);
    }
    fn hold(&self) {
        self.held.store(true, Ordering::SeqCst);
        // The runtime must know that this worker blocks: it may be the one that drives the timers, and the test that
        // is to open the gate waits by one.
        tokio::task::block_in_place(|| {
            while !self.open.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(2));
            }
        });
    }
    fn holds(&self) -> bool {
        self.held.load(Ordering::SeqCst)
    }
    fn open(&self) {
        self.open.store(true, Ordering::SeqCst);
    }
    fn given(&self) -> usize {
        self.given.load(Ordering::SeqCst)
    }
}

impl FaceSink for Gate {
    fn alloc_face_id(&self) -> FaceId {
        self.admitted.fetch_add(1, Ordering::SeqCst);
        if self.shut.swap(false, Ordering::SeqCst) {
            self.hold();
        }
        self.faces.alloc_face_id()
    }
    fn add_face(&self, face: Face, cancel: CancellationToken) {
        if self.shut_at_face.swap(false, Ordering::SeqCst) {
            self.hold();
        }
        self.given.fetch_add(1, Ordering::SeqCst);
        self.faces.add_face(face, cancel);
    }
    fn remove_face(&self, face: FaceId) {
        self.faces.remove_face(face);
    }
    fn add_routes(&self, face: FaceId, routes: &[Route]) {
        self.faces.add_routes(face, routes);
    }
    fn remove_routes(&self, face: FaceId, prefixes: &[Name]) {
        self.faces.remove_routes(face, prefixes);
    }
    fn routes_to(&self, face: FaceId) -> bool {
        self.faces.routes_to(face)
    }
    fn transit(&self, namespace: &Name, served: bool) {
        self.faces.transit(namespace, served);
    }
}

struct Device {
    name: Name,
    key_name: Name,
    certificate: Certificate,
    knows: Known,
    keyring: Arc<Keyring>,
    links: Arc<Links>,
    key: KeyFingerprint,
    addr: SocketAddr,
    gate: Arc<Gate>,
    cancel: CancellationToken,
    _shutdown: ShutdownHandle,
}

impl Drop for Device {
    fn drop(&mut self) {
        self.gate.open();
        self.cancel.cancel();
    }
}

async fn device(home: &Home, name: &str, listen: bool, peers: Vec<PeerSpec>) -> Device {
    let name = n(&format!("{}{name}", home.name));
    let keys = SecurityManager::new();
    let key_name = keys
        .generate_ed25519(name.clone().append("KEY").append("1"))
        .unwrap();
    let signer = keys.get_signer_sync(&key_name).unwrap();
    let cert = home
        .root
        .certify_as(
            &key_name,
            signer.public_key().unwrap(),
            &home.root_key,
            3_600_000,
            ndn_security::cert_name::NDNCERT_ISSUER,
            None,
        )
        .await
        .unwrap();
    let key = LinkKey::from_signer(signer).unwrap();
    let fingerprint = key.fingerprint();
    let (engine, shutdown) = EngineBuilder::new(EngineConfig::default())
        .security_profile(SecurityProfile::Disabled)
        .build()
        .await
        .unwrap();
    let keyring = Arc::new(Keyring::new());
    keyring.adopt(Arc::clone(&home.context)).unwrap();
    let knows = Known::default();
    let transport = LinkTransportConfig::default();
    let key: Arc<dyn LinkKeySource> = Arc::new(key);
    let socket = Arc::new(
        LinkEndpoint::bind(
            "127.0.0.1:0".parse().unwrap(),
            Arc::clone(&key),
            &transport,
            listen,
        )
        .unwrap(),
    );
    let addr = socket.local_addr().unwrap();
    let cancel = CancellationToken::new();
    let gate = Arc::new(Gate {
        faces: EngineFaces(engine),
        given: AtomicUsize::new(0),
        admitted: AtomicUsize::new(0),
        shut: AtomicBool::new(false),
        shut_at_face: AtomicBool::new(false),
        held: AtomicBool::new(false),
        open: AtomicBool::new(false),
    });
    let links = Links::start(
        LinkSetup {
            peers,
            key,
            trust: Arc::new(Trust {
                known: Arc::clone(&knows),
                keyring: Arc::clone(&keyring),
                chain: vec![cert.data_wire().unwrap()],
            }),
            faces: Arc::clone(&gate) as Arc<dyn FaceSink>,
            paths: Arc::new(ConfiguredEndpoints),
            candidates: vec![Arc::new(HostCandidates {
                include_local: true,
            })],
            socket: Some(socket),
            transport,
            relays: Default::default(),
            service: RelayService {
                hold: Some(HoldLimits::default()),
                ..RelayService::default()
            },
            direct: Default::default(),
            reliability: Default::default(),
        },
        cancel.clone(),
        &tokio_util::task::TaskTracker::new(),
    );
    Device {
        name,
        key_name,
        certificate: cert,
        knows,
        keyring,
        links,
        key: fingerprint,
        addr,
        gate,
        cancel,
        _shutdown: shutdown,
    }
}

/// Ann, who listens, and Bob, who dials: two devices of one namespace, neither listing the other.
async fn two() -> (Device, Device) {
    let home = Home::new();
    (
        device(&home, "/member/ann", true, Vec::new()).await,
        device(&home, "/member/bob", false, Vec::new()).await,
    )
}

/// The host's entry for `device`, dialled at `endpoint`. It names the device and not its key, as a namespace's relay may.
fn entry(device: &Device, endpoint: Option<SocketAddr>, mode: LinkMode) -> PeerSpec {
    PeerSpec {
        label: "the host's".into(),
        device: Some(device.name.clone()),
        endpoints: endpoint.iter().map(SocketAddr::to_string).collect(),
        mode,
        ..PeerSpec::default()
    }
}

/// A memory in a map.
#[derive(Default)]
struct Shelf(Mutex<HashMap<KeyFingerprint, PeerRecord>>);

impl LinkMemory for Shelf {
    fn load(&self) -> Result<Vec<PeerRecord>, String> {
        Ok(self.0.lock().values().cloned().collect())
    }
    fn save<'a>(&'a self, record: &'a PeerRecord) -> MemoryFuture<'a, Result<(), String>> {
        Box::pin(async move {
            self.0.lock().insert(record.key, record.clone());
            Ok(())
        })
    }
    fn remove<'a>(&'a self, key: &'a KeyFingerprint) -> MemoryFuture<'a, Result<(), String>> {
        Box::pin(async move {
            self.0.lock().remove(key);
            Ok(())
        })
    }
    fn load_listen_port(&self) -> Result<Option<u16>, String> {
        Ok(None)
    }
    fn save_listen_port<'a>(&'a self, _: Option<u16>) -> MemoryFuture<'a, Result<(), String>> {
        Box::pin(async { Ok(()) })
    }
}

/// `on` remembers `whom`, reached at `at` yesterday, and nobody else.
fn remembers(on: &Device, whom: &Device, at: SocketAddr) {
    let shelf = Shelf::default();
    shelf.0.lock().insert(
        whom.key,
        PeerRecord {
            key: whom.key,
            device: whom.name.clone(),
            addresses: vec![at],
            last_contact: SystemTime::now() - Duration::from_secs(24 * 3600),
            origin: Direction::Dialed,
            port: None,
            certificates: Vec::new(),
        },
    );
    remember(on, shelf);
}

fn remember(on: &Device, shelf: Shelf) {
    on.links.remember(
        Arc::new(shelf),
        MemoryOptions {
            include_local: true,
            ..MemoryOptions::default()
        },
    );
}

/// What `on`'s memory does about `whom`; `None`: it does not remember it.
fn memory_of(on: &Device, whom: &Device) -> Option<RememberedState> {
    let peers = on.links.report().memory.expect("a memory").peers;
    peers
        .into_iter()
        .find(|p| p.record.key == whom.key)
        .map(|p| p.state)
}

/// The faces of `on`'s paths to `whom` (each once: a device may have a row for each entry).
fn faces(on: &Device, whom: &Device) -> Vec<FaceId> {
    let report = on.links.report();
    let rows = report.links.iter().filter(|l| l.key == Some(whom.key));
    let paths = rows.flat_map(|l| &l.paths);
    let mut faces: Vec<FaceId> = paths
        .filter(|p| p.kind != PathKind::Relay)
        .map(|p| p.face)
        .collect();
    faces.dedup();
    faces
}

fn linked(on: &Device, whom: &Device) -> bool {
    !faces(on, whom).is_empty()
}

/// The link of `on`'s own entry `id` is up.
fn is_the_hosts(on: &Device, id: PeerId) -> bool {
    let report = on.links.report();
    let mut rows = report.links.iter().filter(|l| l.peer == Some(id));
    rows.any(|l| l.paths.iter().any(|p| p.kind == PathKind::Link))
}

async fn until(what: &str, mut done: impl FnMut() -> bool) {
    let start = Instant::now();
    while !done() {
        assert!(start.elapsed() < LONG, "not within {LONG:?}: {what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn stays_unlinked(on: &Device, whom: &Device) {
    let start = Instant::now();
    while start.elapsed() < STAYS {
        assert!(
            !linked(on, whom),
            "linked again {:?} later, by itself: {:#?}",
            start.elapsed(),
            on.links.report()
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// `on` ends what lets it link `whom` (turns it off, or `end` says how) while a link between them is held at `on`'s gate,
/// admitted and not yet in the table: let through, it is never in the table, not even to be closed at once.
async fn off_at_the_gate(on: &Device, whom: &Device, end: impl FnOnce()) {
    until("a link is admitted", || on.gate.holds()).await;
    let given = on.gate.given();
    end();
    assert!(!linked(on, whom));
    on.gate.open();
    stays_unlinked(on, whom).await;
    assert_eq!(on.gate.given(), given, "linked, and then closed");
    until("the other device sees no link either", || !linked(whom, on)).await;
}

/// A slow way to a device: what one dialler sends there waits here until it is let through.
struct Slow {
    addr: SocketAddr,
    target: Arc<Mutex<SocketAddr>>,
    knocked: Arc<AtomicBool>,
    through: Arc<tokio::sync::Notify>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Slow {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Slow {
    async fn to(target: SocketAddr) -> Slow {
        let front = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let back = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = front.local_addr().unwrap();
        let (knocked, through) = (
            Arc::new(AtomicBool::new(false)),
            Arc::new(tokio::sync::Notify::new()),
        );
        let (seen, open) = (Arc::clone(&knocked), Arc::clone(&through));
        let target = Arc::new(Mutex::new(target));
        let to = Arc::clone(&target);
        let task = tokio::spawn(async move {
            let mut waiting: Option<Vec<Vec<u8>>> = Some(Vec::new());
            let mut from = None;
            let (mut a, mut b) = ([0u8; 2048], [0u8; 2048]);
            loop {
                tokio::select! {
                    () = open.notified() => {
                        let target = *to.lock();
                        for packet in waiting.take().unwrap_or_default() {
                            back.send_to(&packet, target).await.unwrap();
                        }
                    }
                    Ok((len, who)) = front.recv_from(&mut a) => {
                        from = Some(who);
                        seen.store(true, Ordering::SeqCst);
                        let target = *to.lock();
                        match &mut waiting {
                            Some(waiting) => waiting.push(a[..len].to_vec()),
                            None => { let _ = back.send_to(&a[..len], target).await; }
                        }
                    }
                    Ok((len, _)) = back.recv_from(&mut b) => {
                        if let Some(from) = from {
                            let _ = front.send_to(&b[..len], from).await;
                        }
                    }
                }
            }
        });
        Slow {
            addr,
            target,
            knocked,
            through,
            task,
        }
    }

    async fn dialled(&self) {
        until("the dial is on its way", || {
            self.knocked.load(Ordering::SeqCst)
        })
        .await;
    }

    /// It leads to `target` from now on.
    fn leads_to(&self, target: SocketAddr) {
        *self.target.lock() = target;
    }

    fn let_through(&self) {
        self.through.notify_one();
    }
}

// ---- the memory ---------------------------------------------------------------------------------

/// Off from the start: never dialled from memory, which says why. Asked for, the host's entry links; no longer asked for,
/// it closes and the memory, woken by that, leaves it closed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_remembered_device_that_is_off_is_never_dialled() {
    let (ann, bob) = two().await;
    let id = bob
        .links
        .add_peer(entry(&ann, Some(ann.addr), LinkMode::Off));
    remembers(&bob, &ann, ann.addr);
    stays_unlinked(&bob, &ann).await;
    let state = memory_of(&bob, &ann);
    assert!(
        matches!(&state, Some(RememberedState::NotDialled { why }) if why.contains("off")),
        "{state:?}"
    );

    bob.links.connect(id);
    until("asked for, it links", || is_the_hosts(&bob, id)).await;
    bob.links.disconnect(id);
    until("no longer asked for, it closes", || !linked(&bob, &ann)).await;
    stays_unlinked(&bob, &ann).await;
}

/// The failing run's order: the memory linked the device before the host's entry was there and before it was turned off.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_memorys_own_link_closes_when_the_device_is_turned_off() {
    let (ann, bob) = two().await;
    remembers(&bob, &ann, ann.addr);
    until("the memory links", || linked(&bob, &ann)).await;
    // Reached by nothing but the memory's link: the entry's own endpoint answers nobody.
    let id = bob.links.add_peer(entry(&ann, None, LinkMode::Always));
    assert!(linked(&bob, &ann));
    bob.links.set_mode(id, LinkMode::Off);
    until("it closes", || !linked(&bob, &ann)).await;
    stays_unlinked(&bob, &ann).await;

    bob.links.set_mode(id, LinkMode::Always);
    until("wanted again, the memory links it", || linked(&bob, &ann)).await;
}

/// Turned off again and again as soon as it links: whichever step the memory's redial is at, waking, waiting or
/// dialling, the device stays unlinked once off.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn off_holds_at_whatever_step_the_redial_is() {
    let (ann, bob) = two().await;
    let id = bob
        .links
        .add_peer(entry(&ann, Some(ann.addr), LinkMode::Off));
    remembers(&bob, &ann, ann.addr);
    for round in 0..12u64 {
        bob.links.set_mode(id, LinkMode::Always);
        until("on, it links", || linked(&bob, &ann)).await;
        bob.links.set_mode(id, LinkMode::Off);
        tokio::time::sleep(Duration::from_millis(round * 15)).await;
        bob.links.set_mode(id, LinkMode::Always);
        tokio::time::sleep(Duration::from_millis(round * 3)).await;
        bob.links.set_mode(id, LinkMode::Off);
        until("off, it closes", || !linked(&bob, &ann)).await;
        let start = Instant::now();
        while start.elapsed() < Duration::from_millis(900) {
            assert!(!linked(&bob, &ann), "round {round}: linked while off");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
}

/// Turned off while the memory's handshake is on its way: the dial that completes makes no link.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_memory_dial_in_its_handshake_when_the_device_is_turned_off_makes_no_link() {
    let (ann, bob) = two().await;
    let slow = Slow::to(ann.addr).await;
    let id = bob.links.add_peer(entry(&ann, None, LinkMode::Always));
    remembers(&bob, &ann, slow.addr);
    slow.dialled().await;
    bob.links.set_mode(id, LinkMode::Off);
    slow.let_through();
    stays_unlinked(&bob, &ann).await;
}

/// A device forgotten while the memory dials it is not linked by that dial, however far it got: nobody would own the
/// link, and nothing that ends this device's part in the other would end it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_memory_dial_under_way_when_the_device_is_forgotten_makes_no_link() {
    let (ann, bob) = two().await;
    let slow = Slow::to(ann.addr).await;
    remembers(&bob, &ann, slow.addr);
    slow.dialled().await;
    bob.links.forget(&ann.key).await;
    slow.let_through();
    stays_unlinked(&bob, &ann).await;

    let (ann, bob) = two().await;
    bob.gate.shut();
    remembers(&bob, &ann, ann.addr);
    until("its link is admitted", || bob.gate.holds()).await;
    let given = bob.gate.given();
    bob.links.forget(&ann.key).await;
    bob.gate.open();
    stays_unlinked(&bob, &ann).await;
    assert_eq!(bob.gate.given(), given, "linked, and then closed");
}

/// Turned off once the memory's dial is admitted, before its link is in the table: the closing found no link yet, and
/// the table takes none.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_memory_dial_admitted_when_the_device_is_turned_off_makes_no_link() {
    let (ann, bob) = two().await;
    let id = bob.links.add_peer(entry(&ann, None, LinkMode::Always));
    bob.gate.shut();
    remembers(&bob, &ann, ann.addr);
    off_at_the_gate(&bob, &ann, || bob.links.set_mode(id, LinkMode::Off)).await;
}

/// The same of the dial of the host's own entry, dialled once: it is not over by that, and links when it is turned on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_entrys_dial_admitted_when_it_is_turned_off_makes_no_link() {
    let (ann, bob) = two().await;
    bob.gate.shut();
    let id = bob.links.add_peer(PeerSpec {
        persistent: false,
        ..entry(&ann, Some(ann.addr), LinkMode::Always)
    });
    off_at_the_gate(&bob, &ann, || bob.links.set_mode(id, LinkMode::Off)).await;
    bob.links.set_mode(id, LinkMode::Always);
    until("on, it links", || is_the_hosts(&bob, id)).await;
}

/// The same of an off link the host asked for and no longer asks for.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dial_admitted_when_it_is_no_longer_asked_for_makes_no_link() {
    let (ann, bob) = two().await;
    bob.gate.shut();
    let id = bob
        .links
        .add_peer(entry(&ann, Some(ann.addr), LinkMode::Off));
    bob.links.connect(id);
    off_at_the_gate(&bob, &ann, || bob.links.disconnect(id)).await;
}

/// An on-demand device is not dialled from memory while nothing needs it; its link is the host's entry's, which closes
/// it once idle.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_memory_keeps_no_on_demand_link_up() {
    let (ann, bob) = two().await;
    let mode = LinkMode::OnDemand {
        idle: Duration::from_secs(1),
    };
    let id = bob.links.add_peer(entry(&ann, Some(ann.addr), mode));
    remembers(&bob, &ann, ann.addr);
    stays_unlinked(&bob, &ann).await;
    bob.links.set_active(true);
    until("active, it links", || is_the_hosts(&bob, id)).await;
    bob.links.set_active(false);
    until("idle, it closes", || !linked(&bob, &ann)).await;
    stays_unlinked(&bob, &ann).await;
}

/// A standby relay is not dialled from memory while a more preferred one is linked.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_memory_dials_no_standby_relay() {
    let home = Home::new();
    let first = device(&home, "/node/first", true, Vec::new()).await;
    let second = device(&home, "/node/second", true, Vec::new()).await;
    let relay = |d: &Device, preference| PeerSpec {
        relay_use: Some(RelayUse {
            source: RelaySource::User,
            preference,
        }),
        ..entry(d, Some(d.addr), LinkMode::Always)
    };
    let peers = vec![relay(&first, 0), relay(&second, 1)];
    let bob = device(&home, "/member/bob", false, peers).await;
    until("the preferred relay links", || linked(&bob, &first)).await;
    remembers(&bob, &second, second.addr);
    stays_unlinked(&bob, &second).await;
    first.links.shutdown().await.unwrap();
    until("the second stands in", || linked(&bob, &second)).await;
}

/// How `bob`'s host comes to list `hub` as its relay, at `endpoint`: it adds it, or his namespace advertises it.
fn lists_relay(home: &Home, bob: &Device, hub: &Device, endpoint: SocketAddr, advertised: bool) {
    if advertised {
        let context = home.advertising(hub, endpoint);
        bob.keyring.adopt_update(context).unwrap();
        return;
    }
    bob.links.add_peer(PeerSpec {
        key: Some(hub.key),
        relay_use: Some(RelayUse {
            source: RelaySource::User,
            preference: 0,
        }),
        ..entry(hub, Some(endpoint), LinkMode::Always)
    });
}

/// The link of `on` to `whom`, a relay it uses, stays the one it is for longer than a redial takes, and is the entry's.
async fn keeps_its_relay_link(on: &Device, whom: &Device, what: &str) {
    let (link, given) = (faces(on, whom), on.gate.given());
    tokio::time::sleep(STAYS).await;
    assert_eq!(faces(on, whom), link, "{what}: another link took its place");
    assert_eq!(on.gate.given(), given, "{what}: another link came up");
    let report = on.links.report();
    // A device may have a row for each entry: the path is in that of its own.
    let relay = report.links.iter().find(|l| l.relay.is_some());
    let relay = relay.and_then(|l| l.peer).expect("the relay is listed");
    assert!(is_the_hosts(on, relay), "{what}: {report:#?}");
}

/// A relay the host lists is dialled from memory as well. The memory's link is the relay's from its hello on, so the
/// relay's own dial, which comes later, puts no other in its place: it is in use by then. Whichever was first, the
/// memory's dial or the entry, and whether the host added the relay or a namespace advertises it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_memorys_link_to_a_listed_relay_is_not_replaced() {
    for (advertised, listed_first) in [(false, true), (false, false), (true, true), (true, false)] {
        let what = format!("advertised {advertised}, listed first {listed_first}");
        let home = Home::new();
        let hub = device(&home, "/node/hub", true, Vec::new()).await;
        let bob = device(&home, "/member/bob", false, Vec::new()).await;
        let (memorys, entrys) = (Slow::to(hub.addr).await, Slow::to(hub.addr).await);
        let lists = || lists_relay(&home, &bob, &hub, entrys.addr, advertised);
        if listed_first {
            lists();
            entrys.dialled().await;
        }
        remembers(&bob, &hub, memorys.addr);
        memorys.dialled().await;
        if !listed_first {
            lists();
            entrys.dialled().await;
        }
        memorys.let_through();
        until("the memory's dial links", || linked(&bob, &hub)).await;
        entrys.let_through();
        keeps_its_relay_link(&bob, &hub, &what).await;
    }
}

/// The memory's link was up before the host listed the relay: it told the relay nothing of what this device follows, so
/// the relay's own dial takes its place, at once and once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_link_older_than_the_relays_entry_is_made_again_once() {
    for advertised in [false, true] {
        let home = Home::new();
        let hub = device(&home, "/node/hub", true, Vec::new()).await;
        let bob = device(&home, "/member/bob", false, Vec::new()).await;
        remembers(&bob, &hub, hub.addr);
        until("the memory links", || linked(&bob, &hub)).await;
        let (before, given) = (faces(&bob, &hub), bob.gate.given());
        lists_relay(&home, &bob, &hub, hub.addr, advertised);
        until("the relay's own", || {
            linked(&bob, &hub) && faces(&bob, &hub) != before
        })
        .await;
        assert_eq!(bob.gate.given(), given + 1);
        keeps_its_relay_link(&bob, &hub, &format!("advertised {advertised}")).await;
    }
}

/// An entry the host made is the host's word though it says what to route while the device is not identified, as a
/// code's does: turned off, the device has no link.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hosts_entry_with_routes_for_a_stranger_turns_the_device_off() {
    let (ann, bob) = two().await;
    bob.links.add_peer(PeerSpec {
        unidentified_routes: Some(Vec::new()),
        ..entry(&ann, None, LinkMode::Off)
    });
    remembers(&bob, &ann, ann.addr);
    stays_unlinked(&bob, &ann).await;
}

/// What the host wants and cannot dial itself is still linked from memory, as the host's own link.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_wanted_device_with_no_endpoint_is_linked_from_memory() {
    let (ann, bob) = two().await;
    let id = bob.links.add_peer(entry(&ann, None, LinkMode::Always));
    remembers(&bob, &ann, ann.addr);
    until("linked, as the host's entry", || is_the_hosts(&bob, id)).await;
}

// ---- one link a device --------------------------------------------------------------------------

/// What made the second link of the failing run: a code's dial to a device whose own entry links it meanwhile. The host's
/// link stays, the code's dial has what it asked for, and the memory keeps no device the host lists.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_codes_dial_does_not_take_the_place_of_the_hosts_link() {
    let (ann, bob) = two().await;
    remember(&bob, Shelf::default());
    let slow = Slow::to(ann.addr).await;
    let dial = tokio::spawn({
        let (links, key, at) = (Arc::clone(&bob.links), ann.key, slow.addr);
        async move {
            links
                .dial_by_key(key, Some(n(ANN)), vec![at], LONG, Vec::new())
                .await
        }
    });
    slow.dialled().await;
    let id = bob
        .links
        .add_peer(entry(&ann, Some(ann.addr), LinkMode::Always));
    until("the host's entry links", || is_the_hosts(&bob, id)).await;
    let link = faces(&bob, &ann);
    slow.let_through();
    dial.await.unwrap().expect("linked is what it asked for");
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(faces(&bob, &ann), link, "the host's link was replaced");
    assert!(is_the_hosts(&bob, id));
    assert_eq!(memory_of(&bob, &ann), None, "the host lists it");

    bob.links.set_mode(id, LinkMode::Off);
    until("off, it closes", || !linked(&bob, &ann)).await;
    stays_unlinked(&bob, &ann).await;
}

/// The same the other way round: the code's dial linked first. The link is the host's entry's, and off closes it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_codes_dial_to_a_device_the_host_lists_makes_the_hosts_link() {
    let (ann, bob) = two().await;
    remember(&bob, Shelf::default());
    let id = bob.links.add_peer(entry(&ann, None, LinkMode::Always));
    bob.links
        .dial_by_key(ann.key, Some(n(ANN)), vec![ann.addr], LONG, Vec::new())
        .await
        .unwrap();
    assert!(is_the_hosts(&bob, id), "{:#?}", bob.links.report());
    let link = faces(&bob, &ann);
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(faces(&bob, &ann), link, "it was dialled a second time");
    assert_eq!(memory_of(&bob, &ann), None, "the host lists it");
    bob.links.set_mode(id, LinkMode::Off);
    until("off, it closes", || !linked(&bob, &ann)).await;
    stays_unlinked(&bob, &ann).await;
}

/// A code's dial to a device the host turned off is refused in words that say so.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_codes_dial_to_a_device_that_is_off_is_refused_saying_so() {
    let (ann, bob) = two().await;
    bob.links
        .add_peer(entry(&ann, Some(ann.addr), LinkMode::Off));
    let refused = bob
        .links
        .dial_by_key(ann.key, Some(n(ANN)), vec![ann.addr], LONG, Vec::new())
        .await
        .expect_err("it is off");
    assert!(refused.text.contains("off"), "{refused:?}");
    stays_unlinked(&bob, &ann).await;
}

/// The review's M1: a first contact names a device by a code's word and may reach another. Neither the one named nor the
/// one reached is linked when it is off.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_first_contact_links_no_device_that_is_off() {
    let home = Home::new();
    let ann = device(&home, "/member/ann", true, Vec::new()).await;
    let hub = device(&home, "/node/hub", true, Vec::new()).await;
    let bob = device(&home, "/member/bob", false, Vec::new()).await;
    // The hub links Bob by his key, so what refuses is Bob.
    hub.links.add_peer(PeerSpec {
        key: Some(bob.key),
        ..PeerSpec::default()
    });
    let first = async || {
        let routes = vec![n("/home/member/ann/32=intro")];
        bob.links.dial_first(n(ANN), hub.addr, LONG, routes).await
    };
    let off = bob.links.add_peer(entry(&ann, None, LinkMode::Off));
    let refused = first().await.expect_err("the device named is off");
    assert!(refused.text.contains("off"), "{refused:?}");
    bob.links.remove_peer(off);

    let off = bob.links.add_peer(entry(&hub, None, LinkMode::Off));
    let refused = first().await.expect_err("the device reached is off");
    assert!(refused.text.contains("off"), "{refused:?}");
    stays_unlinked(&bob, &hub).await;
    bob.links.set_mode(off, LinkMode::Always);
    first().await.expect("on, it links");
    bob.links.set_mode(off, LinkMode::Off);
    until("off, it closes", || !linked(&bob, &hub)).await;
}

/// The review's H2: a first contact shows its party nothing of this device, so its link is not the host's entry's, which
/// is one that knows this device.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_first_contacts_link_is_not_the_hosts() {
    let (ann, bob) = two().await;
    let id = bob.links.add_peer(entry(&ann, None, LinkMode::Always));
    // Ann takes Bob for a stranger, whom she links while an offer of hers is open: here she expects his key.
    ann.links.add_peer(PeerSpec {
        key: Some(bob.key),
        ..PeerSpec::default()
    });
    let first = bob
        .links
        .dial_first(n(ANN), ann.addr, LONG, vec![n("/home/member/ann/32=intro")])
        .await
        .unwrap();
    assert!(first.added.is_some(), "the dial's own link");
    assert!(!is_the_hosts(&bob, id), "{:#?}", bob.links.report());
}

/// The review's H1: a link is the host's entry's only when it passes as that entry's: here the entry uses the device as a
/// relay, and the namespace lets no member be one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_memorys_link_is_not_a_relays_when_the_device_may_not_relay() {
    let (ann, bob) = two().await;
    let id = bob.links.add_peer(PeerSpec {
        relay_use: Some(RelayUse {
            source: RelaySource::User,
            preference: 0,
        }),
        ..entry(&ann, None, LinkMode::Always)
    });
    remembers(&bob, &ann, ann.addr);
    until("the memory links", || linked(&bob, &ann)).await;
    assert!(!is_the_hosts(&bob, id), "{:#?}", bob.links.report());
}

/// The review's M4: of two entries for one device, the link is one's that wants it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn of_two_entries_the_one_that_wants_the_link_has_it() {
    let (ann, bob) = two().await;
    bob.links
        .add_peer(entry(&ann, Some(ann.addr), LinkMode::Off));
    let wants = bob.links.add_peer(entry(&ann, None, LinkMode::Always));
    remembers(&bob, &ann, ann.addr);
    until("linked", || linked(&bob, &ann)).await;
    assert!(is_the_hosts(&bob, wants), "{:#?}", bob.links.report());
}

/// The review's M3: an entry dialled once is not over because it was turned off: turned on, it links again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_entry_dialled_once_links_again_when_it_is_turned_on() {
    let (ann, bob) = two().await;
    let id = bob.links.add_peer(PeerSpec {
        persistent: false,
        ..entry(&ann, Some(ann.addr), LinkMode::Always)
    });
    for _ in 0..5 {
        until("on, it links", || is_the_hosts(&bob, id)).await;
        bob.links.set_mode(id, LinkMode::Off);
        until("off, it closes", || !linked(&bob, &ann)).await;
        bob.links.set_mode(id, LinkMode::Always);
    }
    until("on, it links", || is_the_hosts(&bob, id)).await;
}

/// Nor is it over because it was turned off during its handshake.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_entry_dialled_once_and_turned_off_in_its_handshake_links_when_it_is_turned_on() {
    let (ann, bob) = two().await;
    let slow = Slow::to(ann.addr).await;
    let id = bob.links.add_peer(PeerSpec {
        persistent: false,
        ..entry(&ann, Some(slow.addr), LinkMode::Always)
    });
    slow.dialled().await;
    bob.links.set_mode(id, LinkMode::Off);
    slow.let_through();
    stays_unlinked(&bob, &ann).await;
    bob.links.set_mode(id, LinkMode::Always);
    until("on, it links", || is_the_hosts(&bob, id)).await;
}

/// The same of an entry with another address, which answers nobody: it is not tried for a device that is off.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_entry_of_two_addresses_turned_off_in_its_handshake_links_when_it_is_turned_on() {
    let (ann, bob) = two().await;
    let slow = Slow::to(ann.addr).await;
    let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let id = bob.links.add_peer(PeerSpec {
        persistent: false,
        endpoints: vec![
            slow.addr.to_string(),
            silent.local_addr().unwrap().to_string(),
        ],
        ..entry(&ann, None, LinkMode::Always)
    });
    slow.dialled().await;
    bob.links.set_mode(id, LinkMode::Off);
    slow.let_through();
    // Longer than the silent address is waited for.
    tokio::time::sleep(Duration::from_secs(8)).await;
    bob.links.set_mode(id, LinkMode::Always);
    until("on, it links", || is_the_hosts(&bob, id)).await;
}

/// The same when the dial fails for another reason: here a stranger answers at the address.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_entry_turned_off_during_a_dial_that_fails_links_when_it_is_turned_on() {
    let (ann, bob) = two().await;
    let stranger = device(&Home::new(), "/member/eve", true, Vec::new()).await;
    let slow = Slow::to(stranger.addr).await;
    let id = bob.links.add_peer(PeerSpec {
        persistent: false,
        ..entry(&ann, Some(slow.addr), LinkMode::Always)
    });
    slow.dialled().await;
    bob.links.set_mode(id, LinkMode::Off);
    slow.let_through();
    stays_unlinked(&bob, &ann).await;
    slow.leads_to(ann.addr);
    bob.links.set_mode(id, LinkMode::Always);
    until("on, it links", || is_the_hosts(&bob, id)).await;
}

/// The review's M2: a relay holds nothing for a device it turned off, nor wakes it: asleep already, or linked.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_turned_off_is_not_held_for() {
    let home = Home::new();
    let relay = device(&home, "/node/relay", true, Vec::new()).await;
    let peers = vec![PeerSpec {
        hold: true,
        ..entry(&relay, Some(relay.addr), LinkMode::Off)
    }];
    let bob = device(&home, "/member/bob", false, peers).await;
    let to_relay = bob.links.report().links[0].peer.unwrap();
    let asleep = || {
        let links = relay.links.report().links;
        links.iter().any(|l| l.asleep.is_some())
    };
    bob.links.connect(to_relay);
    until("bob links", || linked(&relay, &bob)).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    bob.links.disconnect(to_relay);
    // Fails about once in 2,000 runs of this file, for a reason not known: it says what each side sees then.
    let start = Instant::now();
    while !asleep() {
        assert!(
            start.elapsed() < LONG,
            "bob does not sleep at the relay, which sees {:#?}\nand bob {:#?}",
            relay.links.report(),
            bob.links.report()
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let id = relay.links.add_peer(entry(&bob, None, LinkMode::Off));
    until("turned off, he is held for no more", || !asleep()).await;

    relay.links.set_mode(id, LinkMode::Always);
    bob.links.connect(to_relay);
    until("on, he links", || linked(&relay, &bob)).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    relay.links.set_mode(id, LinkMode::Off);
    until("off, his link closes", || !linked(&relay, &bob)).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(!asleep(), "{:#?}", relay.links.report());
}

fn asleep(at: &Device) -> bool {
    let links = at.links.report().links;
    links.iter().any(|l| l.asleep.is_some())
}

/// A device admitted by its key, which asks a relay to hold for it: the relay's links with it, by the entry returned.
async fn held_for_by_key(relay: &Device, bob: &Device) -> PeerId {
    relay.knows.lock().push(bob.certificate.clone());
    let id = relay.links.add_peer(PeerSpec {
        key: Some(bob.key),
        ..entry(bob, None, LinkMode::Always)
    });
    bob.links.add_peer(PeerSpec {
        hold: true,
        ..by_key(relay, Some(relay.addr))
    });
    until("bob links", || linked(relay, bob)).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    id
}

/// A link this relay closes as revoked makes no sleeper: nothing is held for the device and it is not woken.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_closed_as_revoked_is_not_held_for() {
    let home = Home::new();
    let relay = device(&home, "/node/relay", true, Vec::new()).await;
    let bob = device(&Home::new(), "/member/bob", false, Vec::new()).await;
    held_for_by_key(&relay, &bob).await;
    relay.keyring.adopt_update(home.revoking(&bob)).unwrap();
    until("his link closes", || !linked(&relay, &bob)).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(!asleep(&relay), "{:#?}", relay.links.report());
}

/// Nor does one it closes as its host removed the device.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_the_host_removed_is_not_held_for() {
    let relay = device(&Home::new(), "/node/relay", true, Vec::new()).await;
    let bob = device(&Home::new(), "/member/bob", false, Vec::new()).await;
    let id = held_for_by_key(&relay, &bob).await;
    relay.links.remove_peer(id);
    until("his link closes", || !linked(&relay, &bob)).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(!asleep(&relay), "{:#?}", relay.links.report());
}

/// Revoked while asleep, a device is held for no more: one known by its certificate, and one by its key.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_revoked_while_it_sleeps_is_held_for_no_more() {
    for by_certificate in [true, false] {
        let home = Home::new();
        let relay = device(&home, "/node/relay", true, Vec::new()).await;
        let bob = if by_certificate {
            let bob = device(&home, "/member/bob", false, Vec::new()).await;
            bob.links.add_peer(PeerSpec {
                hold: true,
                ..entry(&relay, Some(relay.addr), LinkMode::Always)
            });
            until("bob links", || linked(&relay, &bob)).await;
            tokio::time::sleep(Duration::from_millis(500)).await;
            bob
        } else {
            let bob = device(&Home::new(), "/member/bob", false, Vec::new()).await;
            held_for_by_key(&relay, &bob).await;
            bob
        };
        let to_relay = bob.links.report().links[0].peer.unwrap();
        bob.links.set_mode(to_relay, LinkMode::Off);
        until("bob sleeps", || asleep(&relay)).await;
        relay.keyring.adopt_update(home.revoking(&bob)).unwrap();
        until("revoked, he is held for no more", || !asleep(&relay)).await;
    }
}

/// A device the host removes while it sleeps is held for until it dials in and is refused, and no longer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sleeping_device_that_is_refused_when_it_dials_in_is_held_for_no_more() {
    let relay = device(&Home::new(), "/node/relay", true, Vec::new()).await;
    let bob = device(&Home::of("/bobs"), "/member/bob", false, Vec::new()).await;
    let id = held_for_by_key(&relay, &bob).await;
    let to_relay = bob.links.report().links[0].peer.unwrap();
    bob.links.set_mode(to_relay, LinkMode::Off);
    until("bob sleeps", || asleep(&relay)).await;
    relay.links.remove_peer(id);
    bob.links.set_mode(to_relay, LinkMode::Always);
    until("refused, he is held for no more", || !asleep(&relay)).await;
    assert!(!linked(&relay, &bob));
}

// ---- what the device does -----------------------------------------------------------------------

/// A device turned off is refused when it dials in, dials again and comes from another address; turned on, it links.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_that_is_off_is_refused_when_it_dials_in() {
    let home = Home::new();
    let ann = device(&home, "/member/ann", true, Vec::new()).await;
    let peers = vec![entry(&ann, Some(ann.addr), LinkMode::Always)];
    let bob = device(&home, "/member/bob", false, peers).await;
    until("bob dials in", || linked(&ann, &bob)).await;
    let id = ann.links.add_peer(entry(&bob, None, LinkMode::Off));
    until("off, his link closes", || !linked(&ann, &bob)).await;
    stays_unlinked(&ann, &bob).await;
    bob.links.network_changed(None);
    stays_unlinked(&ann, &bob).await;
    ann.links.set_mode(id, LinkMode::Always);
    bob.links.network_changed(None);
    until("on, he links", || linked(&ann, &bob)).await;
}

/// Turned off once its dial in is admitted, before its link is in the table, a device is not linked.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dial_in_admitted_when_the_device_is_turned_off_makes_no_link() {
    let (ann, bob) = two().await;
    let id = ann.links.add_peer(entry(&bob, None, LinkMode::Always));
    ann.gate.shut();
    bob.links
        .add_peer(entry(&ann, Some(ann.addr), LinkMode::Always));
    off_at_the_gate(&ann, &bob, || ann.links.set_mode(id, LinkMode::Off)).await;
}

/// The entry of a relay this device uses.
fn uses(relay: &Device) -> PeerSpec {
    PeerSpec {
        relay_use: Some(RelayUse {
            source: RelaySource::User,
            preference: 0,
        }),
        ..entry(relay, Some(relay.addr), LinkMode::Always)
    }
}

/// A direct path is a link too: it closes when the device is turned off, and none is punched while it is.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_direct_path_closes_and_is_not_made_again_while_the_device_is_off() {
    let home = Home::new();
    let relay = device(&home, "/node/relay", true, Vec::new()).await;
    let ann = device(&home, "/member/ann", false, vec![uses(&relay)]).await;
    let bob = device(&home, "/member/bob", false, vec![uses(&relay)]).await;
    until("a direct path by membership", || {
        linked(&ann, &bob) && linked(&bob, &ann)
    })
    .await;
    bob.links.add_peer(entry(&ann, None, LinkMode::Off));
    until("off, it closes", || !linked(&bob, &ann)).await;
    stays_unlinked(&bob, &ann).await;
    ann.links.network_changed(None);
    stays_unlinked(&bob, &ann).await;
}

/// Turned off once a direct path is admitted, before it is in the table: none is made.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_direct_path_admitted_when_the_device_is_turned_off_is_not_made() {
    let home = Home::new();
    let relay = device(&home, "/node/relay", true, Vec::new()).await;
    let bob = device(&home, "/member/bob", false, vec![uses(&relay)]).await;
    until("bob links to the relay", || linked(&bob, &relay)).await;
    bob.gate.shut();
    let ann = device(&home, "/member/ann", false, vec![uses(&relay)]).await;
    off_at_the_gate(&bob, &ann, || {
        bob.links.add_peer(entry(&ann, None, LinkMode::Off));
    })
    .await;
}

/// The punch of a direct path that is refused so is over at once, and turning the device on again punches at once: neither
/// waits out the time a punch has. The device has an entry here that is reached through the relay: this one punches it,
/// whichever of the two would by membership.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_direct_path_refused_as_the_device_is_turned_off_is_punched_again_as_soon_as_it_is_on() {
    let home = Home::new();
    let relay = device(&home, "/node/relay", true, Vec::new()).await;
    let bob = device(&home, "/member/bob", false, Vec::new()).await;
    let through = bob.links.add_peer(uses(&relay));
    until("bob links to the relay", || linked(&bob, &relay)).await;
    bob.gate.shut();
    let id = bob.links.add_peer(PeerSpec {
        label: "ann".into(),
        device: Some(n(ANN)),
        relay: Some(through),
        ..PeerSpec::default()
    });
    // Ann lists Bob with no relay to reach him through, and so punches him never.
    let peers = vec![entry(&bob, None, LinkMode::Always), uses(&relay)];
    let ann = device(&home, "/member/ann", false, peers).await;
    until("a direct path is admitted", || bob.gate.holds()).await;
    bob.links.set_mode(id, LinkMode::Off);
    bob.gate.open();
    tokio::time::sleep(Duration::from_millis(500)).await;
    bob.links.set_mode(id, LinkMode::Always);
    let on = Instant::now();
    until("on, a direct path", || linked(&bob, &ann)).await;
    let took = on.elapsed();
    assert!(took < ndn_link::policy::PUNCH_WINDOW * 3 / 5, "{took:?}");
}

// ---- what else ends a link ----------------------------------------------------------------------

/// A device that dials in and is revoked before its link is in the table: it chooses that moment, by holding back what it
/// says last. The closing found no link of its, and the table takes none.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_revoked_while_its_dial_in_is_admitted_is_not_linked() {
    let home = Home::new();
    let ann = device(&home, "/member/ann", true, Vec::new()).await;
    let bob = device(&home, "/member/bob", false, Vec::new()).await;
    ann.gate.shut();
    bob.links
        .add_peer(entry(&ann, Some(ann.addr), LinkMode::Always));
    off_at_the_gate(&ann, &bob, || {
        ann.keyring.adopt_update(home.revoking(&bob)).unwrap();
    })
    .await;
}

/// The same of a device this one dials.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_revoked_while_a_dial_to_it_is_admitted_is_not_linked() {
    let home = Home::new();
    let ann = device(&home, "/member/ann", true, Vec::new()).await;
    let bob = device(&home, "/member/bob", false, Vec::new()).await;
    bob.gate.shut();
    bob.links
        .add_peer(entry(&ann, Some(ann.addr), LinkMode::Always));
    off_at_the_gate(&bob, &ann, || {
        bob.keyring.adopt_update(home.revoking(&ann)).unwrap();
    })
    .await;
}

/// The same of a direct path.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_revoked_while_a_direct_path_is_admitted_gets_none() {
    let home = Home::new();
    let relay = device(&home, "/node/relay", true, Vec::new()).await;
    let bob = device(&home, "/member/bob", false, vec![uses(&relay)]).await;
    until("bob links to the relay", || linked(&bob, &relay)).await;
    bob.gate.shut();
    let ann = device(&home, "/member/ann", false, vec![uses(&relay)]).await;
    off_at_the_gate(&bob, &ann, || {
        bob.keyring.adopt_update(home.revoking(&ann)).unwrap();
    })
    .await;
}

/// The host's entry for the key of `device`, whatever it is.
fn by_key(device: &Device, endpoint: Option<SocketAddr>) -> PeerSpec {
    PeerSpec {
        key: Some(device.key),
        device: None,
        ..entry(device, endpoint, LinkMode::Always)
    }
}

/// A device its key alone admits, as it shows no certificate that identifies it here: when the one this device knows of
/// that key is revoked, the link closes, as its next dial is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_admitted_by_its_key_alone_is_closed_when_its_known_certificate_is_revoked() {
    let home = Home::new();
    let ann = device(&home, "/member/ann", true, Vec::new()).await;
    let bob = device(&Home::new(), "/member/bob", false, Vec::new()).await;
    let eve = device(&Home::new(), "/member/eve", false, Vec::new()).await;
    for stranger in [&bob, &eve] {
        ann.links.add_peer(by_key(stranger, None));
        stranger.links.add_peer(by_key(&ann, Some(ann.addr)));
        until("linked by key", || linked(&ann, stranger)).await;
    }
    ann.knows
        .lock()
        .extend([bob.certificate.clone(), eve.certificate.clone()]);
    let eves = faces(&ann, &eve);
    ann.keyring.adopt_update(home.revoking(&bob)).unwrap();
    until("revoked, it closes", || !linked(&ann, &bob)).await;
    stays_unlinked(&ann, &bob).await;
    assert_eq!(faces(&ann, &eve), eves, "a key that is not revoked stays");
}

/// The same of a link on its way up: the table takes none.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_known_key_revoked_while_its_dial_in_is_admitted_is_not_linked() {
    let home = Home::new();
    let ann = device(&home, "/member/ann", true, Vec::new()).await;
    let bob = device(&Home::new(), "/member/bob", false, Vec::new()).await;
    ann.knows.lock().push(bob.certificate.clone());
    ann.links.add_peer(by_key(&bob, None));
    ann.gate.shut();
    bob.links.add_peer(by_key(&ann, Some(ann.addr)));
    off_at_the_gate(&ann, &bob, || {
        ann.keyring.adopt_update(home.revoking(&bob)).unwrap();
    })
    .await;
}

/// A stranger the host's entry admits by its key, and removes before the link is in the table: no loop of that entry is
/// left to close it, and the table takes none.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peer_removed_while_its_dial_in_is_admitted_is_not_linked() {
    let ann = device(&Home::new(), "/member/ann", true, Vec::new()).await;
    let bob = device(&Home::of("/bobs"), "/member/bob", false, Vec::new()).await;
    let id = ann.links.add_peer(by_key(&bob, None));
    ann.gate.shut();
    bob.links.add_peer(by_key(&ann, Some(ann.addr)));
    off_at_the_gate(&ann, &bob, || ann.links.remove_peer(id)).await;
}

/// `ann` dials `bob` by a code at an address where nobody answers for `within`, and he dials her meanwhile: his link is
/// held at her gate, admitted, while the code's entry for him is there. The way to that address, and her dial.
async fn meets_a_codes_dial(
    ann: &Device,
    bob: &Device,
    within: Duration,
) -> (Slow, tokio::task::JoinHandle<bool>) {
    let slow = Slow::to(bob.addr).await;
    let (links, key, at) = (Arc::clone(&ann.links), bob.key, slow.addr);
    ann.gate.shut();
    let dial = tokio::spawn(async move {
        let dialled = links.dial_by_key(key, None, vec![at], within, Vec::new());
        dialled.await.is_ok()
    });
    slow.dialled().await;
    bob.links.add_peer(by_key(ann, Some(ann.addr)));
    until("he is admitted", || ann.gate.holds()).await;
    (slow, dial)
}

/// A device that dials in while this one dials it by a code has a link of its own right: when the code's dial ends, and
/// its entry with it, that is no removal by the host.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dial_in_stays_when_the_codes_dial_it_met_is_over() {
    let home = Home::new();
    let ann = device(&home, "/member/ann", true, Vec::new()).await;
    let bob = device(&home, "/member/bob", true, Vec::new()).await;
    let (_slow, dial) = meets_a_codes_dial(&ann, &bob, Duration::from_secs(1)).await;
    assert!(!dial.await.unwrap(), "it was to be given up");
    let admitted = || ann.gate.admitted.load(Ordering::SeqCst);
    let before = admitted();
    ann.gate.open();
    until("his link is up", || {
        linked(&ann, &bob) && linked(&bob, &ann)
    })
    .await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(admitted(), before, "it was closed, and made again");
}

/// A stranger only the code's entry lets in is not linked once the join that dialled takes the dial back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stranger_let_in_by_a_code_is_not_linked_when_its_dial_is_undone() {
    let ann = device(&Home::new(), "/member/ann", true, Vec::new()).await;
    let bob = device(&Home::of("/bobs"), "/member/bob", true, Vec::new()).await;
    let _dial = meets_a_codes_dial(&ann, &bob, LONG).await;
    let undone = || ann.links.undial_by_key(bob.key, "the join failed");
    off_at_the_gate(&ann, &bob, undone).await;
}

/// The same of a stranger whose certificate says he is of her own namespace, by another authority: so a device looks
/// that a recovery parted from her. What the code let in is not linked; dialling again he has a link for the trust
/// context, as anybody of that kind has, and gets nothing else over it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stranger_of_the_same_name_gets_the_trust_context_alone_when_the_codes_dial_is_undone() {
    let ann = device(&Home::new(), "/member/ann", true, Vec::new()).await;
    let bob = device(&Home::new(), "/member/bob", true, Vec::new()).await;
    let news = n("/home/32=trust-context").append_version(1);
    let (own, shared) = (ann.name.clone().append("x"), n("/home/shared/x"));
    let node = ann.gate.faces.0.app_node(ann.cancel.child_token());
    let mut served = Vec::new();
    for name in [&news, &own, &shared] {
        let answer = DataBuilder::new(name.clone(), b"hers").sign_digest_sha256();
        let answers = node.serve(name.clone(), move |_, reply| {
            let answer = answer.clone();
            async move {
                let _ = reply.respond_bytes(answer).await;
            }
        });
        served.push(answers.await.unwrap());
    }

    let _dial = meets_a_codes_dial(&ann, &bob, LONG).await;
    let admitted = ann.gate.admitted.load(Ordering::SeqCst);
    let given = ann.gate.given();
    ann.links.undial_by_key(bob.key, "the join failed");
    ann.gate.open();
    until("he dials again", || {
        ann.gate.admitted.load(Ordering::SeqCst) > admitted
    })
    .await;
    until("and is linked", || linked(&ann, &bob) && linked(&bob, &ann)).await;
    assert_eq!(ann.gate.given(), given + 1, "the held one was linked too");
    let mut consumer = (bob.gate.faces.0).app_consumer(bob.cancel.child_token());
    let face = faces(&bob, &ann)[0];
    for (name, gets) in [(&news, true), (&own, false), (&shared, false)] {
        let ask = InterestBuilder::new(name.clone()).lifetime(Duration::from_secs(2));
        let got = consumer.fetch_with_on(face, ask).await;
        assert_eq!(got.is_ok(), gets, "{name}: {got:?}");
    }
}

/// A link this device closed is none to whoever dials the device again at once, though it is on its way out still: the
/// dial makes one, and does not say that there is one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dial_right_after_an_undial_links_again() {
    let ann = device(&Home::new(), "/member/ann", true, Vec::new()).await;
    let bob = device(&Home::of("/bobs"), "/member/bob", false, Vec::new()).await;
    ann.links.add_peer(by_key(&bob, None));
    for round in 0..20 {
        let dial = (bob.links).dial_by_key(ann.key, None, vec![ann.addr], LONG, Vec::new());
        dial.await.unwrap();
        let face = faces(&bob, &ann);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            faces(&bob, &ann),
            face,
            "round {round}: the link was a closed one"
        );
        assert_eq!(face.len(), 1, "round {round}");
        bob.links.undial_by_key(ann.key, "the next");
    }
}

/// The host's entry for a device of its own namespace, removed while the device's dial in is admitted: no link.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_the_host_removes_while_its_dial_in_is_admitted_is_not_linked() {
    let (ann, bob) = two().await;
    let id = ann.links.add_peer(entry(&bob, None, LinkMode::Always));
    ann.gate.shut();
    let to_ann = entry(&ann, Some(ann.addr), LinkMode::Always);
    let own = bob.links.add_peer(to_ann);
    let ended = || {
        ann.links.remove_peer(id);
        // Dialled again, he would be linked as a member that no entry names.
        bob.links.set_mode(own, LinkMode::Off);
    };
    off_at_the_gate(&ann, &bob, ended).await;
}

/// A removed peer's direct path closes with its link. (Here a member may have a direct path without an entry too: it is
/// punched again as no entry's.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_removed_peers_direct_path_closes() {
    let home = Home::new();
    let relay = device(&home, "/node/relay", true, Vec::new()).await;
    let bob = device(&home, "/member/bob", false, Vec::new()).await;
    let through = bob.links.add_peer(uses(&relay));
    let id = bob.links.add_peer(PeerSpec {
        label: "ann".into(),
        device: Some(n(ANN)),
        relay: Some(through),
        ..PeerSpec::default()
    });
    let ann = device(&home, "/member/ann", false, vec![uses(&relay)]).await;
    until("a direct path", || linked(&bob, &ann)).await;
    let path = faces(&bob, &ann);
    bob.links.remove_peer(id);
    until("it closes", || faces(&bob, &ann) != path).await;
}

/// Offline before the link is in the table: it is not linked, and links once online, although it is dialled once only.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dial_admitted_when_this_device_goes_offline_makes_no_link() {
    let (ann, bob) = two().await;
    bob.gate.shut();
    let id = bob.links.add_peer(PeerSpec {
        persistent: false,
        ..entry(&ann, Some(ann.addr), LinkMode::Always)
    });
    off_at_the_gate(&bob, &ann, || bob.links.set_online(false)).await;
    bob.links.set_online(true);
    until("online, it links", || is_the_hosts(&bob, id)).await;
}

/// Turned off as the link's face goes to the forwarder: once that call is back, no face goes there any more.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_face_goes_to_the_forwarder_once_the_device_is_off() {
    let (ann, bob) = two().await;
    bob.gate.shut_at_face();
    let id = bob
        .links
        .add_peer(entry(&ann, Some(ann.addr), LinkMode::Always));
    until("its face goes to the forwarder", || bob.gate.holds()).await;
    let off = tokio::task::spawn_blocking({
        let (links, gate) = (Arc::clone(&bob.links), Arc::clone(&bob.gate));
        move || {
            links.set_mode(id, LinkMode::Off);
            gate.given()
        }
    });
    // Time enough for the call to return, if it does not wait for the face.
    tokio::time::sleep(Duration::from_millis(300)).await;
    bob.gate.open();
    let given = off.await.unwrap();
    until("off, it closes", || !linked(&bob, &ann)).await;
    stays_unlinked(&bob, &ann).await;
    assert_eq!(bob.gate.given(), given, "a face came after off");
}
