//! Devices of several persons, each with a forwarder of its own, real QUIC links on loopback, and
//! the whole of what a device with collections runs. A forwarder and the programs on it trust
//! apart, as a daemon and a service do: the first holds only who was taken in by a code.

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::{Arc, OnceLock, Weak};
use std::time::{Duration, Instant, SystemTime};

use bytes::Bytes;
use ndn_access::{
    Access, Admission, HeldPersonKeys, LocalOpener, PersonKeys, Sealed, ValidatorPersonKeys,
};
use ndn_app::{EngineAppExt, Node, ServeGuard};
use ndn_channel::{Channels, LocalCore};
use ndn_engine::{EngineBuilder, EngineConfig, ForwarderEngine, ShutdownHandle};
use ndn_face_quic::{KeyFingerprint, LinkEndpoint, LinkKey, LinkKeySource, LinkTransportConfig};
use ndn_identity::{read_line_over_link, refresh_context_over_link};
use ndn_join::{
    Adoption, Anchor, Code, Config, Host, Joins, Line, Offer, Parts, Role, Stands, Stranger,
};
use ndn_link::{
    ConfiguredEndpoints, EngineFaces, FaceSink, HostCandidates, LinkHints, LinkMemory,
    LinkReliability, LinkSetup, LinkTrust, Links, MemoryFuture, MemoryOptions, NotDialled,
    PeerRecord, RelayService, Route, ServePolicy,
};
use ndn_notice::{Contexts, Notices};
use ndn_object::{
    Draft, KIND_DATA_MIN, LocalLedger, Net, ObjectRoot, Objects, Oid, SHARED, Store, Value,
    VersionName, key_digest,
};
use ndn_packet::encode::InterestBuilder;
use ndn_packet::{Name, NameComponent};
use ndn_pair_code::{LinkHint, introduction_prefixes};
use ndn_policy::{
    ContextRevocations, MarkRevocations, Policy, PolicyBody, PolicyId, ValidatorTrust, Verdict,
};
use ndn_refusal::{NextStep, Reason, Refused};
use ndn_security::{
    CertCache, Certificate, EncKeys, FilePib, KeyStore, Keyring, MemorySuspectStore,
    SecurityProfile, SuspectMarks, SuspectStore, Validator,
};
use ndn_signer::{BoxFuture, Claim, LocalSigner, PacketSigner, StreamKey, StreamLedger};
use ndn_surface::{Departure, Entry, Grant};
use ndn_sync::{DataStore, MemoryStore};
use ndn_transport::{Face, FaceId};
use parking_lot::Mutex;
use tokio::time::sleep;
use tokio_util::sync::{CancellationToken, DropGuard};

use super::people::{Key, Person, cert, n};
use super::told::Teller;

pub const LONG: Duration = Duration::from_secs(40);

fn clock() -> u64 {
    let now = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH);
    now.unwrap().as_millis() as u64
}

fn is_kw(c: &NameComponent, word: &str) -> bool {
    c.typ == ndn_packet::tlv_type::KEYWORD && c.value.as_ref() == word.as_bytes()
}

/// The persons, and what is known of them to whoever asks for their context.
#[derive(Clone)]
pub struct World(Arc<BTreeMap<Name, Person>>);

/// How a device differs from the plain one.
#[derive(Clone, Copy, Default)]
pub struct Setup {
    /// Its links lay no way to any value by its writer's name, only to devices and groups.
    pub no_ways: bool,
    /// Its forwarder validates what comes over links.
    pub validates: bool,
    /// Its host doesn't have the forwarder carry anyone.
    pub no_carry: bool,
    /// It serves whoever links, and holds nobody to what they were let into.
    pub open: bool,
    /// Its links are up this long, and its values served, before its joins are opened.
    pub joins_after: Duration,
    /// Its codes and joins run beside its links, which else hear of them by commands alone.
    pub beside: bool,
    /// Its links remember no more than this many devices; 0: as many as any do.
    pub remembers: usize,
    /// Where it listens; `None`: anywhere.
    pub at: Option<SocketAddr>,
    /// It starts with no certificate but its own.
    pub no_certificates: bool,
}

/// The devices of a person who has many.
pub const DAVES: [&str; 9] = ["d1", "d2", "d3", "d4", "d5", "d6", "d7", "d8", "d9"];

impl World {
    pub async fn new() -> World {
        let mut all = BTreeMap::new();
        for (name, devices) in [
            (
                "/alice",
                &[
                    ("admin", "laptop"),
                    ("member", "tablet"),
                    ("member", "desktop"),
                    ("guest", "tv"),
                ][..],
            ),
            (
                "/bob",
                &[("member", "phone"), ("member", "laptop"), ("guest", "tv")],
            ),
            ("/carol", &[("member", "d")]),
            ("/mallory", &[("member", "d")]),
            ("/erin", &[("member", "d")]),
            ("/dave", &DAVES.map(|d| ("member", d))),
        ] {
            let p = Person::new(name, devices).await;
            all.insert(p.ns.clone(), p);
        }
        World(Arc::new(all))
    }

    pub fn p(&self, name: &str) -> &Person {
        &self.0[&n(name)]
    }

    /// The same persons, with `p` as they are now.
    pub fn with(&self, p: Person) -> World {
        let mut all = (*self.0).clone();
        all.insert(p.ns.clone(), p);
        World(Arc::new(all))
    }

    pub async fn device(&self, person: &str, label: &'static str) -> Dev {
        self.device_with(person, label, Setup::default()).await
    }

    pub async fn device_with(&self, person: &str, label: &'static str, setup: Setup) -> Dev {
        self.device_of(&n(person), label, setup).await
    }

    async fn device_of(&self, person: &Name, label: &'static str, setup: Setup) -> Dev {
        let dir = Arc::new(tempfile::tempdir().unwrap());
        let p = &self.0[person];
        let own = async || {
            let k = Arc::new(Keyring::new());
            p.put_in(&k).await;
            k
        };
        let kept = Kept {
            key: p.devices[label].0.clone(),
            person: p.ns.clone(),
            stores: std::array::from_fn(|_| Arc::new(MemoryStore::new())),
            keyring: own().await,
            forwarder: own().await,
            certs: Arc::new(CertCache::new()),
            peers: Arc::default(),
            dir,
        };
        kept.certs.insert(cert(&p.devices[label].1));
        let pib = kept.dir.path().join("pib");
        let pib = FilePib::create(pib, None, KeyStore::File).unwrap();
        pib.store_secret(&p.enc.0, &p.enc.1).unwrap();
        Dev::open(self.clone(), kept, 1, setup).await
    }
}

/// The peers a device linked with.
#[derive(Default)]
pub struct Peers(Mutex<BTreeMap<[u8; 32], PeerRecord>>);

impl LinkMemory for Peers {
    fn load(&self) -> Result<Vec<PeerRecord>, String> {
        Ok(self.0.lock().values().cloned().collect())
    }
    fn save<'a>(&'a self, r: &'a PeerRecord) -> MemoryFuture<'a, Result<(), String>> {
        self.0.lock().insert(r.key.0, r.clone());
        Box::pin(async { Ok(()) })
    }
    fn remove<'a>(&'a self, key: &'a KeyFingerprint) -> MemoryFuture<'a, Result<(), String>> {
        self.0.lock().remove(&key.0);
        Box::pin(async { Ok(()) })
    }
    fn load_listen_port(&self) -> Result<Option<u16>, String> {
        Ok(None)
    }
    fn save_listen_port<'a>(&'a self, _: Option<u16>) -> MemoryFuture<'a, Result<(), String>> {
        Box::pin(async { Ok(()) })
    }
}

/// What a device keeps when it stops.
#[derive(Clone)]
struct Kept {
    key: Key,
    person: Name,
    /// Versions, the policy's, the notices', the codes'.
    stores: [Arc<MemoryStore>; 4],
    keyring: Arc<Keyring>,
    forwarder: Arc<Keyring>,
    certs: Arc<CertCache>,
    peers: Arc<Peers>,
    dir: Arc<tempfile::TempDir>,
}

pub struct Dev {
    pub world: World,
    kept: Kept,
    run: u8,
    pub engine: ForwarderEngine,
    pub links: Arc<Links>,
    pub key: KeyFingerprint,
    pub addr: SocketAddr,
    pub objects: Arc<Objects>,
    pub policy: Arc<Policy>,
    pub access: Arc<Access>,
    pub notices: Arc<Notices>,
    pub joins: Arc<Joins>,
    signer: Arc<dyn PacketSigner>,
    validator: Arc<Validator>,
    node: Node,
    serving: Mutex<Vec<ServeGuard>>,
    pub cancel: CancellationToken,
    _shutdown: ShutdownHandle,
    _stop: DropGuard,
}

/// A device that is off.
pub struct Stopped {
    world: World,
    kept: Kept,
    run: u8,
    at: SocketAddr,
}

impl Stopped {
    /// Started again, where it was.
    pub async fn comes_back(self) -> Dev {
        let setup = Setup {
            at: Some(self.at),
            ..Setup::default()
        };
        let dev = Dev::open(self.world, self.kept, self.run, setup).await;
        for p in dev.policy.policies() {
            dev.notices.join(&p).await.unwrap();
        }
        dev
    }
}

/// What the link library trusts: who the forwarder holds.
struct Trust {
    keyring: Arc<Keyring>,
    certs: Arc<CertCache>,
    own: Bytes,
    world: World,
}

impl LinkTrust for Trust {
    fn keyring(&self) -> &Arc<Keyring> {
        &self.keyring
    }
    fn own_chain(&self) -> Vec<Bytes> {
        vec![self.own.clone()]
    }
    fn kept_versions(&self, namespace: &Name) -> Vec<Bytes> {
        let held = self.keyring.held(namespace).map_or(0, |c| c.version());
        let person = self.world.0.get(namespace);
        let all = person.into_iter().flat_map(|p| p.versions().cloned());
        all.take(held as usize).collect()
    }
    fn known_certificate(&self, name: &Name) -> Option<Certificate> {
        self.certs.get_valid(name)
    }
    fn known_certificate_of_key(&self, key: &KeyFingerprint) -> Option<Certificate> {
        self.certs.certificates_of_key(&key.0).into_iter().next()
    }
}

/// The forwarder, without the routes a device set up so doesn't get.
struct Faces {
    engine: EngineFaces,
    no_ways: bool,
    world: World,
}

impl FaceSink for Faces {
    fn alloc_face_id(&self) -> FaceId {
        self.engine.alloc_face_id()
    }
    fn add_face(&self, face: Face, cancel: CancellationToken) {
        self.engine.add_face(face, cancel);
    }
    fn remove_face(&self, face: FaceId) {
        self.engine.remove_face(face);
    }
    fn add_routes(&self, face: FaceId, routes: &[Route]) {
        let by_name = |p: &Name| {
            let last = p.components().last();
            self.world.0.contains_key(p)
                || last.is_some_and(|c| is_kw(c, "obj"))
                || p.components()
                    .iter()
                    .any(|c| is_kw(c, "acl") || is_kw(c, "key"))
        };
        let kept: Vec<Route> = (routes.iter())
            .filter(|r| !self.no_ways || !by_name(&r.prefix))
            .cloned()
            .collect();
        self.engine.add_routes(face, &kept);
    }
    fn remove_routes(&self, face: FaceId, prefixes: &[Name]) {
        self.engine.remove_routes(face, prefixes);
    }
    fn routes_to(&self, face: FaceId) -> bool {
        self.engine.routes_to(face)
    }
    fn side_routes(&self, face: FaceId) -> usize {
        self.engine.side_routes(face)
    }
    fn side_remove_face(&self, face: FaceId) {
        self.engine.side_remove_face(face);
    }
    fn transit(&self, namespace: &Name, served: bool) {
        self.engine.transit(namespace, served);
    }
}

struct TestHost {
    world: World,
    person: Name,
    engine: ForwarderEngine,
    keyring: Arc<Keyring>,
    forwarder: Arc<Keyring>,
    store: Store,
    policy: Arc<Policy>,
    access: Arc<Access>,
    notices: OnceLock<Weak<Notices>>,
    hints: LinkHints,
    links: Arc<Links>,
    teller: Option<Arc<Teller>>,
    /// The key that answered for each inviter dialled.
    reached: Mutex<BTreeMap<Name, [u8; 32]>>,
    /// Whose answer to an introduction the forwarder lets through.
    reaching: Mutex<BTreeSet<Name>>,
    carried: Mutex<BTreeSet<Name>>,
    carries: bool,
}

impl TestHost {
    fn entry(&self, e: Entry) {
        match &self.teller {
            Some(t) => t.entry(e),
            None => self.hints.collection_entry(&e),
        }
    }
}

fn later(why: impl Into<String>) -> Refused {
    Refused {
        reason: Reason::new(NextStep::RetryLater, 9),
        why: why.into(),
        retry_after_ms: None,
    }
}

impl Host for TestHost {
    fn anchor(&self) -> Option<Anchor> {
        Some(Anchor {
            context: self.world.0[&self.person].context.clone(),
            lineage: self.world.0[&self.person].lineage(),
        })
    }

    fn adopt<'a>(&'a self, a: &'a Adoption) -> BoxFuture<'a, Result<(), Refused>> {
        Box::pin(async move {
            for keyring in [&self.keyring, &self.forwarder] {
                if keyring.held(&a.link().namespace).is_none() {
                    let r = ndn_cert::adopt_introduced(keyring, a.link(), a.lineage(), |_| Ok(()));
                    r.await.map_err(|e| later(e.to_string()))?;
                }
            }
            ndn_namespace::sync_group::carry(&self.engine, &a.link().namespace);
            Ok(())
        })
    }

    fn refresh<'a>(&'a self, person: &'a Name) -> BoxFuture<'a, Result<(), Refused>> {
        Box::pin(async move {
            let of = self.world.0.get(person).ok_or_else(|| later("nobody"))?;
            let (policy, access) = (self.policy.fetching(), self.policy.fetching());
            of.put_in(&self.keyring).await;
            self.store.insert(of.enc.2.clone())?;
            self.policy.refresh().await?;
            self.policy.refreshed(person, &policy, 1);
            self.access.refreshed(person, &access, 1);
            Ok(())
        })
    }

    /// Nobody here is known by two root keys.
    /// What the device that answered at the code's address has, read over its link alone.
    fn line_of<'a>(&'a self, from: &'a Stranger) -> BoxFuture<'a, Result<Line, Refused>> {
        Box::pin(async move {
            let key = self.reached.lock().get(&from.device).copied();
            let face = key.and_then(|k| self.links.face_of(&KeyFingerprint(k)));
            let face = face.ok_or_else(|| later("no link"))?;
            let held = |of: &Keyring| of.held(&from.person).ok_or_else(|| later("nobody held"));
            let before = held(&self.keyring)?;
            let line = read_line_over_link(&self.engine, None, face, &before, &[]);
            let line = line.await.map_err(|e| later(e.to_string()))?;
            if line.follows {
                for keyring in [&self.keyring, &self.forwarder] {
                    let of = &from.person;
                    let over = refresh_context_over_link(&self.engine, keyring, of, None, face);
                    over.await.map_err(|e| later(e.to_string()))?;
                }
            }
            let (newest, now) = (line.newest, held(&self.keyring)?);
            let version = newest.context.version();
            Ok(Line {
                version,
                anchor: ndn_cert::anchor_fingerprint(&newest.signer),
                stands: match version == now.version() {
                    true => Stands::Held,
                    false => Stands::Apart,
                },
            })
        })
    }

    fn ask_about(&self, _: &Stranger, _: &Line) {}

    fn follow<'a>(
        &'a self,
        p: &'a PolicyId,
        want: &'a [Name],
        by: &'a Name,
    ) -> BoxFuture<'a, Result<(), Refused>> {
        Box::pin(async move {
            ndn_namespace::sync_group::carry(&self.engine, &p.owner);
            let notices = self.notices.get().and_then(Weak::upgrade);
            let notices = notices.ok_or_else(|| later("closed"))?;
            notices.join(p).await?;
            notices.want_from(p, want, by);
            Ok(())
        })
    }

    fn links_told(&self) -> BoxFuture<'_, ()> {
        if let Some(t) = &self.teller {
            t.tell_now();
        }
        Box::pin(std::future::ready(()))
    }

    fn carry(&self, persons: &BTreeSet<Name>) {
        if !self.carries {
            return;
        }
        let transit = self.engine.transit();
        let mut now = self.carried.lock();
        let carry = || ();
        persons.difference(&now).for_each(|p| transit.add(p, carry));
        now.difference(persons)
            .for_each(|p| transit.remove(p, carry));
        now.clone_from(persons);
    }

    fn addresses(&self) -> Option<LinkHint> {
        self.hints.hint()
    }

    fn reach<'a>(
        &'a self,
        inviter: &'a Name,
        at: Option<SocketAddr>,
        within: Duration,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            if self.reaching.lock().insert(inviter.clone()) {
                for x in introduction_prefixes(inviter) {
                    self.engine.transit().add(&x, || ());
                }
            }
            let at = at.ok_or("no address")?;
            let key = self.hints.dial_first(inviter, at, within).await?;
            self.reached.lock().insert(inviter.clone(), key);
            Ok(())
        })
    }

    fn release(&self, inviter: &Name) {
        if self.reaching.lock().remove(inviter) {
            for x in introduction_prefixes(inviter) {
                self.engine.transit().remove(&x, || ());
            }
        }
        if let Some(key) = self.reached.lock().remove(inviter) {
            let candidates = Vec::new();
            self.hints.undial(&LinkHint { key, candidates }, inviter);
        }
    }

    fn grant(&self, g: &Grant) {
        self.entry(Entry::Grant(g.clone()));
    }
    fn revoke_grant(&self, key: &[u8; 32], folder: &Name) {
        let (key, folder) = (*key, folder.clone());
        self.entry(Entry::Revoke { key, folder });
    }
    fn departure(&self, d: &Departure) {
        self.entry(Entry::Departure(d.clone()));
    }
}

/// A context wanted comes to the programs of the device, not to its forwarder.
struct Fetching {
    world: World,
    keyring: Arc<Keyring>,
}

impl Contexts for Fetching {
    fn want(&self, name: &Name, _: Vec<Name>) {
        let known = self.world.0.keys().find(|ns| name.has_prefix(ns)).cloned();
        if let Some(ns) = known {
            let (world, keyring) = (self.world.clone(), Arc::clone(&self.keyring));
            tokio::spawn(async move { world.0[&ns].put_in(&keyring).await });
        }
    }
    fn held(&self, _: &Name) -> Vec<Bytes> {
        Vec::new()
    }
}

impl Dev {
    async fn open(world: World, kept: Kept, run: u8, setup: Setup) -> Dev {
        let raw = kept.key.signer().public_key_bytes();
        let validator = Arc::new(Validator::with_keyring(
            Arc::clone(&kept.keyring),
            Arc::clone(&kept.certs),
            None,
            9,
        ));
        let suspects: Arc<dyn SuspectStore> = Arc::new(MemorySuspectStore::new());
        let marks = SuspectMarks::open(suspects, vec![kept.person.clone()], clock).unwrap();
        validator.attach_suspect_marks(Arc::clone(&marks)).unwrap();
        let disk = |i: usize| Arc::clone(&kept.stores[i]) as Arc<dyn DataStore>;
        let store = Store::open(disk(0)).unwrap();
        // Its person's encryption certificate, as an enrolled device has it.
        store.insert(world.0[&kept.person].enc.2.clone()).unwrap();
        let signer: Arc<dyn PacketSigner> = Arc::new(LocalSigner::new(Arc::new(kept.key.signer())));
        let ledger = Arc::new(LocalLedger::open(store.clone(), &[raw]).unwrap());
        let objects = Objects::open_unreplayed(ledger, kept.person.clone(), signer.clone(), raw);
        let objects = Arc::new(objects.unwrap());
        let trust = ValidatorTrust::new(Arc::clone(&validator), kept.key.name.clone(), clock);
        let policy = Policy::open(
            Arc::clone(&objects),
            disk(1),
            Arc::new(trust),
            vec![
                Arc::new(MarkRevocations::new(
                    marks,
                    Arc::clone(&kept.keyring),
                    Arc::clone(&objects),
                )),
                Arc::new(ContextRevocations::new(Arc::clone(&kept.keyring))),
            ],
        );
        let policy = Arc::new(policy.await.unwrap());
        let keys: Arc<dyn PersonKeys> = Arc::new(ValidatorPersonKeys::new(
            Arc::clone(&validator),
            Arc::clone(&objects),
            clock,
        ));
        let pib = FilePib::open(kept.dir.path().join("pib"), None).unwrap();
        let held = HeldPersonKeys::new(
            Arc::new(EncKeys::open(Arc::new(pib))),
            Arc::clone(&kept.keyring),
            kept.person.clone(),
            kept.key.name.clone(),
        );
        let opener = LocalOpener::new(Arc::clone(&policy), Arc::clone(&objects), Arc::new(held));
        let access = Access::open(
            Arc::clone(&policy),
            Arc::clone(&objects),
            Arc::clone(&signer),
            Arc::clone(&keys),
            Arc::new(opener),
            [0xAC; 16],
        );
        let access = Arc::new(access);

        let engine = EngineBuilder::new(EngineConfig::default());
        let engine = match setup.validates {
            false => engine.security_profile(SecurityProfile::Disabled),
            true => engine.validator(Arc::new(Validator::with_keyring(
                Arc::clone(&kept.forwarder),
                Arc::clone(&kept.certs),
                None,
                9,
            ))),
        };
        let (engine, shutdown) = engine.build().await.unwrap();
        ndn_namespace::sync_group::carry(&engine, &kept.person);
        let cancel = CancellationToken::new();
        let link_key = LinkKey::from_signer(Arc::new(kept.key.signer())).unwrap();
        let key = link_key.fingerprint();
        let link_key: Arc<dyn LinkKeySource> = Arc::new(link_key);
        let transport = LinkTransportConfig::default();
        let at = setup.at.unwrap_or("127.0.0.1:0".parse().unwrap());
        let mut socket = Err("not tried".to_owned());
        // Whoever was there may still be closing.
        for _ in 0..50 {
            socket = LinkEndpoint::bind(at, Arc::clone(&link_key), &transport, true)
                .map_err(|e| e.to_string());
            if socket.is_ok() {
                break;
            }
            sleep(Duration::from_millis(100)).await;
        }
        let socket = socket.unwrap();
        let addr = socket.local_addr().unwrap();
        let person = &world.0[&kept.person];
        let own = (person.devices.values()).find(|(k, _)| k.name == kept.key.name);
        let links = Links::start(
            LinkSetup {
                peers: Vec::new(),
                key: link_key,
                trust: Arc::new(Trust {
                    keyring: Arc::clone(&kept.forwarder),
                    certs: Arc::clone(&kept.certs),
                    own: own.unwrap().1.clone(),
                    world: world.clone(),
                }),
                faces: Arc::new(Faces {
                    engine: EngineFaces(engine.clone()),
                    no_ways: setup.no_ways,
                    world: world.clone(),
                }),
                paths: Arc::new(ConfiguredEndpoints),
                candidates: vec![Arc::new(HostCandidates {
                    include_local: true,
                })],
                socket: Some(Arc::new(socket)),
                transport,
                relays: Default::default(),
                service: RelayService {
                    serve: match setup.open {
                        true => ServePolicy::Open {
                            quotas: Default::default(),
                        },
                        false => ServePolicy::Own,
                    },
                    ..RelayService::default()
                },
                direct: Default::default(),
                reliability: LinkReliability::default(),
            },
            cancel.clone(),
            &tokio_util::task::TaskTracker::new(),
        );
        let hints = LinkHints::new(Arc::clone(&links));
        let options = MemoryOptions {
            include_local: true,
            save_interval: Duration::ZERO,
            peers_max: match setup.remembers {
                0 => MemoryOptions::default().peers_max,
                n => n,
            },
            ..MemoryOptions::default()
        };
        hints.expect_joins();
        links.remember(Arc::clone(&kept.peers) as _, options);
        let teller = (!setup.beside)
            .then(|| Teller::new(kept.key.device(), kept.person.clone(), clock, hints.clone()));
        let host = Arc::new(TestHost {
            world: world.clone(),
            person: kept.person.clone(),
            engine: engine.clone(),
            keyring: Arc::clone(&kept.keyring),
            forwarder: Arc::clone(&kept.forwarder),
            store,
            policy: Arc::clone(&policy),
            access: Arc::clone(&access),
            notices: OnceLock::new(),
            hints: hints.clone(),
            links: Arc::clone(&links),
            teller: teller.clone(),
            reached: Mutex::default(),
            reaching: Mutex::default(),
            carried: Mutex::default(),
            carries: !setup.no_carry,
        });
        let device = kept.key.device();
        let notices = Notices::open(
            Arc::clone(&policy),
            Arc::clone(&objects),
            Arc::clone(&signer),
            Arc::clone(&validator),
            Net::new(
                engine.app_node(cancel.child_token()),
                Duration::from_secs(4),
            ),
            engine.app_face(cancel.child_token()).connection,
            disk(2),
            Arc::new(Fetching {
                world: world.clone(),
                keyring: Arc::clone(&kept.keyring),
            }),
            device.clone(),
            ndn_notice::Config::default(),
        );
        let notices = notices.await.unwrap();
        host.notices.set(Arc::downgrade(&notices)).unwrap();
        let node = engine.app_node(cancel.child_token());
        if !setup.joins_after.is_zero() {
            let values = objects.store().clone();
            let prefix = kept.person.clone().append_component(keyword("obj"));
            let guard = node.serve(prefix, move |i, reply| {
                let wire = values.fetch(&i.name).ok().flatten();
                async move {
                    if let Some(w) = wire {
                        let _ = reply.respond_bytes(w).await;
                    }
                }
            });
            let _guard = guard.await.unwrap();
            sleep(setup.joins_after).await;
        }
        let parts = Parts {
            policy: Arc::clone(&policy),
            access: Arc::clone(&access),
            objects: Arc::clone(&objects),
            signer: Arc::clone(&signer),
            notices: Arc::clone(&notices),
            validator: Arc::clone(&validator),
            keys,
            app: Arc::new(engine.app_node(cancel.child_token())),
            records: disk(3),
            host,
            device,
            clock,
        };
        let cfg = Config {
            local_addresses: true,
            ..Config::default()
        };
        let joins = Joins::open(parts, cfg).await.unwrap();
        match &teller {
            Some(t) => t.follow(joins.surface(), &notices),
            None => hints.serve_collections(Arc::new(joins.surface())),
        }
        let dev = Dev {
            world,
            kept,
            run,
            engine,
            links,
            key,
            addr,
            objects,
            policy,
            access,
            notices,
            joins,
            signer,
            validator,
            node,
            serving: Mutex::default(),
            _stop: cancel.clone().drop_guard(),
            cancel,
            _shutdown: shutdown,
        };
        dev.serve_own().await;
        dev
    }

    /// Stopped, and started again with what it keeps, at another address.
    pub async fn restart(self, setup: Setup) -> Dev {
        let joined: Vec<PolicyId> = (self.joins.joined().into_iter())
            .map(|j| j.joined.collection)
            .chain(self.policy.policies())
            .collect();
        let (world, mut kept, run) = (self.world.clone(), self.kept.clone(), self.run + 1);
        if setup.no_certificates {
            let of = world.0[&kept.person].devices.values();
            let own = of.clone().find(|(k, _)| k.name == kept.key.name);
            kept.certs = Arc::new(CertCache::new());
            kept.certs.insert(cert(&own.unwrap().1));
        }
        self.stop().await;
        let dev = Dev::open(world, kept, run, setup).await;
        for p in joined {
            ndn_namespace::sync_group::carry(&dev.engine, &p.owner);
            dev.notices.join(&p).await.unwrap();
        }
        dev
    }

    pub fn name(&self) -> Name {
        self.kept.key.device()
    }

    /// Its person recovers on it, and removes the keys of the devices `lost`: it goes on where it was with a new
    /// key and all it held, and serves the new version of their trust context. Its links remember
    /// nobody, unless `remembers`.
    pub async fn recovers(self, lost: &[&str], knows: &[&str], remembers: bool) -> Dev {
        self.recovers_so_far(lost, knows, remembers, false).await
    }

    /// Its person recovers on an empty computer that is at its address since: that knows nobody, and
    /// nothing but its own trust context.
    pub async fn recovers_on_an_empty_one(self, label: &'static str, lost: &[&str]) -> Dev {
        let of = &self.world.0[&self.kept.person];
        let person = of.recovered(label, lost, false).await;
        let (world, name) = (self.world.with(person.clone()), person.ns.clone());
        let there = Setup {
            at: Some(self.addr),
            ..Setup::default()
        };
        self.stop().await;
        let dev = world.device_of(&name, label, there).await;
        dev.serves_its_context().await;
        dev
    }

    /// The same, `halfway` with the first of the two versions alone.
    pub async fn recovers_so_far(
        self,
        lost: &[&str],
        knows: &[&str],
        remembers: bool,
        halfway: bool,
    ) -> Dev {
        let label = std::str::from_utf8(&self.name().components().last().unwrap().value)
            .unwrap()
            .to_owned();
        let of = &self.world.0[&self.kept.person];
        let label = *of.devices.keys().find(|l| **l == label).unwrap();
        let person = of.recovered(label, lost, halfway).await;
        let world = self.world.with(person.clone());
        let fresh = async || {
            let k = Arc::new(Keyring::new());
            person.put_in(&k).await;
            for p in knows {
                world.p(p).put_in(&k).await;
            }
            k
        };
        let (key, wire) = person.devices[label].clone();
        let kept = Kept {
            key,
            keyring: fresh().await,
            forwarder: fresh().await,
            peers: match remembers {
                true => Arc::clone(&self.kept.peers),
                false => Arc::default(),
            },
            ..self.kept.clone()
        };
        kept.certs.insert(cert(&wire));
        let setup = Setup {
            at: Some(self.addr),
            ..Setup::default()
        };
        let (run, policies) = (self.run + 1, self.policy.policies());
        self.stop().await;
        let dev = Dev::open(world, kept, run, setup).await;
        for p in policies {
            dev.notices.join(&p).await.unwrap();
        }
        dev.serves_its_context().await;
        dev
    }

    pub async fn serves_its_context(&self) {
        let person = &self.world.0[&self.kept.person];
        let versions: BTreeMap<Name, Bytes> = (person.versions())
            .map(|w| {
                let data = ndn_packet::Data::decode(w.clone()).unwrap();
                ((*data.name).clone(), w.clone())
            })
            .collect();
        let of = person.ns.clone().append_component(keyword("trust-context"));
        self.answer(of, move |i| versions.get(&*i.name).cloned())
            .await;
        // It made the newest version itself.
        let (policy, access) = (self.policy.fetching(), self.policy.fetching());
        let newest = person.versions().count() as u64;
        self.policy.refreshed(&person.ns, &policy, newest);
        self.access.refreshed(&person.ns, &access, newest);
    }

    /// The second version of its person's recovery, which was halfway, is there: it was started
    /// again since.
    pub async fn finishes_its_recovery(mut self) -> Dev {
        let person = self.world.0[&self.kept.person].finished();
        let last = ndn_packet::Data::decode(person.context.clone()).unwrap();
        for keyring in [&self.kept.keyring, &self.kept.forwarder] {
            let held = keyring.held(&person.ns).unwrap();
            let (now, _) = ndn_cert::open_context_update(&held, &last).await.unwrap();
            keyring.adopt_update_from(&held, Arc::new(now)).unwrap();
        }
        self.world = self.world.with(person);
        let setup = Setup {
            at: Some(self.addr),
            ..Setup::default()
        };
        let dev = self.restart(setup).await;
        dev.serves_its_context().await;
        dev
    }

    /// Fetch both versions by which `person` recovered until they come, as a host does over whatever
    /// way there is, and take each in by the rule for a newer one.
    pub async fn hears_of(&self, person: &str) {
        self.hears_up_to(person, 3).await;
    }

    /// As a host's refresh does: it walks to the newest version, and takes them in after.
    pub async fn hears_of_all(&self, person: &str) {
        let news = self.news_of(person, 2..=3).await;
        for news in news {
            self.takes(person, &news).await;
        }
        self.policy.refresh().await.unwrap();
    }

    async fn news_of(
        &self,
        person: &str,
        versions: std::ops::RangeInclusive<u64>,
    ) -> Vec<ndn_packet::Data> {
        let mut all = Vec::new();
        let held = ndn_packet::Data::decode(self.world.p(person).context.clone()).unwrap();
        let c = held.name.components();
        let of = Name::from_components(c[..c.len() - 1].iter().cloned());
        for v in versions {
            let mut news = None;
            until("the news come", LONG, async || {
                let mut asks = self.engine.app_consumer(self.cancel.child_token());
                let name = of.clone().append_version(v);
                let i = InterestBuilder::new(name).lifetime(Duration::from_secs(1));
                news = asks.fetch_with(i).await.ok();
                news.is_some()
            })
            .await;
            all.extend(news);
        }
        all
    }

    async fn takes(&self, person: &str, news: &ndn_packet::Data) {
        for keyring in [&self.kept.keyring, &self.kept.forwarder] {
            let held = keyring.held(&n(person)).unwrap();
            let (now, _) = ndn_cert::open_context_update(&held, news).await.unwrap();
            keyring.adopt_update_from(&held, Arc::new(now)).unwrap();
        }
    }

    pub async fn hears_up_to(&self, person: &str, last: u64) {
        for v in 2..=last {
            for news in self.news_of(person, v..=v).await {
                self.takes(person, &news).await;
            }
        }
        self.policy.refresh().await.unwrap();
    }

    /// Stopped, for somebody else to be at its address.
    pub async fn leaves_its_address(self) -> Stopped {
        let stopped = Stopped {
            world: self.world.clone(),
            kept: self.kept.clone(),
            run: self.run + 1,
            at: self.addr,
        };
        self.stop().await;
        stopped
    }

    /// Gone, and its address free.
    pub async fn stop(self) {
        self.links.shutdown().await.unwrap();
        self.joins.close().await.unwrap();
        self.notices.close().await.unwrap();
        let objects = Arc::downgrade(&self.objects);
        drop(self);
        until("it is down", LONG, async || objects.strong_count() == 0).await;
    }

    /// How many Interests came to the device over its links.
    pub fn interests_over_links(&self) -> u64 {
        let faces: Vec<FaceId> = (self.links.report().links.iter())
            .flat_map(|l| l.paths.iter().map(|p| p.face))
            .collect();
        let states = self.engine.face_states();
        let of = faces.iter().filter_map(|f| states.get(f));
        of.map(|s| s.counters.in_interests.load(Ordering::Relaxed))
            .sum()
    }

    /// The device's live channels: once for each device.
    pub async fn channels(&self) -> Arc<Channels> {
        let core = LocalCore::new(
            Arc::clone(&self.policy),
            Arc::clone(&self.access),
            Arc::clone(&self.objects),
            Arc::clone(&self.notices),
            Arc::clone(&self.validator),
            self.kept.key.name.clone(),
        );
        let face = self.engine.app_face(self.cancel.child_token()).connection;
        let signer = Arc::clone(&self.signer);
        let channels = Channels::open(core, signer, face, self.name(), clock).await;
        channels.unwrap()
    }

    /// The device's programs and forwarder hold `person` already.
    pub async fn knows(&self, person: &str) {
        for keyring in [&self.kept.keyring, &self.kept.forwarder] {
            self.world.p(person).put_in(keyring).await;
        }
    }

    /// It has `p`, which another device of its person joined, by the index.
    pub async fn has_by_index(&self, p: &PolicyId) {
        for keyring in [&self.kept.keyring, &self.kept.forwarder] {
            self.world.0[&p.owner].put_in(keyring).await;
        }
        ndn_namespace::sync_group::carry(&self.engine, &p.owner);
        self.notices.join(p).await.unwrap();
        self.joins.index_says([p.clone()].into());
    }

    /// Dial `other` where it says it is.
    pub async fn dial_known(&self, other: &Dev) -> Result<(), NotDialled> {
        let within = Duration::from_secs(5);
        let (name, at) = (other.name(), vec![other.addr]);
        self.links.dial_known(&name, other.key, at, within).await
    }

    /// Whether the device would link with the one of `key` again by itself.
    pub fn remembers(&self, key: KeyFingerprint) -> bool {
        self.kept.peers.0.lock().contains_key(&key.0)
    }

    /// It remembers the device of `key`, and once started again not where that is.
    pub fn has_no_address_of(&self, key: KeyFingerprint) {
        let mut peers = self.kept.peers.0.lock();
        let record = peers.get_mut(&key.0).unwrap();
        record.addresses.clear();
        record.port = None;
    }

    /// Where it would dial the device of `key`.
    pub fn addresses_of(&self, key: KeyFingerprint) -> Vec<SocketAddr> {
        let peers = self.kept.peers.0.lock();
        peers
            .get(&key.0)
            .map(|r| r.addresses.clone())
            .unwrap_or_default()
    }

    /// Answer what lies in the store under `prefix`.
    pub async fn serve(&self, prefix: Name) {
        let store = self.objects.store().clone();
        self.answer(prefix, move |i| store.fetch(&i.name).ok().flatten())
            .await;
    }

    pub async fn answer(
        &self,
        prefix: Name,
        give: impl Fn(&ndn_packet::Interest) -> Option<Bytes> + Send + Sync + 'static,
    ) {
        let guard = self.node.serve(prefix, move |i, reply| {
            let wire = give(&i);
            async move {
                let _ = match wire {
                    Some(w) => reply.respond_bytes(w).await,
                    None => reply.nack(ndn_packet::NackReason::NoRoute).await,
                };
            }
        });
        let guard = guard.await.unwrap();
        self.serving.lock().push(guard);
    }

    /// What every device answers: the values, policies, lists and keys of its person that it
    /// holds, its notices, and copies of what it holds of others.
    async fn serve_own(&self) {
        let of = |word: &str| self.kept.person.clone().append_component(keyword(word));
        for word in ["obj", "pol", "acl", "key", "enc"] {
            self.serve(of(word)).await;
        }
        for word in ["ntc", "held"] {
            let notices = Arc::downgrade(&self.notices);
            let prefix = self.name().append_component(keyword(word));
            self.answer(prefix, move |i| notices.upgrade()?.answer(i))
                .await;
        }
    }

    /// Give up everything served so far.
    pub fn serve_nothing(&self) {
        self.serving.lock().clear();
    }

    async fn claim(&self, pid: &Name) -> Claim {
        let ledger = self.objects.ledger();
        let key = key_digest(&self.kept.key.signer().public_key_bytes());
        ledger.claim(key, pid, [self.run; 16]).await.unwrap()
    }

    /// A collection of this person's; with a list naming nobody unless `plain`.
    pub async fn collection(&self, id: &str, plain: bool) -> PolicyId {
        // Nothing is kept unsealed under a name that says it's for few.
        let word = if plain { id.as_bytes() } else { SHARED };
        let oid = Oid {
            root: ObjectRoot::derived(&self.kept.person, id.as_bytes()),
            readable: vec![NameComponent::generic(Bytes::copy_from_slice(word))],
        };
        let claim = self.claim(&oid.pid()).await;
        let body = PolicyBody {
            scope: vec![Name::root()],
            ..PolicyBody::default()
        };
        let p = self.policy.create(&claim, oid, body).await.unwrap();
        self.notices.join(&p).await.unwrap();
        if !plain {
            self.access.create_list(&p, Vec::new()).await.unwrap();
        }
        p
    }

    pub async fn code(&self, p: &PolicyId, role: Role) -> Code {
        let offer = Offer {
            role,
            ..Offer::default()
        };
        self.joins.invite(p, offer).await.unwrap()
    }

    pub async fn join(&self, code: &Code) {
        let r = self.joins.join(&code.text).await;
        if let Err(e) = r {
            panic!("{}: {e}\n{:#?}", self.name(), self.links.report());
        }
    }

    pub async fn admit(&self, p: &PolicyId, person: &str) {
        let a = Admission {
            person: n(person),
            write: true,
            readmit: Vec::new(),
        };
        let who = self.world.p(person);
        who.put_in(&self.kept.keyring).await;
        self.objects.store().insert(who.enc.2.clone()).unwrap();
        self.access.admit(p, &a).await.unwrap();
    }

    pub async fn let_go(&self, p: &PolicyId, person: &str) {
        // What they wrote stays.
        let upto = (self.policy.positions(p, &n(person)).into_iter()).collect::<Vec<_>>();
        let none = StreamKey {
            key_digest: [1; 32],
            pid: p.pid.clone(),
            lane: 0,
        };
        let bound = ndn_policy::CutBound {
            held_before_ms: None,
            upto: upto.into_iter().chain([(none, 0)]).collect(),
        };
        self.access.let_go(p, &n(person), bound, &[]).await.unwrap();
    }

    /// Write `text` in `p`, sealed if `p` is, as soon as it can be.
    pub async fn write(&self, p: &PolicyId, text: &str) -> VersionName {
        let began = Instant::now();
        loop {
            match self.try_write(p, text).await {
                Ok(v) => return v,
                Err(e) if began.elapsed() < LONG => {
                    tracing::debug!(why = %e, "not written yet");
                    sleep(Duration::from_millis(100)).await;
                }
                Err(e) => panic!("{} can't write {text}: {e}", self.name()),
            }
        }
    }

    /// A head of `p` that lists this person as a writer. While a version between two is on its
    /// way, an older one that doesn't is a head too.
    async fn writes_under(&self, p: &PolicyId) -> Result<VersionName, Refused> {
        let me = &self.kept.person;
        for h in self.policy.policy_heads(p).await? {
            if *me == p.owner || self.policy.body(&h).await?.writers.contains(me) {
                return Ok(h);
            }
        }
        Err(later("no version here lets this person write"))
    }

    async fn try_write(&self, p: &PolicyId, text: &str) -> Result<VersionName, Refused> {
        let head = self.writes_under(p).await?;
        let claim = self.claim(&p.pid).await;
        let sealed = self.policy.acl_of(&head).is_some();
        let root = match sealed {
            true => self.objects.reserve_sealed_root()?,
            false => ObjectRoot::derived(&self.kept.person, text.as_bytes()),
        };
        let value = match sealed {
            false => Value::Plain(Bytes::copy_from_slice(text.as_bytes())),
            true => match self.access.seal(&head, root, text.as_bytes()).await? {
                Sealed::Value(v) => v,
                Sealed::Unproven { want } => {
                    self.notices.want(p, &want);
                    return Err(later(format!("wants {want:?}")));
                }
            },
        };
        let draft = Draft {
            oid: Some(Oid {
                root,
                readable: Vec::new(),
            }),
            kind: KIND_DATA_MIN,
            parents: Vec::new(),
            policy: Some(head),
            claim,
            value,
            path: None,
        };
        self.objects.put(draft).await
    }

    /// Whether `v` is here and counts.
    pub async fn has(&self, v: &VersionName) -> bool {
        matches!(self.policy.judge(v).await, Verdict::Valid)
    }

    /// Until `v` is here and counts, `within` at most.
    pub async fn gets(&self, v: &VersionName, within: Duration) -> Duration {
        let what = format!("{} gets {}", self.name(), v.name());
        until(&what, within, async || self.has(v).await).await
    }

    /// A link up to the device of `key`.
    pub fn linked(&self, key: KeyFingerprint) -> bool {
        self.face(key).is_some()
    }

    pub fn face(&self, key: KeyFingerprint) -> Option<FaceId> {
        let report = self.links.report();
        let link = report.links.iter().find(|l| l.key == Some(key))?;
        link.paths.first().map(|p| p.face)
    }

    /// Link to `other`, known by its key.
    pub async fn dial(&self, other: &Dev) {
        let within = Duration::from_secs(10);
        let (name, at) = (Some(other.name()), vec![other.addr]);
        let r = self
            .links
            .dial_by_key(other.key, name, at, within, Vec::new());
        r.await.unwrap();
        until("linked", LONG, async || other.linked(self.key)).await;
    }

    /// Try to link to `other`; what stands in the way is the caller's to wait out.
    pub async fn dial_quietly(&self, other: &Dev) {
        let within = Duration::from_secs(2);
        let (name, at) = (Some(other.name()), vec![other.addr]);
        let r = self
            .links
            .dial_by_key(other.key, name, at, within, Vec::new());
        if let Err(why) = r.await {
            tracing::debug!(?why, "not linked");
        }
        sleep(Duration::from_millis(200)).await;
    }

    /// What comes back over the link to `key` for `name`: a Data, or why none.
    pub async fn ask(&self, key: KeyFingerprint, name: &Name) -> Result<Bytes, String> {
        let i = InterestBuilder::new(name.clone()).lifetime(Duration::from_secs(2));
        self.ask_with(key, i).await
    }

    pub async fn ask_with(&self, key: KeyFingerprint, i: InterestBuilder) -> Result<Bytes, String> {
        let face = self.face(key).ok_or("no link")?;
        let mut consumer = self.engine.app_consumer(self.cancel.child_token());
        let got = consumer.fetch_with_on(face, i).await;
        got.map(|d| d.raw().clone()).map_err(|e| format!("{e:?}"))
    }
}

pub fn keyword(word: &str) -> NameComponent {
    NameComponent::keyword(Bytes::copy_from_slice(word.as_bytes()))
}

/// Wait until `done`; how long it took.
#[track_caller]
pub fn until<'a, F>(
    what: &'a str,
    within: Duration,
    mut done: F,
) -> impl Future<Output = Duration> + 'a
where
    F: AsyncFnMut() -> bool + 'a,
{
    let at = std::panic::Location::caller();
    async move {
        let began = Instant::now();
        while !done().await {
            assert!(
                began.elapsed() < within,
                "{at}: not within {within:?}: {what}"
            );
            sleep(Duration::from_millis(20)).await;
        }
        began.elapsed()
    }
}
