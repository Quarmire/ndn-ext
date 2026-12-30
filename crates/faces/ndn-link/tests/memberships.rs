//! A device takes part in several namespaces with one link key: its hello
//! carries its link key's chain (namespace A) and a membership of C (its C
//! key's chain, bound to the connection). Over loopback: a relay serving
//! only C admits it by its C membership; a relay of A alone still admits it
//! by its link key's certificate; a membership whose binding is not the
//! certificate key's, or was made for another connection, is refused; a
//! hello without memberships (an older device) links, and an older
//! listener that skips memberships admits a newer device by its link key.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use bytes::Bytes;
use parking_lot::Mutex;

use ndn_engine::{EngineBuilder, EngineConfig, ForwarderEngine, ShutdownHandle};
use ndn_face_local::{InProcFace, InProcHandle};
use ndn_face_quic::{
    Admission, CloseReason, KeyFingerprint, LinkEndpoint, LinkError, LinkHello, LinkKey,
    LinkKeySource, LinkTransportConfig, MEMBERSHIP, Membership, PeerKey,
};
use ndn_link::policy::{BACKOFF_REFUSED, VIA_RELAY_COST};
use ndn_link::{
    ConfiguredEndpoints, EngineFaces, FaceSink, Grant, GrantRole, HoldLimits, JoinedRoutes,
    LinkSetup, LinkTrust, Links, OwnMembership, PeerId, PeerSpec, RelayService, RelaySource,
    RelayUse, Route,
};
use ndn_packet::encode::InterestBuilder;
use ndn_packet::{Data, Name};
use ndn_security::{
    Certificate, Ed25519Signer, Keyring, SecurityProfile, SignedTrustContext, Signer,
    encode_cert_data,
};
use ndn_transport::{Face, FaceId, FaceKind};
use tokio_util::sync::CancellationToken;

const T: Duration = Duration::from_secs(5);

fn n(s: &str) -> Name {
    s.parse().unwrap()
}

fn now_ns() -> u64 {
    let since = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap();
    u64::try_from(since.as_nanos()).unwrap()
}

/// A certificate Data of `key` (a key name) for `public_key`, issued by
/// `issuer`, valid from an hour ago for a day.
async fn certificate(
    key: &Name,
    public_key: [u8; 32],
    issuer: &Ed25519Signer,
    issuer_id: &str,
) -> Bytes {
    certificate_until(key, public_key, issuer, issuer_id, now_ns() + 24 * HOUR).await
}

const HOUR: u64 = 3_600_000_000_000;

/// The same, valid from an hour ago until `not_after` (ns since the epoch).
async fn certificate_until(
    key: &Name,
    public_key: [u8; 32],
    issuer: &Ed25519Signer,
    issuer_id: &str,
    not_after: u64,
) -> Bytes {
    let name = ndn_security::cert_name::new_cert_name(key, issuer_id);
    encode_cert_data(&name, &public_key, issuer, now_ns() - HOUR, not_after)
        .await
        .unwrap()
}

/// A namespace as `ndn-cert` makes one: a root key with its self-signed
/// certificate, and the CA (`<ns>/CA`) the root certified.
struct Namespace {
    name: Name,
    root: Bytes,
    ca: Ed25519Signer,
    ca_cert: Bytes,
}

/// One device key in a namespace: its signer, and its chain as the device
/// keeps it (its certificate, then its CA's).
struct DeviceKey {
    signer: Arc<Ed25519Signer>,
    chain: Vec<Bytes>,
}

impl DeviceKey {
    fn link_key(&self) -> LinkKey {
        LinkKey::from_signer(Arc::clone(&self.signer) as Arc<dyn Signer>).unwrap()
    }

    fn membership(&self, namespace: &Namespace) -> OwnMembership {
        OwnMembership {
            namespace: namespace.name.clone(),
            chain: self.chain.clone(),
            signer: Arc::clone(&self.signer) as Arc<dyn Signer>,
        }
    }

    /// Its chain as a hello carries it: ending in the namespace's root.
    fn hello_chain(&self, namespace: &Namespace) -> Vec<Bytes> {
        let mut chain = self.chain.clone();
        chain.push(namespace.root.clone());
        chain
    }
}

async fn namespace(name: &str, seed: u8) -> Namespace {
    let name = n(name);
    let root = Ed25519Signer::from_seed(&[seed; 32], name.clone().append("KEY").append("root"));
    let root_cert = certificate(root.key_name(), root.public_key_bytes(), &root, "self").await;
    let ca = Ed25519Signer::from_seed(
        &[seed + 1; 32],
        name.clone().append("CA").append("KEY").append("ca"),
    );
    let ca_cert = certificate(ca.key_name(), ca.public_key_bytes(), &root, "NA").await;
    Namespace {
        name,
        root: root_cert,
        ca,
        ca_cert,
    }
}

impl Namespace {
    /// Its trust context, as a device holding it has it.
    fn context(&self) -> Arc<SignedTrustContext> {
        self.context_revoking(1, None)
    }

    /// Its trust context at `version`, revoking `revoked` when given.
    fn context_revoking(&self, version: u64, revoked: Option<&str>) -> Arc<SignedTrustContext> {
        self.context_with(version, revoked, true)
    }

    /// Its trust context at `version`, revoking `revoked` when given, naming
    /// its CA endpoint `<ns>/CA` when `ca`.
    fn context_with(
        &self,
        version: u64,
        revoked: Option<&str>,
        ca: bool,
    ) -> Arc<SignedTrustContext> {
        let schema = ndn_cert::namespace_schema(&self.name).unwrap();
        let mut ctx = SignedTrustContext::hierarchical(self.name.clone())
            .with_schema_blobs(schema.blobs())
            .unwrap()
            .schema_authoritative()
            .with_version(version);
        if ca {
            ctx = ctx.with_ca_endpoint(self.name.clone().append("CA"));
        }
        if let Some(name) = revoked {
            ctx = ctx.with_revocation(n(name));
        }
        let root = Certificate::decode(&Data::decode(self.root.clone()).unwrap()).unwrap();
        assert!(ctx.add_anchor(root));
        Arc::new(ctx)
    }

    /// The key of device `/<ns>/<role>/<device>`, certified by its CA.
    async fn device(&self, role: &str, device: &str, seed: u8) -> DeviceKey {
        let name = self
            .name
            .clone()
            .append(role)
            .append(device)
            .append("KEY")
            .append("k");
        let signer = Ed25519Signer::from_seed(&[seed; 32], name);
        let cert = certificate(
            signer.key_name(),
            signer.public_key_bytes(),
            &self.ca,
            "NDNCERT",
        )
        .await;
        DeviceKey {
            signer: Arc::new(signer),
            chain: vec![cert, self.ca_cert.clone()],
        }
    }
}

/// A device's trust data: the namespaces it holds, its link key's chain,
/// and its memberships of others.
struct Trust {
    keyring: Arc<Keyring>,
    chain: Vec<Bytes>,
    memberships: Vec<OwnMembership>,
    /// The CA keys it holds ([`LinkTrust::own_ca_keys`]).
    ca: Vec<OwnMembership>,
    /// The certificates it knows ([`LinkTrust::known_certificate_of_key`]).
    known: Vec<Certificate>,
}

impl Trust {
    fn new(held: &[&Namespace], chain: Vec<Bytes>, memberships: Vec<OwnMembership>) -> Self {
        let keyring = Keyring::new();
        for ns in held {
            keyring.adopt(ns.context()).unwrap();
        }
        Self {
            keyring: Arc::new(keyring),
            chain,
            memberships,
            ca: Vec::new(),
            known: Vec::new(),
        }
    }

    /// The same, knowing the certificate of `device`.
    fn knowing(mut self, device: &DeviceKey) -> Self {
        let leaf = Data::decode(device.chain[0].clone()).unwrap();
        self.known.push(Certificate::decode(&leaf).unwrap());
        self
    }

    /// The same, holding the CA key `signer` of `namespace`, certified by
    /// `cert`: it runs that namespace's CA.
    fn running_ca(mut self, namespace: &Namespace, signer: Ed25519Signer, cert: Bytes) -> Self {
        self.ca.push(OwnMembership {
            namespace: namespace.name.clone(),
            chain: vec![cert],
            signer: Arc::new(signer),
        });
        self
    }
}

impl LinkTrust for Trust {
    fn keyring(&self) -> &Arc<Keyring> {
        &self.keyring
    }
    fn own_chain(&self) -> Vec<Bytes> {
        self.chain.clone()
    }
    fn own_memberships(&self) -> Vec<OwnMembership> {
        self.memberships.clone()
    }
    fn own_ca_keys(&self) -> Vec<OwnMembership> {
        self.ca.clone()
    }
    fn known_certificate(&self, _: &Name) -> Option<Certificate> {
        None
    }
    fn known_certificate_of_key(&self, key: &KeyFingerprint) -> Option<Certificate> {
        let of_key = |c: &&Certificate| KeyFingerprint::of_ndn_key(&c.public_key) == *key;
        self.known.iter().find(of_key).cloned()
    }
    fn known_certificates_of_key(&self, key: &KeyFingerprint) -> Vec<Certificate> {
        let of_key = |c: &&Certificate| KeyFingerprint::of_ndn_key(&c.public_key) == *key;
        self.known.iter().filter(of_key).cloned().collect()
    }
}

/// The link faces and routes a device's forwarder gets: a face's routes go
/// with it, as a forwarder drops them when the face is removed.
#[derive(Default)]
struct Recorder {
    next: AtomicU64,
    /// Run when the next link asks for its face: admitted, and not yet in the link table.
    before_table: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    /// The link faces given so far, those gone since too.
    given: AtomicU64,
    live: Mutex<Vec<FaceId>>,
    /// The faces the links asked the forwarder to take its side routes from.
    side_removed: Mutex<Vec<FaceId>>,
    routes: Mutex<Vec<(FaceId, Route)>>,
    /// What is routed to a face that is no link's: the one where Interests wait for a device asleep.
    waited_for: Mutex<Vec<Name>>,
    /// Woken on every change of the faces or routes.
    changed: tokio::sync::Notify,
}

impl Recorder {
    fn routed(&self) -> Vec<Name> {
        self.routes
            .lock()
            .iter()
            .map(|(_, r)| r.prefix.clone())
            .collect()
    }

    fn sorted_routes(&self) -> Vec<Name> {
        let mut routed = self.routed();
        routed.sort();
        routed
    }

    /// The nexthops (face, cost) of the longest routed prefix of `name`, as
    /// a forwarder's longest-prefix match picks them.
    fn lpm(&self, name: &Name) -> Vec<(FaceId, u32)> {
        let routes = self.routes.lock();
        let longest = routes
            .iter()
            .filter(|(_, r)| name.has_prefix(&r.prefix))
            .map(|(_, r)| r.prefix.len())
            .max();
        routes
            .iter()
            .filter(|(_, r)| Some(r.prefix.len()) == longest && name.has_prefix(&r.prefix))
            .map(|(f, r)| (*f, r.cost))
            .collect()
    }

    /// Wait until `done` holds, woken by each change rather than polling.
    async fn settles(&self, what: &str, done: impl Fn(&Self) -> bool) {
        let wait = async {
            loop {
                let change = self.changed.notified();
                tokio::pin!(change);
                change.as_mut().enable();
                if done(self) {
                    return;
                }
                change.await;
            }
        };
        tokio::time::timeout(T, wait)
            .await
            .unwrap_or_else(|_| panic!("{what}: not within {} s", T.as_secs()));
    }
}

impl FaceSink for Recorder {
    fn alloc_face_id(&self) -> FaceId {
        let change = self.before_table.lock().take();
        if let Some(change) = change {
            change();
        }
        FaceId(self.next.fetch_add(1, Ordering::SeqCst) + 1)
    }
    fn add_face(&self, face: Face, _: CancellationToken) {
        if face.kind() == FaceKind::Quic {
            self.given.fetch_add(1, Ordering::SeqCst);
            self.live.lock().push(face.id());
        }
        self.changed.notify_waiters();
    }
    fn remove_face(&self, face: FaceId) {
        self.live.lock().retain(|f| *f != face);
        self.routes.lock().retain(|(f, _)| *f != face);
        self.changed.notify_waiters();
    }
    fn add_routes(&self, face: FaceId, routes: &[Route]) {
        if self.live.lock().contains(&face) {
            self.routes
                .lock()
                .extend(routes.iter().map(|r| (face, r.clone())));
        } else {
            let prefixes = routes.iter().map(|r| r.prefix.clone());
            self.waited_for.lock().extend(prefixes);
        }
        self.changed.notify_waiters();
    }
    fn remove_routes(&self, face: FaceId, prefixes: &[Name]) {
        self.routes
            .lock()
            .retain(|(f, r)| *f != face || !prefixes.contains(&r.prefix));
        if !self.live.lock().contains(&face) {
            self.waited_for.lock().retain(|p| !prefixes.contains(p));
        }
        self.changed.notify_waiters();
    }
    fn routes_to(&self, face: FaceId) -> bool {
        self.routes.lock().iter().any(|(f, _)| *f == face)
    }
    fn side_remove_face(&self, face: FaceId) {
        self.side_removed.lock().push(face);
        self.changed.notify_waiters();
    }
    fn transit(&self, _: &Name, _: bool) {}
}

/// Start a device with link key `key`, trust `trust` and peers `peers`;
/// listening when `listen`. Returns its links, its forwarder, and the
/// address it listens at.
fn start(
    key: LinkKey,
    trust: Trust,
    peers: Vec<PeerSpec>,
    listen: bool,
    cancel: &CancellationToken,
) -> (Arc<Links>, Arc<Recorder>, Option<String>) {
    let faces = Arc::new(Recorder::default());
    let on = Arc::clone(&faces) as Arc<dyn FaceSink>;
    let (links, addr) = start_on(key, trust, peers, listen, cancel, on);
    (links, faces, addr)
}

/// [`start`], on the forwarder `faces`.
fn start_on(
    key: LinkKey,
    trust: Trust,
    peers: Vec<PeerSpec>,
    listen: bool,
    cancel: &CancellationToken,
    faces: Arc<dyn FaceSink>,
) -> (Arc<Links>, Option<String>) {
    let transport = LinkTransportConfig::default();
    let key: Arc<dyn LinkKeySource> = Arc::new(key);
    let socket = listen.then(|| {
        Arc::new(
            LinkEndpoint::bind(
                "127.0.0.1:0".parse().unwrap(),
                Arc::clone(&key),
                &transport,
                true,
            )
            .unwrap(),
        )
    });
    let addr = socket.as_ref().map(|s| s.local_addr().unwrap().to_string());
    let links = Links::start(
        LinkSetup {
            peers,
            key,
            trust: Arc::new(trust),
            faces,
            paths: Arc::new(ConfiguredEndpoints),
            candidates: Vec::new(),
            socket,
            transport,
            relays: Default::default(),
            service: RelayService {
                hold: Some(HoldLimits::default()),
                ..RelayService::default()
            },
            direct: Default::default(),
            reliability: Default::default(),
        },
        cancel.child_token(),
        &tokio_util::task::TaskTracker::new(),
    );
    (links, addr)
}

/// A forwarder, and an application's face on it.
async fn forwarder() -> (ForwarderEngine, InProcHandle, ShutdownHandle) {
    let builder = EngineBuilder::new(EngineConfig::default());
    let (face, app) = InProcFace::new(builder.alloc_face_id(), 64);
    let (engine, shutdown) = builder
        .security_profile(SecurityProfile::Disabled)
        .face(face)
        .build()
        .await
        .unwrap();
    (engine, app, shutdown)
}

fn relay_peer(device: &str, endpoint: Option<String>) -> PeerSpec {
    PeerSpec {
        label: device.into(),
        device: Some(n(device)),
        endpoints: endpoint.into_iter().collect(),
        persistent: false,
        ..PeerSpec::default()
    }
}

async fn until(what: &str, mut done: impl FnMut() -> bool) {
    let start = tokio::time::Instant::now();
    while start.elapsed() < T {
        if done() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("{what}: not within {} s", T.as_secs());
}

/// The device of these tests: its link key is `/a/member/phone`'s, and it
/// is a member of C as `/c/member/phone` with another key.
struct Phone {
    a: DeviceKey,
    c: DeviceKey,
}

async fn phone(a: &Namespace, c: &Namespace) -> Phone {
    Phone {
        a: a.device("member", "phone", 12).await,
        c: c.device("member", "phone", 32).await,
    }
}

/// A relay serving only C (it holds C alone, and is `/c/node/relay`)
/// admits the device holding A by its link key and C by a membership — by
/// that membership, and routes it as its C device only, with C's sync
/// group. The device knows the relay by its own C membership.
#[tokio::test]
async fn a_relay_serving_only_c_admits_an_a_and_c_device_by_its_c_membership() {
    let cancel = CancellationToken::new();
    let (a, c) = (namespace("/a", 10).await, namespace("/c", 30).await);
    let relay_key = c.device("node", "relay", 90).await;
    let (_relay, at_relay, addr) = start(
        relay_key.link_key(),
        Trust::new(&[&c], relay_key.chain.clone(), Vec::new()),
        Vec::new(),
        true,
        &cancel,
    );
    let phone = phone(&a, &c).await;
    let (_phone, at_phone, _) = start(
        phone.a.link_key(),
        Trust::new(
            &[&a, &c],
            phone.a.chain.clone(),
            vec![phone.c.membership(&c)],
        ),
        vec![relay_peer("/c/node/relay", addr)],
        false,
        &cancel,
    );
    until("both sides link", || {
        at_relay.live.lock().len() == 1 && at_phone.live.lock().len() == 1
    })
    .await;
    until("the relay routes the phone", || {
        !at_relay.routed().is_empty()
    })
    .await;
    assert_eq!(at_relay.routed(), [n("/c/member/phone"), n("/c/32=sync")]);
    // The relay is a node of C this device dials: C goes there, and C's
    // sync group.
    assert_eq!(at_phone.routed(), [n("/c"), n("/c/32=sync")]);
    cancel.cancel();
}

/// A relay of A alone admits the same device by its link key's certificate,
/// as before memberships: its C membership is of a namespace the relay
/// neither holds nor serves, and only A is routed (with A's sync group).
#[tokio::test]
async fn an_a_only_relay_admits_the_device_by_its_link_key_as_before() {
    let cancel = CancellationToken::new();
    let (a, c) = (namespace("/a", 10).await, namespace("/c", 30).await);
    let relay_key = a.device("node", "relay", 91).await;
    let (_relay, at_relay, addr) = start(
        relay_key.link_key(),
        Trust::new(&[&a], relay_key.chain.clone(), Vec::new()),
        Vec::new(),
        true,
        &cancel,
    );
    let phone = phone(&a, &c).await;
    let (_phone, at_phone, _) = start(
        phone.a.link_key(),
        Trust::new(
            &[&a, &c],
            phone.a.chain.clone(),
            vec![phone.c.membership(&c)],
        ),
        vec![relay_peer("/a/node/relay", addr)],
        false,
        &cancel,
    );
    until("both sides link", || {
        at_relay.live.lock().len() == 1 && at_phone.live.lock().len() == 1
    })
    .await;
    until("the relay routes the phone", || {
        !at_relay.routed().is_empty()
    })
    .await;
    assert_eq!(at_relay.routed(), [n("/a/member/phone"), n("/a/32=sync")]);
    cancel.cancel();
}

/// Dial `addr` with link key `key`, send `hello` (its memberships made by
/// `memberships` from this connection's binding value), and return how the
/// other side answered: its verdict, or the reason it closed with.
async fn dial_with(
    addr: &str,
    key: LinkKey,
    certificates: Vec<Bytes>,
    memberships: impl AsyncFnOnce(&[u8; 32]) -> Vec<Membership>,
) -> Result<(), LinkError> {
    let endpoint = LinkEndpoint::bind(
        "127.0.0.1:0".parse().unwrap(),
        Arc::new(key),
        &LinkTransportConfig::default(),
        false,
    )
    .unwrap();
    let mut hs = endpoint.connect(addr.parse().unwrap(), None).await?;
    let channel = hs.channel_binding()?;
    let hello = LinkHello {
        certificates,
        memberships: memberships(&channel).await,
        ..LinkHello::default()
    };
    hs.exchange_hello(&hello, T).await?;
    hs.admit(FaceId(1), T, Admission::default()).await.map(drop)
}

fn refused_with(result: Result<(), LinkError>, code: CloseReason) {
    match result {
        Err(LinkError::Refused { reason, text }) => assert_eq!(reason, Some(code), "{text}"),
        Err(e) => panic!("expected a refusal with {code:?}, got {e}"),
        Ok(()) => panic!("expected a refusal with {code:?}, the link was admitted"),
    }
}

/// A membership of C whose binding is signed by a key that is not the C
/// certificate's (the sender does not hold it) is refused, saying why,
/// and the relay installs nothing.
#[tokio::test]
async fn a_membership_bound_by_another_key_than_its_certificates_is_refused() {
    let cancel = CancellationToken::new();
    let (a, c) = (namespace("/a", 10).await, namespace("/c", 30).await);
    let relay_key = c.device("node", "relay", 90).await;
    let (_relay, at_relay, addr) = start(
        relay_key.link_key(),
        Trust::new(&[&c], relay_key.chain.clone(), Vec::new()),
        Vec::new(),
        true,
        &cancel,
    );
    let addr = addr.unwrap();
    let phone = phone(&a, &c).await;
    let link_key = phone.a.link_key();
    let fingerprint = link_key.fingerprint();
    let forger = Ed25519Signer::from_seed(&[77; 32], n("/c/member/phone/KEY/forged"));
    let c_chain = phone.c.hello_chain(&c);
    let result = dial_with(&addr, link_key, phone.a.hello_chain(&a), async |channel| {
        vec![
            Membership::sign(&forger, &fingerprint, channel, c_chain)
                .await
                .unwrap(),
        ]
    })
    .await;
    refused_with(result, CloseReason::MembershipNotBound);
    assert!(at_relay.live.lock().is_empty());
    cancel.cancel();
}

/// A membership bound by its own key, but for another connection (a
/// binding replayed onto this one), is refused.
#[tokio::test]
async fn a_membership_bound_to_another_connection_is_refused() {
    let cancel = CancellationToken::new();
    let (a, c) = (namespace("/a", 10).await, namespace("/c", 30).await);
    let relay_key = c.device("node", "relay", 90).await;
    let (_relay, at_relay, addr) = start(
        relay_key.link_key(),
        Trust::new(&[&c], relay_key.chain.clone(), Vec::new()),
        Vec::new(),
        true,
        &cancel,
    );
    let addr = addr.unwrap();
    let phone = phone(&a, &c).await;
    let fingerprint = phone.a.link_key().fingerprint();
    // The binding value of one connection…
    let first = LinkEndpoint::bind(
        "127.0.0.1:0".parse().unwrap(),
        Arc::new(phone.a.link_key()),
        &LinkTransportConfig::default(),
        false,
    )
    .unwrap();
    let other = first
        .connect(addr.parse().unwrap(), None)
        .await
        .unwrap()
        .channel_binding()
        .unwrap();
    // …shown on another.
    let c_chain = phone.c.hello_chain(&c);
    let signer = Arc::clone(&phone.c.signer);
    let result = dial_with(
        &addr,
        phone.a.link_key(),
        phone.a.hello_chain(&a),
        async |channel| {
            assert_ne!(*channel, other, "two connections share no binding value");
            vec![
                Membership::sign(signer.as_ref(), &fingerprint, &other, c_chain)
                    .await
                    .unwrap(),
            ]
        },
    )
    .await;
    refused_with(result, CloseReason::MembershipNotBound);
    assert!(at_relay.live.lock().is_empty());
    cancel.cancel();
}

/// A hello without memberships, as a device before them sends it, links
/// with a relay that knows them; and a listener before them, which skips
/// the Membership elements (an even TLV-TYPE above 31) and reads only the
/// link key's chain, links with a device that sends them.
#[tokio::test]
async fn hellos_without_memberships_and_listeners_without_them_still_link() {
    let cancel = CancellationToken::new();
    let c = namespace("/c", 30).await;
    // An older device of C: its link key is its C key, its hello carries
    // that key's chain only.
    let relay_key = c.device("node", "relay", 90).await;
    let (_relay, at_relay, addr) = start(
        relay_key.link_key(),
        Trust::new(&[&c], relay_key.chain.clone(), Vec::new()),
        Vec::new(),
        true,
        &cancel,
    );
    let old = c.device("member", "old", 40).await;
    dial_with(
        &addr.unwrap(),
        old.link_key(),
        old.hello_chain(&c),
        async |_| Vec::new(),
    )
    .await
    .unwrap();
    until("the relay links the older device", || {
        at_relay.live.lock().len() == 1
    })
    .await;

    // An older listener: it skips what it does not know.
    const { assert!(MEMBERSHIP > 31 && MEMBERSHIP.is_multiple_of(2)) };
    let a = namespace("/a", 10).await;
    let listener_key = c.device("node", "old-relay", 91).await;
    let listener = LinkEndpoint::bind(
        "127.0.0.1:0".parse().unwrap(),
        Arc::new(listener_key.link_key()),
        &LinkTransportConfig::default(),
        true,
    )
    .unwrap();
    let listen_at = listener.local_addr().unwrap().to_string();
    let phone = phone(&a, &c).await;
    let phone_a_key = PeerKey::from_spki(phone.a.link_key().spki()).unwrap();
    let older = async {
        let mut hs = listener.accept().await.unwrap().handshake().await.unwrap();
        let ours = LinkHello {
            certificates: listener_key.hello_chain(&c),
            ..LinkHello::default()
        };
        let theirs = hs.exchange_hello(&ours, T).await.unwrap();
        // Its link key's chain is A's; the C membership rides along.
        assert_eq!(hs.peer_key(), &phone_a_key);
        assert_eq!(theirs.memberships.len(), 1);
        hs.admit(FaceId(9), T, Admission::default()).await.unwrap()
    };
    let (_phone, at_phone, _) = start(
        phone.a.link_key(),
        Trust::new(
            &[&a, &c],
            phone.a.chain.clone(),
            vec![phone.c.membership(&c)],
        ),
        vec![relay_peer("/c/node/old-relay", Some(listen_at))],
        false,
        &cancel,
    );
    let _link = tokio::time::timeout(T, older)
        .await
        .expect("the older listener admits");
    until("the device links the older listener", || {
        at_phone.live.lock().len() == 1
    })
    .await;
    cancel.cancel();
}

/// A relay of A and C admits the device by both its A link key and its C
/// membership, and routes both its names and both namespaces' sync groups.
/// Revoking its C key while it is linked takes C from the link (its C
/// route and C's group go) and keeps the link up by A; revoking its A key
/// then leaves it no identity, and the link is closed with its routes.
#[tokio::test]
async fn revoking_one_membership_keeps_the_link_by_another_and_the_last_closes_it() {
    let cancel = CancellationToken::new();
    let (a, c) = (namespace("/a", 10).await, namespace("/c", 30).await);
    let relay_c = c.device("node", "relay", 90).await;
    let relay_a = a.device("node", "relay", 91).await;
    let trust = Trust::new(
        &[&a, &c],
        relay_c.chain.clone(),
        vec![relay_a.membership(&a)],
    );
    let keyring = Arc::clone(&trust.keyring);
    let (_relay, at_relay, addr) = start(relay_c.link_key(), trust, Vec::new(), true, &cancel);
    let phone = phone(&a, &c).await;
    let (_phone, at_phone, _) = start(
        phone.a.link_key(),
        Trust::new(
            &[&a, &c],
            phone.a.chain.clone(),
            vec![phone.c.membership(&c)],
        ),
        vec![relay_peer("/c/node/relay", addr)],
        false,
        &cancel,
    );
    at_relay
        .settles("the relay routes the phone in both namespaces", |r| {
            r.sorted_routes()
                == sorted(&[
                    "/a/member/phone",
                    "/a/32=sync",
                    "/c/member/phone",
                    "/c/32=sync",
                ])
        })
        .await;

    keyring
        .adopt_update(c.context_revoking(2, Some("/c/member/phone/KEY/k")))
        .unwrap();
    at_relay
        .settles("the C routes go", |r| {
            r.sorted_routes() == sorted(&["/a/member/phone", "/a/32=sync"])
        })
        .await;
    assert_eq!(
        at_relay.live.lock().len(),
        1,
        "the link stays, admitted by A"
    );

    keyring
        .adopt_update(a.context_revoking(2, Some("/a/member/phone/KEY/k")))
        .unwrap();
    at_relay
        .settles("the link closes with its routes", |r| {
            r.live.lock().is_empty() && r.routed().is_empty()
        })
        .await;
    at_phone
        .settles("the device's side closes", |r| r.live.lock().is_empty())
        .await;
    cancel.cancel();
}

/// A relay of A and C, and the device linked to it as a member of A and as `c_role` of C, by A first: the relay's
/// forwarder and its keyring, and A.
async fn linked_in_two(
    c_role: &str,
    cancel: &CancellationToken,
) -> (
    Arc<Links>,
    Arc<Links>,
    Arc<Recorder>,
    Arc<Keyring>,
    Namespace,
) {
    let (a, c) = (namespace("/a", 10).await, namespace("/c", 30).await);
    let relay_a = a.device("node", "relay", 91).await;
    let relay_c = c.device("node", "relay", 90).await;
    let trust = Trust::new(
        &[&a, &c],
        relay_a.chain.clone(),
        vec![relay_c.membership(&c)],
    );
    let keyring = Arc::clone(&trust.keyring);
    let (relay, at_relay, addr) = start(relay_a.link_key(), trust, Vec::new(), true, cancel);
    let in_a = a.device("member", "phone", 12).await;
    let in_c = c.device(c_role, "phone", 32).await;
    let (phone, _, _) = start(
        in_a.link_key(),
        Trust::new(&[&a, &c], in_a.chain.clone(), vec![in_c.membership(&c)]),
        vec![PeerSpec {
            persistent: true,
            hold: true,
            ..relay_peer("/a/node/relay", addr)
        }],
        false,
        cancel,
    );
    let in_c = format!("/c/{c_role}/phone");
    let routes = sorted(&["/a/member/phone", "/a/32=sync", &in_c, "/c/32=sync"]);
    at_relay
        .settles("routed in both", |r| r.sorted_routes() == routes)
        .await;
    (relay, phone, at_relay, keyring, a)
}

/// The identity that decided the link goes, and the one left takes a guest's limits: the link is made again, so that it
/// has them. It would have kept a member's.
#[tokio::test]
async fn a_link_that_loses_the_identity_its_limits_are_of_is_made_again() {
    let cancel = CancellationToken::new();
    let (_relay, _phone, at_relay, keyring, a) = linked_in_two("guest", &cancel).await;
    let member = at_relay.live.lock()[0];
    keyring
        .adopt_update(a.context_revoking(2, Some("/a/member/phone/KEY/k")))
        .unwrap();
    at_relay
        .settles("linked again, as C's guest alone", |r| {
            !r.live.lock().contains(&member)
                && r.sorted_routes() == sorted(&["/c/guest/phone", "/c/32=sync"])
        })
        .await;
    cancel.cancel();
}

/// The same with the one left under the same limits, none: the link stays, and is not cut for nothing.
#[tokio::test]
async fn a_link_that_loses_its_first_identity_and_no_limit_changes_stays() {
    let cancel = CancellationToken::new();
    let (_relay, _phone, at_relay, keyring, a) = linked_in_two("member", &cancel).await;
    let link = at_relay.live.lock().clone();
    keyring
        .adopt_update(a.context_revoking(2, Some("/a/member/phone/KEY/k")))
        .unwrap();
    at_relay
        .settles("A's routes go", |r| {
            r.sorted_routes() == sorted(&["/c/member/phone", "/c/32=sync"])
        })
        .await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(*at_relay.live.lock(), link, "the same link");
    cancel.cancel();
}

/// Asleep, a device that loses one of its two identities is held for by the other, as its link would have stayed; when
/// that goes too, it is held for no more.
#[tokio::test]
async fn a_sleeping_device_is_held_for_by_the_identity_it_has_left() {
    let cancel = CancellationToken::new();
    let (relay, phone, at_relay, keyring, a) = linked_in_two("member", &cancel).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    phone.set_online(false);
    let waited_for = |names: &[&str]| {
        let names = sorted(names);
        move |r: &Recorder| {
            // Not where the relay hears of punches, a face of its own.
            let mut waited = r.waited_for.lock().clone();
            waited.retain(|p| !p.to_string().contains("/node/relay/"));
            waited.sort();
            waited.dedup();
            waited == names
        }
    };
    let both = [
        "/a/member/phone",
        "/a/32=sync",
        "/c/member/phone",
        "/c/32=sync",
    ];
    at_relay.settles("it sleeps", waited_for(&both)).await;
    keyring
        .adopt_update(a.context_revoking(2, Some("/a/member/phone/KEY/k")))
        .unwrap();
    at_relay
        .settles("held for as C's alone", waited_for(&both[2..]))
        .await;
    let asleep = || {
        let links = relay.report().links;
        links
            .iter()
            .find(|l| l.asleep.is_some())
            .and_then(|l| l.device.clone())
    };
    assert_eq!(asleep(), Some(n("/c/member/phone")));
    let c = namespace("/c", 30).await;
    keyring
        .adopt_update(c.context_revoking(2, Some("/c/member/phone/KEY/k")))
        .unwrap();
    at_relay.settles("held for no more", waited_for(&[])).await;
    assert_eq!(asleep(), None);
    cancel.cancel();
}

/// A folder's inviter whose identity in the folder's namespace goes, and whose link stays by another: the routes of the
/// folder's other writers go at once, and not when a link comes up or the folders change next.
#[tokio::test]
async fn an_inviter_that_loses_its_namespace_and_stays_linked_loses_the_folders_routes() {
    let cancel = CancellationToken::new();
    let (relay, phone, at_relay, keyring, a) = linked_in_two("member", &cancel).await;
    relay.set_joined_routes(vec![JoinedRoutes {
        inviter: phone_key(&phone),
        owner: n("/a"),
        namespaces: vec![n("/w")],
        push: false,
    }]);
    at_relay
        .settles("the writer is routed", |r| r.routed().contains(&n("/w")))
        .await;
    keyring
        .adopt_update(a.context_revoking(2, Some("/a/member/phone/KEY/k")))
        .unwrap();
    at_relay
        .settles("no route of A or its folder is left", |r| {
            r.sorted_routes() == sorted(&["/c/member/phone", "/c/32=sync"])
        })
        .await;
    assert_eq!(at_relay.given.load(Ordering::SeqCst), 1, "the same link");
    cancel.cancel();
}

/// The link key of the device whose links are `links`, as its own report gives it.
fn phone_key(links: &Links) -> KeyFingerprint {
    links.report().key.expect("a link key")
}

/// The relay expects the phone's key and knows its certificate, revoked; the phone also shows that it is of `/b`, which
/// the relay does not hold and so does not count. What is left is the key: the phone is refused before the relay's
/// verdict, so it has no face for a moment, and waits as long as after any refusal, and not half a second.
#[tokio::test]
async fn a_revoked_key_with_a_foreign_membership_is_refused_before_the_verdict() {
    let cancel = CancellationToken::new();
    let (a, b) = (namespace("/a", 10).await, namespace("/b", 30).await);
    let relay_key = a.device("node", "relay", 91).await;
    let (in_a, in_b) = (
        a.device("member", "phone", 12).await,
        b.device("member", "phone", 32).await,
    );
    let trust = Trust::new(&[&a], relay_key.chain.clone(), Vec::new()).knowing(&in_a);
    trust
        .keyring
        .adopt_update(a.context_revoking(2, Some("/a/member/phone/KEY/k")))
        .unwrap();
    let expects = PeerSpec {
        key: Some(in_a.link_key().fingerprint()),
        ..PeerSpec::default()
    };
    let (_relay, at_relay, addr) = start(relay_key.link_key(), trust, vec![expects], true, &cancel);
    let (phone, at_phone, _) = start(
        in_a.link_key(),
        Trust::new(&[&a, &b], in_a.chain.clone(), vec![in_b.membership(&b)]),
        vec![PeerSpec {
            persistent: true,
            ..relay_peer("/a/node/relay", addr)
        }],
        false,
        &cancel,
    );
    let waits = || {
        let down = phone.report().links[0].down.clone()?;
        down.param("retry_secs")?.parse::<f64>().ok()
    };
    until("the phone is refused", || waits().is_some()).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(
        at_phone.given.load(Ordering::SeqCst),
        0,
        "a face for a moment"
    );
    assert_eq!(at_relay.given.load(Ordering::SeqCst), 0);
    assert!(
        waits().unwrap() >= BACKOFF_REFUSED.as_secs_f64(),
        "{:?}",
        phone.report().links[0].down
    );
    cancel.cancel();
}

/// What becomes of a phone whose key `/a` revokes and `/b` certifies anew, at a relay that holds both, serves its own
/// namespaces, knows the key's two certificates (`/b`'s first, which must not hide `/a`'s) and has the peer entry
/// `entry` for the key: the relay, its forwarder and its keyring, not yet revoking, once `before` did what it does.
async fn revoked_in_a_and_certified_in_b(
    entry: impl FnOnce(KeyFingerprint) -> PeerSpec,
    revoked: bool,
    before: impl FnOnce(&Links, KeyFingerprint),
    cancel: &CancellationToken,
) -> (
    Arc<Links>,
    Arc<Links>,
    Arc<Recorder>,
    Arc<Keyring>,
    Namespace,
) {
    let (a, b) = (namespace("/a", 10).await, namespace("/b", 30).await);
    let relay_key = a.device("node", "relay", 91).await;
    let (was, is) = (
        a.device("member", "phone", 12).await,
        b.device("member", "phone", 12).await,
    );
    let key = is.link_key().fingerprint();
    let trust = Trust::new(&[&a, &b], relay_key.chain.clone(), Vec::new())
        .knowing(&is)
        .knowing(&was);
    let keyring = Arc::clone(&trust.keyring);
    if revoked {
        keyring
            .adopt_update(a.context_revoking(2, Some("/a/member/phone/KEY/k")))
            .unwrap();
    }
    let (relay, at_relay, addr) =
        start(relay_key.link_key(), trust, vec![entry(key)], true, cancel);
    before(&relay, key);
    let (phone, _, _) = start(
        is.link_key(),
        Trust::new(&[&a, &b], is.chain.clone(), Vec::new()),
        vec![PeerSpec {
            persistent: true,
            // By its key: a device shows its certificate of `/b` to a device of `/b`, or to one it does not name.
            key: Some(relay_key.link_key().fingerprint()),
            device: None,
            ..relay_peer("/a/node/relay", addr)
        }],
        false,
        cancel,
    );
    (relay, phone, at_relay, keyring, a)
}

/// Whether the last dial of the device whose links are `links` was refused for good, so that it waits its long wait.
fn refused(links: &Links) -> bool {
    let down = links.report().links[0].down.clone();
    down.and_then(|d| d.param("retry_secs")?.parse::<f64>().ok())
        .is_some_and(|s| s >= BACKOFF_REFUSED.as_secs_f64())
}

/// The entry a host left for `key`, with a route of its own.
fn left_for(key: KeyFingerprint) -> PeerSpec {
    PeerSpec {
        key: Some(key),
        routes: Some(vec![n("/routed")]),
        ..PeerSpec::default()
    }
}

/// A peer entry left for a key that is revoked since admits nobody, though the key shows an identity in another
/// namespace: the serving policy decides, and it serves none of `/b`.
#[tokio::test]
async fn an_entry_left_for_a_revoked_key_admits_it_by_no_other_identity() {
    let cancel = CancellationToken::new();
    let (_relay, phone, at_relay, _, _) =
        revoked_in_a_and_certified_in_b(left_for, true, |_, _| {}, &cancel).await;
    until("the phone is refused", || refused(&phone)).await;
    assert_eq!(at_relay.given.load(Ordering::SeqCst), 0);
    cancel.cancel();
}

/// The same with a grant of the key: its link is the grant's, and not the entry's with its routes.
#[tokio::test]
async fn an_entry_left_for_a_revoked_key_does_not_widen_its_grant() {
    let cancel = CancellationToken::new();
    let grants = |relay: &Links, key| {
        relay.grant(Grant {
            key,
            namespaces: vec![n("/b")],
            folder: n("/a/32=data/notes"),
            role: GrantRole::Reader,
            until: None,
        });
    };
    let (relay, _phone, at_relay, _, _) =
        revoked_in_a_and_certified_in_b(left_for, true, grants, &cancel).await;
    until("linked", || at_relay.live.lock().len() == 1).await;
    let links = relay.report().links;
    assert!(
        links
            .iter()
            .any(|l| l.granted.is_some() && !l.paths.is_empty()),
        "{links:#?}"
    );
    assert!(!at_relay.routed().contains(&n("/routed")));
    cancel.cancel();
}

/// An entry that names the device the key proves to be is of that device, and stands.
#[tokio::test]
async fn an_entry_that_names_the_device_a_revoked_key_is_elsewhere_admits_it() {
    let cancel = CancellationToken::new();
    let named = |key| PeerSpec {
        device: Some(n("/b/member/phone")),
        ..left_for(key)
    };
    let (_relay, _phone, at_relay, _, _) =
        revoked_in_a_and_certified_in_b(named, true, |_, _| {}, &cancel).await;
    at_relay
        .settles("the entry's link", |r| r.routed().contains(&n("/routed")))
        .await;
    cancel.cancel();
}

/// Revoked while it is linked by such an entry, the key loses the link.
#[tokio::test]
async fn a_link_by_an_entry_for_its_key_closes_when_the_key_is_revoked() {
    let cancel = CancellationToken::new();
    let (_relay, phone, at_relay, keyring, a) =
        revoked_in_a_and_certified_in_b(left_for, false, |_, _| {}, &cancel).await;
    at_relay
        .settles("the entry's link", |r| r.routed().contains(&n("/routed")))
        .await;
    keyring
        .adopt_update(a.context_revoking(2, Some("/a/member/phone/KEY/k")))
        .unwrap();
    at_relay
        .settles("it closes", |r| r.live.lock().is_empty())
        .await;
    until("its next dial is refused", || refused(&phone)).await;
    assert_eq!(at_relay.given.load(Ordering::SeqCst), 1);
    cancel.cancel();
}

/// A device that shows no certificate gets an enrollment link; when the one the relay knows of its key is revoked, that
/// link closes too, as its next dial gets none.
#[tokio::test]
async fn an_enrollment_link_closes_when_the_known_certificate_of_its_key_is_revoked() {
    let cancel = CancellationToken::new();
    let a = namespace("/a", 10).await;
    let relay_key = a.device("node", "relay", 91).await;
    let phone = a.device("member", "phone", 12).await;
    let trust = Trust::new(&[&a], relay_key.chain.clone(), Vec::new()).knowing(&phone);
    let keyring = Arc::clone(&trust.keyring);
    let (_relay, at_relay, addr) = start(relay_key.link_key(), trust, Vec::new(), true, &cancel);
    let (_phone, _at_phone, _) = start(
        phone.link_key(),
        Trust::new(&[&a], Vec::new(), Vec::new()),
        vec![relay_peer("/a/node/relay", addr)],
        false,
        &cancel,
    );
    at_relay
        .settles("an enrollment link", |r| r.live.lock().len() == 1)
        .await;
    assert!(at_relay.routed().is_empty());
    keyring
        .adopt_update(a.context_revoking(2, Some("/a/member/phone/KEY/k")))
        .unwrap();
    at_relay
        .settles("it closes", |r| r.live.lock().is_empty())
        .await;
    cancel.cancel();
}

/// The same with C revoked once the link is admitted, before it is in the table: the closing found no link, and the link
/// would have kept C. It is made again, by A alone.
#[tokio::test]
async fn a_membership_revoked_while_its_link_comes_up_is_no_part_of_the_link() {
    let cancel = CancellationToken::new();
    let (a, c) = (namespace("/a", 10).await, namespace("/c", 30).await);
    let relay_c = c.device("node", "relay", 90).await;
    let relay_a = a.device("node", "relay", 91).await;
    let trust = Trust::new(
        &[&a, &c],
        relay_c.chain.clone(),
        vec![relay_a.membership(&a)],
    );
    let keyring = Arc::clone(&trust.keyring);
    let (_relay, at_relay, addr) = start(relay_c.link_key(), trust, Vec::new(), true, &cancel);
    let revoking = c.context_revoking(2, Some("/c/member/phone/KEY/k"));
    *at_relay.before_table.lock() = Some(Box::new(move || keyring.adopt_update(revoking).unwrap()));
    let phone = phone(&a, &c).await;
    let (_phone, _at_phone, _) = start(
        phone.a.link_key(),
        Trust::new(
            &[&a, &c],
            phone.a.chain.clone(),
            vec![phone.c.membership(&c)],
        ),
        vec![PeerSpec {
            persistent: true,
            ..relay_peer("/c/node/relay", addr)
        }],
        false,
        &cancel,
    );
    at_relay
        .settles("the relay routes the phone in A alone", |r| {
            r.sorted_routes() == sorted(&["/a/member/phone", "/a/32=sync"])
        })
        .await;
    cancel.cancel();
}

/// The same of a CA certificate: the holding the link was admitted with is judged again too.
#[tokio::test]
async fn a_ca_certificate_revoked_while_its_link_comes_up_routes_no_ca() {
    let cancel = CancellationToken::new();
    let a = namespace("/a", 10).await;
    let root = Ed25519Signer::from_seed(&[10; 32], n("/a/KEY/root"));
    let ca = Ed25519Signer::from_seed(&[44; 32], n("/a/CA/KEY/ca2"));
    let ca_cert = certificate(ca.key_name(), ca.public_key_bytes(), &root, "NA").await;
    let ca_name = Certificate::decode(&Data::decode(ca_cert.clone()).unwrap())
        .unwrap()
        .name
        .to_string();
    let relay_key = a.device("node", "relay", 91).await;
    let trust = Trust::new(&[&a], relay_key.chain.clone(), Vec::new());
    let keyring = Arc::clone(&trust.keyring);
    let (_relay, at_relay, addr) = start(relay_key.link_key(), trust, Vec::new(), true, &cancel);
    let revoking = a.context_revoking(2, Some(&ca_name));
    *at_relay.before_table.lock() = Some(Box::new(move || keyring.adopt_update(revoking).unwrap()));
    let laptop = a.device("admin", "laptop", 14).await;
    let (_laptop, _at_laptop, _) = start(
        laptop.link_key(),
        Trust::new(&[&a], laptop.chain.clone(), Vec::new()).running_ca(&a, ca, ca_cert),
        vec![PeerSpec {
            persistent: true,
            ..relay_peer("/a/node/relay", addr)
        }],
        false,
        &cancel,
    );
    at_relay
        .settles("the relay routes the laptop, and no CA", |r| {
            r.sorted_routes() == sorted(&["/a/32=sync", "/a/admin/laptop"])
        })
        .await;
    cancel.cancel();
}

/// SHAPES-R2R3 §2.5: the device running A's CA links to A's relay showing
/// the CA key bound to the link, and the relay routes the CA endpoint
/// `/a/CA` toward it beside its device name, so a phone's Interest on an
/// enrollment link at the relay reaches the CA. A device without the CA key
/// gets no such route. When A's context revokes that CA certificate, the
/// relay takes the route, and the other device's link stays.
#[tokio::test]
async fn pair_over_relay_routes_ca_endpoint_to_the_device_holding_the_ca_key() {
    let cancel = CancellationToken::new();
    let a = namespace("/a", 10).await;
    let root = Ed25519Signer::from_seed(&[10; 32], n("/a/KEY/root"));
    let ca = Ed25519Signer::from_seed(&[44; 32], n("/a/CA/KEY/ca2"));
    let ca_cert = certificate(ca.key_name(), ca.public_key_bytes(), &root, "NA").await;
    let ca_name = Certificate::decode(&Data::decode(ca_cert.clone()).unwrap())
        .unwrap()
        .name
        .to_string();
    let relay_key = a.device("node", "relay", 91).await;
    let trust = Trust::new(&[&a], relay_key.chain.clone(), Vec::new());
    let keyring = Arc::clone(&trust.keyring);
    let (_relay, at_relay, addr) = start(relay_key.link_key(), trust, Vec::new(), true, &cancel);
    let laptop = a.device("admin", "laptop", 14).await;
    let (_laptop, _at_laptop, _) = start(
        laptop.link_key(),
        Trust::new(&[&a], laptop.chain.clone(), Vec::new()).running_ca(&a, ca, ca_cert),
        vec![relay_peer("/a/node/relay", addr.clone())],
        false,
        &cancel,
    );
    at_relay
        .settles("the relay routes the CA endpoint to the laptop", |r| {
            r.sorted_routes() == sorted(&["/a", "/a/admin/laptop", "/a/CA", "/a/32=sync"])
        })
        .await;

    // A device of A without the CA key: its name and the group only.
    let desk = a.device("member", "desk", 15).await;
    let (_desk, _at_desk, _) = start(
        desk.link_key(),
        Trust::new(&[&a], desk.chain.clone(), Vec::new()),
        vec![relay_peer("/a/node/relay", addr)],
        false,
        &cancel,
    );
    at_relay
        .settles("the relay routes the desk by its name", |r| {
            r.routed().contains(&n("/a/member/desk"))
        })
        .await;
    assert_eq!(
        at_relay
            .routed()
            .iter()
            .filter(|p| **p == n("/a/CA"))
            .count(),
        1,
        "only the CA's device is routed the CA endpoint"
    );

    keyring
        .adopt_update(a.context_revoking(2, Some(&ca_name)))
        .unwrap();
    at_relay
        .settles("the CA route goes with the revoked CA certificate", |r| {
            !r.routed().contains(&n("/a/CA"))
                && !r.routed().contains(&n("/a"))
                && r.routed().contains(&n("/a/member/desk"))
        })
        .await;
    cancel.cancel();
}

/// Review D1: a device linked both to its namespace's relay and to the
/// device holding the CA key never has its trust-context refresh or its
/// person encryption fetches taken from the relay by a longer route toward
/// the CA holder: the CA holder joins the `/a` entry, behind the relay, so a
/// silent or Nacking CA holder (a stolen root device withholding the
/// version that revokes it) cannot keep N+1 or a grant from the device.
#[tokio::test]
async fn a_ca_holder_never_shadows_the_namespace_upstreams() {
    let cancel = CancellationToken::new();
    let a = namespace("/a", 10).await;
    let root = Ed25519Signer::from_seed(&[10; 32], n("/a/KEY/root"));
    let ca = Ed25519Signer::from_seed(&[44; 32], n("/a/CA/KEY/ca2"));
    let ca_cert = certificate(ca.key_name(), ca.public_key_bytes(), &root, "NA").await;
    let relay_key = a.device("node", "relay", 91).await;
    let (_relay, _, relay_addr) = start(
        relay_key.link_key(),
        Trust::new(&[&a], relay_key.chain.clone(), Vec::new()),
        Vec::new(),
        true,
        &cancel,
    );
    let laptop = a.device("admin", "laptop", 14).await;
    let (_laptop, _, laptop_addr) = start(
        laptop.link_key(),
        Trust::new(&[&a], laptop.chain.clone(), Vec::new()).running_ca(&a, ca, ca_cert),
        Vec::new(),
        true,
        &cancel,
    );
    let desk = a.device("member", "desk", 15).await;
    let (_desk, at_desk, _) = start(
        desk.link_key(),
        Trust::new(&[&a], desk.chain.clone(), Vec::new()),
        vec![
            relay_peer("/a/node/relay", relay_addr),
            relay_peer("/a/admin/laptop", laptop_addr),
        ],
        false,
        &cancel,
    );
    at_desk
        .settles("the desk routes /a over the relay and the CA holder", |r| {
            r.routed().contains(&n("/a/CA"))
                && r.routed().iter().filter(|p| **p == n("/a")).count() == 2
        })
        .await;
    let laptop_face = at_desk
        .routes
        .lock()
        .iter()
        .find(|(_, r)| r.prefix == n("/a/CA"))
        .map(|(f, _)| *f)
        .unwrap();
    for name in ["/a/32=trust-context/v=2", "/a/32=enc/v=1"] {
        let hops = at_desk.lpm(&n(name));
        let cheapest = hops.iter().min_by_key(|(_, c)| *c).copied();
        assert!(
            hops.iter().any(|(f, _)| *f != laptop_face)
                && cheapest.is_some_and(|(f, _)| f != laptop_face),
            "{name}: the relay serves it first, the CA holder only behind it: {hops:?}"
        );
    }
    cancel.cancel();
}

/// Review F3: a path to the CA holder that also routes `<ns>` for a peer
/// reached through it (a peer entry whose configured routes list `/a`)
/// carries `/a` once, as that peer's route; when the CA routes end, the
/// forwarder keeps the `/a` nexthop on that face.
#[tokio::test]
async fn the_ca_routes_ending_leave_a_real_namespace_route() {
    let cancel = CancellationToken::new();
    let a = namespace("/a", 10).await;
    let root = Ed25519Signer::from_seed(&[10; 32], n("/a/KEY/root"));
    let ca = Ed25519Signer::from_seed(&[44; 32], n("/a/CA/KEY/ca2"));
    let ca_cert = certificate(ca.key_name(), ca.public_key_bytes(), &root, "NA").await;
    let ca_name = Certificate::decode(&Data::decode(ca_cert.clone()).unwrap())
        .unwrap()
        .name
        .to_string();
    let laptop = a.device("node", "laptop", 14).await;
    let (_laptop, _, laptop_addr) = start(
        laptop.link_key(),
        Trust::new(&[&a], laptop.chain.clone(), Vec::new()).running_ca(&a, ca, ca_cert),
        Vec::new(),
        true,
        &cancel,
    );
    let desk = a.device("member", "desk", 15).await;
    let trust = Trust::new(&[&a], desk.chain.clone(), Vec::new());
    let keyring = Arc::clone(&trust.keyring);
    let beyond = PeerSpec {
        label: "beyond".into(),
        device: Some(n("/a/member/tv")),
        relay: Some(PeerId(0)),
        routes: Some(vec![n("/a")]),
        persistent: false,
        ..PeerSpec::default()
    };
    let (_desk, at_desk, _) = start(
        desk.link_key(),
        trust,
        vec![
            PeerSpec {
                routes: Some(vec![n("/a/node/laptop")]),
                ..relay_peer("/a/node/laptop", laptop_addr)
            },
            beyond,
        ],
        false,
        &cancel,
    );
    at_desk
        .settles("the desk routes the CA endpoint over the laptop", |r| {
            r.routed().contains(&n("/a/CA")) && r.routed().contains(&n("/a"))
        })
        .await;
    let face = at_desk
        .routes
        .lock()
        .iter()
        .find(|(_, r)| r.prefix == n("/a/CA"))
        .map(|(f, _)| *f)
        .unwrap();
    let namespace_routes = |r: &Recorder| -> Vec<u32> {
        r.routes
            .lock()
            .iter()
            .filter(|(f, r)| *f == face && r.prefix == n("/a"))
            .map(|(_, r)| r.cost)
            .collect()
    };
    assert_eq!(
        namespace_routes(&at_desk),
        [VIA_RELAY_COST],
        "the path carries /a once, as the reached peer's route"
    );

    keyring
        .adopt_update(a.context_revoking(2, Some(&ca_name)))
        .unwrap();
    at_desk
        .settles("the CA endpoint route goes", |r| {
            !r.routed().contains(&n("/a/CA"))
        })
        .await;
    assert_eq!(
        namespace_routes(&at_desk),
        [VIA_RELAY_COST],
        "the forwarder keeps the reached peer's /a nexthop"
    );
    cancel.cancel();
}

/// The relay of A and the laptop running A's CA, linked, the relay routing
/// `/a/CA` to the laptop: its CA certificate (of the key `/a/CA/KEY/ca2`)
/// is valid until `not_after`. Returns the relay's keyring
/// and forwarder, and the devices' links (kept up while held).
async fn ca_routed_at_relay(
    a: &Namespace,
    not_after: u64,
    cancel: &CancellationToken,
) -> (Arc<Keyring>, Arc<Recorder>, Vec<Arc<Links>>) {
    let root = Ed25519Signer::from_seed(&[10; 32], n("/a/KEY/root"));
    let ca = Ed25519Signer::from_seed(&[44; 32], n("/a/CA/KEY/ca2"));
    let ca_cert =
        certificate_until(ca.key_name(), ca.public_key_bytes(), &root, "NA", not_after).await;
    let relay_key = a.device("node", "relay", 91).await;
    let trust = Trust::new(&[a], relay_key.chain.clone(), Vec::new());
    let keyring = Arc::clone(&trust.keyring);
    let (relay, at_relay, addr) = start(relay_key.link_key(), trust, Vec::new(), true, cancel);
    let laptop = a.device("admin", "laptop", 14).await;
    let (laptop, _, _) = start(
        laptop.link_key(),
        Trust::new(&[a], laptop.chain.clone(), Vec::new()).running_ca(a, ca, ca_cert),
        vec![relay_peer("/a/node/relay", addr)],
        false,
        cancel,
    );
    at_relay
        .settles("the relay routes the CA endpoint to the laptop", |r| {
            r.sorted_routes() == sorted(&["/a", "/a/admin/laptop", "/a/CA", "/a/32=sync"])
        })
        .await;
    (keyring, at_relay, vec![relay, laptop])
}

/// Finding 6: the CA route is judged from the CA certificate's signed
/// validity, not only at hello: once its NotAfter passes, the relay takes
/// `/a/CA` from the link, which stays for the laptop's own certificate.
#[tokio::test]
async fn a_ca_route_ends_when_the_ca_certificate_lapses() {
    let cancel = CancellationToken::new();
    let a = namespace("/a", 10).await;
    let lapses = now_ns() + 2_000_000_000;
    let (_keyring, at_relay, _links) = ca_routed_at_relay(&a, lapses, &cancel).await;
    at_relay
        .settles("the CA route goes when the CA certificate lapses", |r| {
            r.sorted_routes() == sorted(&["/a/admin/laptop", "/a/32=sync"])
        })
        .await;
    cancel.cancel();
}

/// A Hub paired again after a recovery is dialled by its key when its certificate has lapsed
/// and it shows none: its link reaches the CA, where it gets the next one. One whose
/// certificate the recovery ended has the trust context's news alone, and no such route.
#[tokio::test]
async fn a_hub_whose_certificate_lapsed_long_after_a_recovery_reaches_the_ca() {
    for (revoked, reaches) in [("/a/CA/KEY/old", true), ("/a/CA/KEY/ca", false)] {
        let cancel = CancellationToken::new();
        let a = namespace("/a", 10).await;
        let holds = |chain: Vec<Bytes>| {
            let trust = Trust::new(&[], chain, Vec::new());
            let ctx = a.context_revoking(2, Some(revoked));
            trust.keyring.adopt(ctx).unwrap();
            trust
        };
        let hub = a.device("node", "hub", 91).await;
        let root = Ed25519Signer::from_seed(&[10; 32], n("/a/KEY/root"));
        let new = || Ed25519Signer::from_seed(&[44; 32], n("/a/CA/KEY/new"));
        let ca_cert = certificate(new().key_name(), new().public_key_bytes(), &root, "NA").await;
        let since = Namespace {
            ca: new(),
            ca_cert: ca_cert.clone(),
            ..namespace("/a", 10).await
        };
        let desk = since.device("admin", "laptop", 14).await;
        let [(at_hub, asks, _h), (at_laptop, ca, _l)] = [forwarder().await, forwarder().await];
        at_laptop.fib().add_nexthop(&n("/a/CA"), ca.face_id(), 0);
        let (_hub, addr) = start_on(
            hub.link_key(),
            holds(Vec::new()),
            vec![relay_peer("/a/admin/laptop", None)],
            true,
            &cancel,
            Arc::new(EngineFaces(at_hub.clone())),
        );
        let runs_it = holds(desk.chain.clone())
            .running_ca(&since, new(), ca_cert)
            .knowing(&hub);
        let entry = PeerSpec {
            key: Some(hub.link_key().fingerprint()),
            ..relay_peer("/a/node/hub", addr)
        };
        let (_laptop, _) = start_on(
            desk.link_key(),
            runs_it,
            vec![entry],
            false,
            &cancel,
            Arc::new(EngineFaces(at_laptop.clone())),
        );
        until("the hub knows the way", || {
            at_hub.fib().get(&n("/a/CA")).is_some()
        })
        .await;
        let new = n("/a/CA/NEW");
        let heard = async {
            loop {
                let ask = InterestBuilder::new(new.clone()).build();
                asks.send(ask).await.unwrap();
                tokio::select! {
                    _ = ca.recv() => return,
                    () = tokio::time::sleep(Duration::from_millis(100)) => {}
                }
            }
        };
        let limit = if reaches { T } else { Duration::from_secs(1) };
        let heard = tokio::time::timeout(limit, heard).await.is_ok();
        assert_eq!(heard, reaches, "{revoked} revoked");
        cancel.cancel();
    }
}

/// Finding 6: a newer context that no longer names `/a/CA` as a CA endpoint
/// ends the route: the holding is judged again against each adopted
/// version.
#[tokio::test]
async fn a_context_dropping_the_ca_endpoint_removes_the_route() {
    let cancel = CancellationToken::new();
    let a = namespace("/a", 10).await;
    let (keyring, at_relay, _links) = ca_routed_at_relay(&a, now_ns() + HOUR, &cancel).await;
    keyring
        .adopt_update(a.context_with(2, None, false))
        .unwrap();
    at_relay
        .settles("the CA route goes with the CA endpoint", |r| {
            !r.routed().contains(&n("/a/CA"))
                && !r.routed().contains(&n("/a"))
                && r.routed().contains(&n("/a/admin/laptop"))
        })
        .await;
    cancel.cancel();
}

/// A link that loses an identity and stays (another membership still admits it) asks the
/// forwarder to take its side routes from the link's face: the routes were installed
/// under channel authority the link no longer has. A link that ends is taken from the
/// forwarder by `remove_face`, which the forwarder answers with its own cleanup.
#[tokio::test]
async fn a_link_that_loses_an_identity_and_stays_has_its_side_routes_taken_from_its_face() {
    let cancel = CancellationToken::new();
    let (a, c) = (namespace("/a", 10).await, namespace("/c", 30).await);
    let relay_c = c.device("node", "relay", 90).await;
    let relay_a = a.device("node", "relay", 91).await;
    let trust = Trust::new(
        &[&a, &c],
        relay_c.chain.clone(),
        vec![relay_a.membership(&a)],
    );
    let keyring = Arc::clone(&trust.keyring);
    let (_relay, at_relay, addr) = start(relay_c.link_key(), trust, Vec::new(), true, &cancel);
    let phone = phone(&a, &c).await;
    let (_phone, _at_phone, _) = start(
        phone.a.link_key(),
        Trust::new(
            &[&a, &c],
            phone.a.chain.clone(),
            vec![phone.c.membership(&c)],
        ),
        vec![relay_peer("/c/node/relay", addr)],
        false,
        &cancel,
    );
    at_relay
        .settles("the relay routes the phone in both namespaces", |r| {
            r.routed().len() == 4
        })
        .await;
    let face = at_relay.live.lock()[0];
    assert!(
        at_relay.side_removed.lock().is_empty(),
        "a link that keeps every identity keeps its side routes"
    );

    keyring
        .adopt_update(c.context_revoking(2, Some("/c/member/phone/KEY/k")))
        .unwrap();
    at_relay
        .settles("the link loses its C identity and stays", |r| {
            r.routed().len() == 2
        })
        .await;
    assert_eq!(
        *at_relay.side_removed.lock(),
        vec![face],
        "the forwarder is asked once to take the link's side routes"
    );
    assert_eq!(at_relay.live.lock().len(), 1, "the link stays");
    cancel.cancel();
}

/// The names `names`, sorted.
fn sorted(names: &[&str]) -> Vec<Name> {
    let mut names: Vec<Name> = names.iter().map(|s| n(s)).collect();
    names.sort();
    names
}

/// A namespace's sync group follows the link: two devices of `/home/bob` (a
/// namespace of two components) route `/home/bob/32=sync` over their link
/// as soon as it is up, beside each other's names, and lose it with the
/// link when it goes.
#[tokio::test]
async fn the_sync_group_is_routed_over_a_link_while_it_is_up() {
    let cancel = CancellationToken::new();
    let bob = namespace("/home/bob", 50).await;
    let relay_key = bob.device("node", "relay", 92).await;
    let (_relay, at_relay, addr) = start(
        relay_key.link_key(),
        Trust::new(&[&bob], relay_key.chain.clone(), Vec::new()),
        Vec::new(),
        true,
        &cancel,
    );
    let phone_key = bob.device("member", "phone", 52).await;
    let (phone, at_phone, _) = start(
        phone_key.link_key(),
        Trust::new(&[&bob], phone_key.chain.clone(), Vec::new()),
        vec![relay_peer("/home/bob/node/relay", addr)],
        false,
        &cancel,
    );
    at_relay
        .settles("the relay routes the phone and the group to it", |r| {
            r.routed() == [n("/home/bob/member/phone"), n("/home/bob/32=sync")]
        })
        .await;
    at_phone
        .settles(
            "the phone routes the namespace and the group to the relay",
            |r| r.routed() == [n("/home/bob"), n("/home/bob/32=sync")],
        )
        .await;
    let face = at_relay.live.lock()[0];
    assert!(
        at_relay.routes.lock().iter().all(|(f, _)| *f == face),
        "the group goes to the link's face"
    );

    // The phone stops using the relay: the link goes, and the group with it
    // on both sides.
    phone.remove_peer(ndn_link::PeerId(0));
    at_relay
        .settles("the relay's link and its routes go", |r| {
            r.live.lock().is_empty() && r.routed().is_empty()
        })
        .await;
    at_phone
        .settles("the phone's link and its routes go", |r| {
            r.live.lock().is_empty() && r.routed().is_empty()
        })
        .await;
    cancel.cancel();
}

/// A device of A using a relay its person added routes A and the relay's
/// own name over the relay's link. A namespace it follows later (B's
/// trust context adopted while linked, no certificate in it) is routed
/// over that link at once, at the relay's rank; one it no longer follows
/// (the host forgot it) loses its route, and A stays routed.
#[tokio::test]
async fn a_namespace_followed_later_is_routed_over_the_relay_link_at_once() {
    let cancel = CancellationToken::new();
    let (a, b) = (namespace("/a", 10).await, namespace("/b", 20).await);
    let relay_key = a.device("node", "relay", 93).await;
    let (_relay, _, addr) = start(
        relay_key.link_key(),
        Trust::new(&[&a], relay_key.chain.clone(), Vec::new()),
        Vec::new(),
        true,
        &cancel,
    );
    let phone_key = a.device("member", "phone", 94).await;
    let trust = Trust::new(&[&a], phone_key.chain.clone(), Vec::new());
    let keyring = Arc::clone(&trust.keyring);
    let relay = PeerSpec {
        relay_use: Some(RelayUse {
            source: RelaySource::User,
            preference: 0,
        }),
        ..relay_peer("/a/node/relay", addr)
    };
    let (phone, at_phone, _) = start(phone_key.link_key(), trust, vec![relay], false, &cancel);
    let over = |r: &Recorder, prefix: &str| {
        let face = r.live.lock().first().copied();
        r.routes
            .lock()
            .iter()
            .any(|(f, route)| Some(*f) == face && route.prefix == n(prefix))
    };
    at_phone
        .settles("the phone routes A over the relay link", |r| over(r, "/a"))
        .await;
    assert!(!over(&at_phone, "/b"), "B is routed before it is followed");

    keyring.adopt(b.context()).unwrap();
    at_phone
        .settles("B, followed now, is routed over the relay link", |r| {
            over(r, "/b")
        })
        .await;

    assert!(keyring.forget(&n("/b")));
    phone.followed_changed();
    at_phone
        .settles("B, no longer followed, loses its route", |r| !over(r, "/b"))
        .await;
    assert!(over(&at_phone, "/a"), "A stays routed over the relay link");
    cancel.cancel();
}
