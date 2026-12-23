//! NLSR verifies what it receives: two real engines joined by an in-memory
//! link, a real [`NlsrProtocol`] on each, and a hook that re-signs what one
//! of them answers, so every forgery travels the path a real one would.
//!
//! No assertion of absence rests on a delay: a refused hello or LSA is asked
//! for again, so a second request for it says the first answer was judged.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use ndn_app::{Connection, InProcConnection, Producer};
use ndn_engine::{EngineBuilder, EngineConfig, RoutingProtocol};
use ndn_face::local::{InProcFace, InProcHandle};
use ndn_packet::encode::DataBuilder;
use ndn_packet::{Data, Name};
use ndn_routing::nlsr::{RouterKey, Verifier};
use ndn_routing::protocols::nlsr::lsa::{Lsa, LsaType};
use ndn_routing::{NeighborConfig, NlsrConfig, NlsrIo, NlsrProtocol, NlsrSecurity};
use ndn_security::{
    CertSet, Certificate, SecurityManager, SecurityProfile, SignWith, SignedTrustContext, Signer,
    TrustSchema, Validator,
};
use ndn_transport::{FaceError, FaceId, FaceKind, Transport};
use tokio::sync::mpsc;

const NET: &str = "/net";
const A: &str = "/net/a";
const B: &str = "/net/b";
const C: &str = "/net/c";
const A_PREFIX: &str = "/data/of/a";
const B_PREFIX: &str = "/data/of/b";

fn name(s: &str) -> Name {
    s.parse().expect("valid name")
}

/// Keys and certificates under one root.
struct Pki {
    mgr: SecurityManager,
    root: Certificate,
}

/// A key with the certificates from its own up to the root's.
struct Identity {
    signer: Arc<dyn Signer>,
    chain: Vec<Certificate>,
}

impl Identity {
    fn wires(&self) -> Vec<Bytes> {
        self.chain.iter().filter_map(|c| c.data_wire()).collect()
    }
}

const YEAR_MS: u64 = 365 * 24 * 3600 * 1000;

impl Pki {
    /// Every key of it is new, the root's included.
    fn new() -> Self {
        let mgr = SecurityManager::new();
        let key = ndn_security::cert_name::new_key_name(&name(NET)).unwrap();
        mgr.generate_ecdsa_p256(key.clone()).unwrap();
        let public = mgr.get_signer_sync(&key).unwrap().public_key().unwrap();
        let root = mgr.issue_self_signed(&key, public, YEAR_MS).unwrap();
        Self { mgr, root }
    }

    /// The identity at the end of `path`, each certified by the one before
    /// it and the first by the root.
    async fn issue(&self, path: &[&str]) -> Identity {
        let mut issuer = self.root.key_name();
        let mut chain = vec![self.root.clone()];
        for identity in path {
            let key = ndn_security::cert_name::new_key_name(&name(identity)).unwrap();
            self.mgr.generate_ecdsa_p256(key.clone()).unwrap();
            let public = self.mgr.get_signer_sync(&key).unwrap().public_key();
            let cert = self
                .mgr
                .certify(&key, public.unwrap(), &issuer, YEAR_MS)
                .await
                .unwrap();
            chain.insert(0, cert);
            issuer = key;
        }
        Identity {
            signer: self.mgr.get_signer_sync(&issuer).unwrap(),
            chain,
        }
    }

    /// How the router at the end of `path` runs with verification on.
    async fn router(&self, path: &[&str]) -> Secured {
        let id = self.issue(path).await;
        let router = name(path.last().unwrap());
        let key = RouterKey::issue(&router, Arc::clone(&id.signer), &id.chain[0])
            .await
            .unwrap();
        let security = NlsrSecurity::Verified {
            key,
            verifier: Verifier::new([self.root.clone()]).unwrap(),
        };
        let mut certs = id.wires();
        certs.extend(security.certificate());
        Secured {
            security,
            certs,
            forge: Forge::default(),
        }
    }
}

/// A router's security, the certificates it serves, and what it forges.
struct Secured {
    security: NlsrSecurity,
    certs: Vec<Bytes>,
    forge: Forge,
}

impl Secured {
    fn unverified() -> Self {
        Self {
            security: NlsrSecurity::Unverified { key: None },
            certs: Vec::new(),
            forge: Forge::default(),
        }
    }
}

/// One end of an in-memory link between two engines.
struct MemoryLink {
    id: FaceId,
    rx: tokio::sync::Mutex<mpsc::Receiver<Bytes>>,
    tx: mpsc::Sender<Bytes>,
}

const LINK_URI: &str = "link://peer";

impl MemoryLink {
    fn pair() -> (MemoryLink, MemoryLink) {
        let (a_tx, a_rx) = mpsc::channel(256);
        let (b_tx, b_rx) = mpsc::channel(256);
        let end = |rx, tx| MemoryLink {
            id: FaceId(1000),
            rx: tokio::sync::Mutex::new(rx),
            tx,
        };
        (end(b_rx, a_tx), end(a_rx, b_tx))
    }
}

impl Transport for MemoryLink {
    fn id(&self) -> FaceId {
        self.id
    }
    fn kind(&self) -> FaceKind {
        // In-process kind: bare packets, no link framing. Its Data is
        // validated like a network face's.
        FaceKind::App
    }
    fn remote_uri(&self) -> Option<String> {
        Some(LINK_URI.into())
    }
    async fn recv_bytes(&self) -> Result<Bytes, FaceError> {
        self.rx.lock().await.recv().await.ok_or(FaceError::Closed)
    }
    async fn send_bytes(&self, pkt: Bytes) -> Result<(), FaceError> {
        self.tx.send(pkt).await.map_err(|_| FaceError::Closed)
    }
}

/// What a router answers in place of its own Data (the Data it made is the
/// argument).
type Resign = Arc<dyn Fn(Data) -> Bytes + Send + Sync>;

/// The same name and content, signed by `signer`.
fn signed_by(signer: Arc<dyn Signer>) -> Resign {
    Arc::new(move |data| {
        rebuilt(&data, data.content().expect("content"))
            .sign_with_sync(signer.as_ref())
            .expect("signs")
    })
}

fn digest() -> Resign {
    Arc::new(|data| rebuilt(&data, data.content().expect("content")).sign_digest_sha256())
}

fn rebuilt(data: &Data, content: &[u8]) -> DataBuilder {
    DataBuilder::new((*data.name).clone(), content).final_block_id_typed_seg(0)
}

/// The first answer is a digest a cache keeps fresh for a day, every later
/// one is genuine.
fn once_and_long_fresh() -> Resign {
    let forged = AtomicBool::new(false);
    Arc::new(move |data| {
        if forged.swap(true, Ordering::AcqRel) {
            return data.raw().clone();
        }
        rebuilt(&data, data.content().expect("content"))
            .freshness(Duration::from_secs(24 * 3600))
            .sign_digest_sha256()
    })
}

#[derive(Default)]
struct Forge {
    hello: Option<Resign>,
    lsa: Option<Resign>,
    cert: Option<Resign>,
}

/// How a router's forwarder treats Data from the link.
#[derive(Clone)]
enum Forwarder {
    /// Carries it unvalidated: NLSR's own judgement alone is seen.
    Carries,
    /// Validates it, as `[security] profile = "default"`, with this anchor.
    Validates(Certificate),
    /// As `Validates`, by the trust context of the network, which the node
    /// adopted (a device enrolled in the namespace NLSR routes for).
    Adopted(Certificate),
}

struct Router {
    engine: ndn_engine::ForwarderEngine,
    shutdown: ndn_engine::ShutdownHandle,
    nlsr: Arc<NlsrProtocol>,
    /// How many times each Interest name arrived.
    asked: Asked,
    /// While false, certificate Interests go unanswered.
    serves_certs: Arc<AtomicBool>,
}

type Asked = Arc<Mutex<HashMap<Name, usize>>>;

impl Router {
    /// The most often one name under `prefix` was asked of this router.
    fn asked(&self, prefix: &Name) -> usize {
        self.asked
            .lock()
            .unwrap()
            .iter()
            .filter(|(n, _)| n.has_prefix(prefix))
            .map(|(_, times)| *times)
            .max()
            .unwrap_or(0)
    }
    fn lsdb(&self) -> String {
        self.nlsr
            .status()
            .lsdb
            .iter()
            .map(|e| e.summary.clone())
            .collect()
    }
    fn holds_lsa_of(&self, router: &str) -> bool {
        self.lsdb().contains(&format!(" {router} seq="))
    }
    /// Whether it originated an adjacency LSA: a neighbour came up.
    fn is_adjacent(&self, own: &str) -> bool {
        self.lsdb().contains(&format!("adj  {own} seq="))
    }
    fn routes(&self, prefix: &str) -> bool {
        let prefix = name(prefix);
        self.engine
            .fib()
            .dump()
            .iter()
            .any(|(n, e)| *n == prefix && !e.nexthops.is_empty())
    }
}

fn serve(
    handle: InProcHandle,
    asked: Asked,
    answer: impl Fn(&ndn_packet::Interest) -> Option<Bytes> + Send + Sync + 'static,
) {
    let answer = Arc::new(answer);
    tokio::spawn(async move {
        let conn: Arc<dyn Connection> = Arc::new(InProcConnection::new(handle));
        let _ = Producer::new(conn, Name::root())
            .serve(move |interest, responder| {
                let answer = Arc::clone(&answer);
                let asked = Arc::clone(&asked);
                async move {
                    *asked
                        .lock()
                        .unwrap()
                        .entry((*interest.name).clone())
                        .or_default() += 1;
                    if let Some(wire) = answer(&interest) {
                        let _ = responder.respond_bytes(wire).await;
                    }
                }
            })
            .await;
    });
}

async fn router(
    own: &str,
    neighbour: &str,
    prefix: &str,
    link: MemoryLink,
    secured: Secured,
    forwarder: Forwarder,
) -> Router {
    let network = name(NET);
    let cfg = NlsrConfig {
        own_router: name(own),
        lsa_prefix: NlsrConfig::default_lsa_prefix(&network),
        sync_prefix: NlsrConfig::default_sync_prefix(&network),
        network,
        neighbors: vec![NeighborConfig {
            name: name(neighbour),
            face_uri: LINK_URI.into(),
            link_cost: 10.0,
        }],
        name_prefixes: vec![name(prefix)],
        hello_interval_secs: 1,
        sync_interest_lifetime_ms: 6_000,
        ..NlsrConfig::default()
    };
    let link_id = link.id;
    let profile = match forwarder {
        Forwarder::Carries => SecurityProfile::Disabled,
        Forwarder::Validates(anchor) => {
            let validator = Validator::new(TrustSchema::hierarchical());
            assert!(validator.add_trust_anchor(anchor));
            SecurityProfile::Custom(Arc::new(validator))
        }
        Forwarder::Adopted(anchor) => {
            let validator = Validator::new(TrustSchema::hierarchical());
            let context = SignedTrustContext::hierarchical(name(NET));
            assert!(context.add_anchor(anchor));
            validator.keyring().adopt(Arc::new(context)).unwrap();
            SecurityProfile::Custom(Arc::new(validator))
        }
    };
    let mut builder = EngineBuilder::new(EngineConfig::default())
        .security_profile(profile)
        .face(link);
    let face = |builder: &mut EngineBuilder| {
        let id = builder.alloc_face_id();
        let (f, h) = InProcFace::new(id, 256);
        builder.add_face(f);
        (id, h)
    };
    let (hello_id, hello) = face(&mut builder);
    let (sync_id, sync) = face(&mut builder);
    let (fetch_id, fetch) = face(&mut builder);
    let (hello_srv_id, hello_srv) = face(&mut builder);
    let (sync_srv_id, sync_srv) = face(&mut builder);
    let (lsa_srv_id, lsa_srv) = face(&mut builder);
    let (cert_srv_id, cert_srv) = face(&mut builder);
    let nlsr = NlsrProtocol::with_io(
        cfg.clone(),
        Arc::new(secured.security),
        NlsrIo {
            neighbor_face_ids: vec![(name(neighbour), link_id)],
            hello_neighbor_handles: vec![(name(neighbour), hello)],
            sync_handle: sync,
            fetch_handle: fetch,
        },
    );
    builder.register_routing_protocol(Arc::clone(&nlsr) as Arc<dyn RoutingProtocol>);
    let (engine, shutdown) = builder.build().await.expect("engine builds");
    for id in [hello_id, sync_id, fetch_id] {
        engine.set_local_fields(id, true);
        engine.set_consumer_validates(id, true);
    }
    ndn_app::install_engine_cert_fetcher(&engine, Default::default());
    // Every Interest reaches the router under test, not a cache.
    engine.cs().set_serve(false);

    let asked = Asked::default();
    let hello_proto = nlsr.hello_protocol();
    let resign = secured.forge.hello;
    serve(hello_srv, Arc::clone(&asked), move |i| {
        let wire = hello_proto.handle_incoming_interest(&i.name)?;
        Some(answered(wire, resign.as_ref()))
    });
    let lsa_proto = Arc::clone(&nlsr);
    let resign = secured.forge.lsa;
    serve(lsa_srv, Arc::clone(&asked), move |i| {
        let wire = lsa_proto.handle_lsa_interest(i.raw().clone())?;
        Some(answered(wire, resign.as_ref()))
    });
    let mut certs = CertSet::new();
    let mut keys = Vec::new();
    for wire in secured.certs {
        let cert = Certificate::decode(&Data::decode(wire.clone()).unwrap()).unwrap();
        keys.push(cert.key_name());
        certs.insert(cert, wire);
    }
    let serves_certs = Arc::new(AtomicBool::new(true));
    let open = Arc::clone(&serves_certs);
    let resign = secured.forge.cert;
    serve(cert_srv, Arc::clone(&asked), move |i| {
        let wire = open
            .load(Ordering::Acquire)
            .then(|| certs.answer(&i.name, i.selectors().can_be_prefix))
            .flatten()?;
        Some(answered(wire, resign.as_ref()))
    });
    let sync_tx = nlsr.sync_inbound_sender();
    tokio::spawn(async move {
        let conn: Arc<dyn Connection> = Arc::new(InProcConnection::new(sync_srv));
        let _ = Producer::new(conn, Name::root())
            .serve(move |interest, responder| {
                let tx = sync_tx.clone();
                async move {
                    let (reply, answer) = tokio::sync::oneshot::channel();
                    let inbound = ndn_sync::PSyncInbound {
                        bytes: interest.raw().clone(),
                        reply: Some(reply),
                    };
                    if tx.send(inbound).await.is_ok()
                        && let Ok(wire) = answer.await
                    {
                        let _ = responder.respond_bytes(wire).await;
                    }
                }
            })
            .await;
    });
    let hello_prefix = name(own).append("nlsr").append("INFO");
    for (prefix, id) in [
        (&hello_prefix, hello_srv_id),
        (&cfg.sync_prefix, sync_srv_id),
        (&cfg.lsa_prefix, lsa_srv_id),
    ] {
        engine.fib().add_nexthop(prefix, id, 0);
    }
    // A certificate it lacks is met with silence, not a Nack: how long a
    // forwarder waits for one is then the forger's to use.
    keys.push(name(own).append("nlsr").append("KEY"));
    for key in &keys {
        engine.fib().add_nexthop(key, cert_srv_id, 0);
    }
    Router {
        engine,
        shutdown,
        nlsr,
        asked,
        serves_certs,
    }
}

fn answered(wire: Bytes, resign: Option<&Resign>) -> Bytes {
    match resign {
        Some(resign) => resign(Data::decode(wire).expect("own Data decodes")),
        None => wire,
    }
}

async fn until(what: &str, cond: impl Fn() -> bool) {
    let waited = tokio::time::timeout(Duration::from_secs(60), async {
        while !cond() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    assert!(waited.is_ok(), "never happened: {what}");
}

/// Router A of `pki`, and B as `b` has it, joined.
async fn joined(pki: &Pki, b: Secured) -> (Router, Router) {
    joined_by(pki, Forwarder::Carries, b).await
}

/// As [`joined`], A's forwarder treating Data as `forwarder` says.
async fn joined_by(pki: &Pki, forwarder: Forwarder, b: Secured) -> (Router, Router) {
    let (la, lb) = MemoryLink::pair();
    let a = pki.router(&[A]).await;
    (
        router(A, B, A_PREFIX, la, a, forwarder).await,
        router(B, A, B_PREFIX, lb, b, Forwarder::Carries).await,
    )
}

async fn stop(a: Router, b: Router) {
    a.shutdown.shutdown().await;
    b.shutdown.shutdown().await;
}

/// The keys a forger may hold: each with the certificates that go with it.
enum Forger {
    /// `/net/b/nlsr` under a root of its own.
    Untrusted,
    /// DigestSha256.
    Digest,
    /// `/net/c`'s NLSR key, genuine.
    OtherRouter,
    /// `/net/b/nlsr`, certified by router `/net/c` instead of the root's `/net/b`.
    CertifiedByAnotherRouter,
}

impl Forger {
    async fn key(self, pki: &Pki) -> (Resign, Vec<Bytes>) {
        let id = match self {
            Self::Digest => return (digest(), Vec::new()),
            Self::Untrusted => Pki::new().issue(&[B, "/net/b/nlsr"]).await,
            Self::OtherRouter => pki.issue(&[C, "/net/c/nlsr"]).await,
            Self::CertifiedByAnotherRouter => pki.issue(&[C, "/net/b/nlsr"]).await,
        };
        (signed_by(Arc::clone(&id.signer)), id.wires())
    }
}

/// B's LSAs, signed by `forger`, are judged by A, and none is installed.
async fn assert_lsa_refused(forger: Forger) {
    let pki = Pki::new();
    let mut b = pki.router(&[B]).await;
    let (resign, certs) = forger.key(&pki).await;
    b.forge.lsa = Some(resign);
    b.certs.extend(certs);
    let (a, b) = joined(&pki, b).await;
    let lsas = b.nlsr.lsa_prefix();
    until("A judged a forged LSA of B", || {
        a.holds_lsa_of(B) || b.asked(&lsas) >= 2
    })
    .await;
    assert!(
        !a.holds_lsa_of(B),
        "a forged LSA was installed: {}",
        a.lsdb()
    );
    assert!(!a.routes(B_PREFIX), "a forged LSA made a route");
    stop(a, b).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_lsa_signed_by_an_untrusted_key_is_not_installed() {
    assert_lsa_refused(Forger::Untrusted).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_lsa_signed_by_a_digest_is_not_installed() {
    assert_lsa_refused(Forger::Digest).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_lsa_signed_by_another_routers_key_is_not_installed() {
    assert_lsa_refused(Forger::OtherRouter).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_lsa_signed_by_a_key_another_router_certified_is_not_installed() {
    assert_lsa_refused(Forger::CertifiedByAnotherRouter).await;
}

/// B, a trusted router, signs an LSA whose content is `/net/c`'s: the name
/// is B's to sign, what it says is not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_lsa_of_another_router_inside_ones_own_is_not_installed() {
    let pki = Pki::new();
    let mut b = pki.router(&[B]).await;
    let id = pki.issue(&[B, "/net/b/nlsr"]).await;
    b.certs.extend(id.wires());
    let signer = Arc::clone(&id.signer);
    b.forge.lsa = Some(Arc::new(move |data| {
        let content = data.content().expect("content").clone();
        let content = match Lsa::wire_decode(LsaType::Name, content.clone()) {
            Ok(Lsa::Name(mut lsa)) => {
                lsa.origin_router = name(C);
                lsa.wire_encode()
            }
            _ => content,
        };
        rebuilt(&data, &content)
            .sign_with_sync(signer.as_ref())
            .expect("signs")
    }));
    let (a, b) = joined(&pki, b).await;
    let names = b.nlsr.lsa_prefix().append("b").append("NAME");
    until("A judged B's LSA for C", || {
        a.holds_lsa_of(C) || b.asked(&names) >= 2
    })
    .await;
    assert!(!a.holds_lsa_of(C), "B spoke for C: {}", a.lsdb());
    stop(a, b).await;
}

/// B's hellos, signed by `forger`, are judged by A, and bring up no
/// adjacency.
async fn assert_hello_refused(forger: Forger) {
    let pki = Pki::new();
    let mut b = pki.router(&[B]).await;
    let (resign, certs) = forger.key(&pki).await;
    b.forge.hello = Some(resign);
    b.certs.extend(certs);
    let (a, b) = joined(&pki, b).await;
    let hellos = name(B).append("nlsr").append("INFO");
    until("A judged a forged hello of B", || {
        a.is_adjacent(A) || b.asked(&hellos) >= 2
    })
    .await;
    assert!(!a.is_adjacent(A), "a forged hello brought up an adjacency");
    stop(a, b).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hello_signed_by_an_untrusted_key_brings_up_no_adjacency() {
    assert_hello_refused(Forger::Untrusted).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hello_signed_by_a_digest_brings_up_no_adjacency() {
    assert_hello_refused(Forger::Digest).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hello_signed_by_another_routers_key_brings_up_no_adjacency() {
    assert_hello_refused(Forger::OtherRouter).await;
}

async fn converge(a: &Router, b: &Router) {
    until("A routes B's prefix and B routes A's", || {
        a.routes(B_PREFIX) && b.routes(A_PREFIX)
    })
    .await;
}

/// Forged hellos take no adjacency down either: only silence does. As in the
/// reference (`HelloProtocol::onContentValidationFailed`), a refused answer
/// is no answer and no timeout.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forged_hellos_do_not_take_an_adjacency_down() {
    assert_adjacency_outlives(digest(), &Pki::new(), Forwarder::Carries).await;
}

/// Signed by B's NLSR key, says the KeyLocator, by a certificate nobody has.
async fn by_a_missing_certificate() -> Resign {
    let id = Pki::new().issue(&[B, "/net/b/nlsr"]).await;
    signed_by(Arc::clone(&id.signer))
}

/// A forwarder that validates Data itself would hold such a hello back while
/// it looks for the certificate, having let it consume the pending Interest:
/// the genuine answer is dropped and NLSR hears nothing, which reads as
/// silence.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hello_whose_certificate_is_missing_takes_no_adjacency_down() {
    let pki = Pki::new();
    let forwarder = Forwarder::Validates(pki.root.clone());
    assert_adjacency_outlives(by_a_missing_certificate().await, &pki, forwarder).await;
}

/// The same under an adopted trust context, which transit marks do not
/// exempt anything from.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nor_does_it_in_a_namespace_the_node_adopted() {
    let pki = Pki::new();
    let forwarder = Forwarder::Adopted(pki.root.clone());
    assert_adjacency_outlives(by_a_missing_certificate().await, &pki, forwarder).await;
}

/// A and B are adjacent; then every hello of B's is answered by `forged`
/// before B answers it.
async fn assert_adjacency_outlives(forged: Resign, pki: &Pki, forwarder: Forwarder) {
    let mut b = pki.router(&[B]).await;
    let forging = Arc::new(AtomicBool::new(false));
    let on = Arc::clone(&forging);
    b.forge.hello = Some(Arc::new(move |data| match on.load(Ordering::Acquire) {
        true => forged(data),
        false => data.raw().clone(),
    }));
    let (a, b) = joined_by(pki, forwarder, b).await;
    converge(&a, &b).await;
    // Its adjacency LSA is a new one, with another number, whenever a
    // neighbour comes up or goes down.
    let own_adjacencies = || {
        let own = format!("adj  {A} seq=");
        a.lsdb()
            .lines()
            .find_map(|l| l.split_once(&own))
            .and_then(|(_, rest)| rest.split_whitespace().next().map(str::to_owned))
    };
    let adjacencies = own_adjacencies();
    assert!(adjacencies.is_some());
    let hellos = name(B).append("nlsr").append("INFO");
    forging.store(true, Ordering::Release);
    let before = b.asked(&hellos);
    // Two whole rounds of retries, and one more: the first two are over.
    let rounds = 2 * NlsrConfig::default().hello_retries as usize + 1;
    until("A judged two rounds of forged hellos", || {
        b.asked(&hellos) > before + rounds
    })
    .await;
    assert_eq!(
        own_adjacencies(),
        adjacencies,
        "forged hellos took the adjacency down"
    );
    assert!(a.routes(B_PREFIX));
    stop(a, b).await;
}

/// One forgery of B's `forge`, which A's own cache would keep fresh for a
/// day (its forwarder takes a digest for valid), keeps nothing from A: what
/// NLSR asks for comes from the neighbour.
async fn assert_outlives_a_cached(forge: Forge) {
    let pki = Pki::new();
    let mut b = pki.router(&[B]).await;
    b.forge = forge;
    let (a, b) = joined_by(&pki, Forwarder::Validates(pki.root.clone()), b).await;
    a.engine.cs().set_serve(true);
    converge(&a, &b).await;
    stop(a, b).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cached_forged_hello_is_not_served_again() {
    assert_outlives_a_cached(Forge {
        hello: Some(once_and_long_fresh()),
        ..Forge::default()
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cached_forged_lsa_is_not_served_again() {
    assert_outlives_a_cached(Forge {
        lsa: Some(once_and_long_fresh()),
        ..Forge::default()
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cached_forged_certificate_is_not_served_again() {
    assert_outlives_a_cached(Forge {
        cert: Some(once_and_long_fresh()),
        ..Forge::default()
    })
    .await;
}

/// A trusted router's hello and LSAs are accepted; what it lacks of the
/// chain is asked of the neighbour that sent them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_routers_with_keys_under_one_anchor_converge() {
    let pki = Pki::new();
    let b = pki.router(&[B]).await;
    let (a, b) = joined(&pki, b).await;
    converge(&a, &b).await;
    stop(a, b).await;
}

/// The reference's whole hierarchy (`NLSR/docs/SECURITY-CONFIG.rst`): root,
/// site, operator, router, NLSR key; through forwarders that validate Data
/// themselves.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn routers_certified_by_their_sites_operator_converge() {
    const A: &str = "/net/x/%C1.Router/a";
    const B: &str = "/net/y/%C1.Router/b";
    let pki = Pki::new();
    let a = pki.router(&["/net/x", "/net/x/%C1.Operator/op", A]).await;
    let b = pki.router(&["/net/y", "/net/y/%C1.Operator/op", B]).await;
    let (la, lb) = MemoryLink::pair();
    let forwarder = Forwarder::Validates(pki.root.clone());
    let a = router(A, B, A_PREFIX, la, a, forwarder.clone()).await;
    let b = router(B, A, B_PREFIX, lb, b, forwarder).await;
    converge(&a, &b).await;
    stop(a, b).await;
}

/// An LSA whose certificate is not held waits for it and is not installed
/// meanwhile.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_lsa_waits_for_its_certificate() {
    let pki = Pki::new();
    let b = pki.router(&[B]).await;
    let (la, lb) = MemoryLink::pair();
    let b = router(B, A, B_PREFIX, lb, b, Forwarder::Carries).await;
    b.serves_certs.store(false, Ordering::Release);
    let a = pki.router(&[A]).await;
    let a = router(A, B, A_PREFIX, la, a, Forwarder::Carries).await;
    let (lsas, keys) = (b.nlsr.lsa_prefix(), name(B).append("nlsr").append("KEY"));
    until("A fetched an LSA and asked for its certificate", || {
        b.asked(&lsas) >= 1 && b.asked(&keys) >= 1
    })
    .await;
    // Asked again: the first was judged without its certificate.
    until("A asked for the LSA again", || {
        a.holds_lsa_of(B) || b.asked(&lsas) >= 2
    })
    .await;
    assert!(!a.holds_lsa_of(B), "installed before its certificate came");
    assert!(!a.is_adjacent(A), "adjacent before the certificate came");
    b.serves_certs.store(true, Ordering::Release);
    converge(&a, &b).await;
    stop(a, b).await;
}

/// With verification off, routers without keys converge on digests, as
/// before there was any.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn verification_off_accepts_anything() {
    let (la, lb) = MemoryLink::pair();
    let off = Secured::unverified;
    let a = router(A, B, A_PREFIX, la, off(), Forwarder::Carries).await;
    let b = router(B, A, B_PREFIX, lb, off(), Forwarder::Carries).await;
    converge(&a, &b).await;
    stop(a, b).await;
}

/// What cannot verify or be verified is refused before NLSR starts.
#[tokio::test]
async fn no_anchor_and_no_ecdsa_key_are_refused() {
    assert!(Verifier::new([]).is_err(), "no anchor");

    let mgr = SecurityManager::new();
    let key = ndn_security::cert_name::new_key_name(&name(A)).unwrap();
    mgr.generate_ed25519(key.clone()).unwrap();
    let signer = mgr.get_signer_sync(&key).unwrap();
    let cert = mgr
        .issue_self_signed(&key, signer.public_key().unwrap(), YEAR_MS)
        .unwrap();
    let refused = RouterKey::issue(&name(A), signer, &cert).await.err();
    assert!(
        refused.is_some_and(|e| e.to_string().contains("not an ECDSA P-256 key")),
        "the reference's rules accept no other"
    );
}
