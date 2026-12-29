//! R53: a word kit made with escrow brings the shared things back through the person's Hub
//! over real links. Bob's root device runs `/home/bob`'s CA on its engine; his Hub, a node of
//! `/home/bob`, links to it over ndn-link QUIC and keeps what the root serves. The root makes a
//! word kit with escrow; once the Hub keeps the escrow certificate, the newest grant set the
//! root serves for the person key and every grant of it (waited for by state), every device of
//! Bob is lost. A new computer with an empty PIB recovers with the words, its only route the
//! recovery's first contact with the Hub (`Links::dial_first` routing
//! `ndn_cert::recovery_prefixes`): it recovers, and `agree` with the old person key answers
//! what the root device answered before.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use ndn_cert::report::{ContextRefreshInfo, TrustRefusal, code};
use ndn_cert::roles::Role;
use ndn_cert::{KitFormat, OldRoot, PolicyInput, RequestStore, RootSecret, YubikeyKit};
use ndn_engine::{EngineBuilder, EngineConfig, ForwarderEngine, ShutdownHandle};
use ndn_face_local::InProcFace;
use ndn_face_quic::{KeyFingerprint, LinkEndpoint, LinkKey, LinkKeySource, LinkTransportConfig};
use ndn_link::{
    ConfiguredEndpoints, EngineFaces, HostCandidates, LinkSetup, LinkTrust, Links, OwnMembership,
    PeerSpec,
};
use ndn_namespace::admin::SinkError;
use ndn_namespace::ca_host::{CaHost, CaHostConfig, CaKey, PreparedCa, RoleLifetimes};
use ndn_namespace::publish::OwnCertificates;
use ndn_namespace::root::collections::{KeptOfKey, LostKey};
use ndn_namespace::root::device::{Adoption, DeviceSession, Reach, RecoveryLink};
use ndn_namespace::root::end_keys::Ending;
use ndn_namespace::root::init::{InitNamespace, InitRequest, RootStoreChoice};
use ndn_namespace::root::kit::{KitRequest, KitSpec};
use ndn_namespace::root::recover::{Recertify, RecoverFrom, RecoverRequest};
use ndn_namespace::root::{RootError, RunningDevice, SecretKind, SecretRequest, SecretSource};
use ndn_namespace::{
    Activation, ContextStore as _, KeyVault, Participant, ParticipantParts, PibContextStore,
};
use ndn_packet::{Data, Name};
use ndn_security::keeper::KeyStore;
use ndn_security::{
    Certificate, EncKeys, FilePib, KeyRole, KeyUnavailable, Keyring, PibError, SecurityManager,
    SecurityProfile, SignedTrustContext, Signer,
};
use parking_lot::Mutex;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

const NS: &str = "/home/bob";

fn n(s: &str) -> Name {
    s.parse().unwrap()
}

fn ns() -> Name {
    n(NS)
}

fn loopback() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

/// Wait, at most `limit`, until `done` holds (durable state another task writes); panics
/// naming `what` and what `state` says otherwise.
async fn until(
    what: &str,
    limit: Duration,
    mut done: impl FnMut() -> bool,
    state: impl Fn() -> String,
) {
    let deadline = tokio::time::Instant::now() + limit;
    while !done() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out after {} s: {what}; {}",
            limit.as_secs(),
            state()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

// ── secrets, keys ──────────────────────────────────────────────────────────

/// Every passphrase is `pw`; kit words are those set.
#[derive(Default)]
struct Secrets {
    words: Mutex<Option<String>>,
}

#[async_trait::async_trait]
impl SecretSource for Secrets {
    async fn secret(&self, request: &SecretRequest) -> Result<RootSecret, RootError> {
        match request.kind {
            SecretKind::RootPassphrase | SecretKind::KitPassphrase => {
                Ok(RootSecret::new(b"pw".to_vec()))
            }
            SecretKind::KitWords => self
                .words
                .lock()
                .clone()
                .map(|w| RootSecret::new(w.into_bytes()))
                .ok_or_else(|| RootError::new(code::SECRET_UNAVAILABLE, "no words")),
            _ => Err(RootError::new(code::SECRET_UNAVAILABLE, "not in this test")),
        }
    }
}

/// A device's keys in a PIB of its own, as a host keeps them.
struct Vault {
    root: PathBuf,
}

impl Vault {
    fn pib(&self) -> Result<FilePib, String> {
        FilePib::create(&self.root, None, KeyStore::File).map_err(|e| e.to_string())
    }
}

impl KeyVault for Vault {
    fn location(&self) -> String {
        self.root.display().to_string()
    }
    fn default_identity(&self) -> Result<Option<Name>, String> {
        Ok(self.pib()?.get_default_identity().ok().flatten())
    }
    fn request_store(&self) -> Result<RequestStore, String> {
        RequestStore::open(self.root.join("requests")).map_err(|e| e.to_string())
    }
    fn generate(&self, key: &Name) -> Result<Arc<dyn Signer>, String> {
        Ok(Arc::new(
            self.pib()?
                .generate_ed25519(key)
                .map_err(|e| e.to_string())?,
        ))
    }
    fn keep_pending(&self, _: &Name) -> Result<(), String> {
        Ok(())
    }
    fn signer(&self, key: &Name) -> Result<Arc<dyn Signer>, KeyUnavailable> {
        self.pib()
            .map_err(KeyUnavailable::Unreadable)?
            .get_signer(key)
            .map_err(|e| KeyUnavailable::Gone(e.to_string()))
    }
    fn discard(&self, key: &Name) -> Result<(), String> {
        self.pib()?.delete_key(key).map_err(|e| e.to_string())
    }
    fn store_certificate(&self, key: &Name, cert: &Data) -> Result<(), String> {
        self.pib()?
            .store_issued_cert(key, cert.raw())
            .map(drop)
            .map_err(|e| e.to_string())
    }
    fn make_default(&self, identity: &Name) -> Result<(), String> {
        self.pib()?
            .set_default_identity(identity)
            .map_err(|e| e.to_string())
    }
    fn keep_issuers(&self, issuers: &[Data]) -> Result<(), String> {
        ndn_cert::issuers::keep_issuer_certs(&self.root, issuers)
            .map(drop)
            .map_err(|e| e.to_string())
    }
    fn issuers(&self) -> Vec<Bytes> {
        ndn_cert::issuers::stored_issuer_certs(&self.root)
    }
    fn keys(&self) -> Result<Vec<Name>, String> {
        match FilePib::open(&self.root, None) {
            Ok(pib) => pib.list_keys().map_err(|e| e.to_string()),
            Err(PibError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(e) => Err(e.to_string()),
        }
    }
    fn certificate(&self, key: &Name) -> Option<Certificate> {
        FilePib::open(&self.root, None).ok()?.get_cert(key).ok()
    }
    fn issued_certificate(&self, key: &Name) -> Result<Option<Bytes>, String> {
        self.pib()?.get_issued_cert(key).map_err(|e| e.to_string())
    }
    fn activate(&self, _: &Name, _: &Name, _: Arc<dyn Signer>, first: bool) -> Activation {
        Activation {
            signing_now: true,
            node_identity: first,
            at_next_start: Vec::new(),
        }
    }
}

/// A device's trust data for its links: its keyring, the chain it shows, the CA keys it runs.
struct Trust {
    keyring: Arc<Keyring>,
    chain: Vec<Bytes>,
    ca_keys: Vec<OwnMembership>,
}

impl LinkTrust for Trust {
    fn keyring(&self) -> &Arc<Keyring> {
        &self.keyring
    }
    fn own_chain(&self) -> Vec<Bytes> {
        self.chain.clone()
    }
    fn own_ca_keys(&self) -> Vec<OwnMembership> {
        self.ca_keys.clone()
    }
    fn known_certificate(&self, _: &Name) -> Option<Certificate> {
        None
    }
    fn known_certificate_of_key(&self, _: &KeyFingerprint) -> Option<Certificate> {
        None
    }
}

// ── nodes ──────────────────────────────────────────────────────────────────

/// `NDN_LINK_TEST_LOG=<file> RUST_LOG=…` writes the tracing of a run to a file.
fn log_to_file() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        if let Ok(path) = std::env::var("NDN_LINK_TEST_LOG")
            && let Ok(file) = std::fs::File::create(path)
        {
            let _ = tracing_subscriber::fmt()
                .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
                .with_writer(std::sync::Mutex::new(file))
                .with_ansi(false)
                .try_init();
        }
    });
}

/// An engine with a security manager of its own, the content store off (every
/// fetch reaches its producer). `Default` validates Data in the pipeline, as the person's agent
/// runs every node (its first-contact node too), with the engine's certificate fetcher attached:
/// without one, the pipeline sends no Interest for a signer's certificate it does not hold, and
/// the Data waiting on it is dropped (R54).
async fn engine(validating: bool) -> (ForwarderEngine, ShutdownHandle, Arc<SecurityManager>) {
    log_to_file();
    let mgr = Arc::new(SecurityManager::new());
    let profile = if validating {
        SecurityProfile::Default
    } else {
        SecurityProfile::Disabled
    };
    let (engine, shutdown) = EngineBuilder::new(EngineConfig::default())
        .security_profile(profile)
        .security(Arc::clone(&mgr))
        .build()
        .await
        .expect("engine builds");
    if validating {
        assert!(
            ndn_app::install_engine_cert_fetcher(&engine, shutdown.cancel_token()),
            "the validating engine takes its certificate fetcher"
        );
    }
    engine.cs().set_admit(false);
    engine.cs().set_serve(false);
    (engine, shutdown, mgr)
}

/// Links on `engine` with link key `key`, listening at `bind` when given (port 0: any): the
/// links and the address their socket is bound to.
fn links(
    engine: &ForwarderEngine,
    key: Arc<dyn LinkKeySource>,
    trust: Trust,
    peers: Vec<PeerSpec>,
    bind: Option<SocketAddr>,
    cancel: &CancellationToken,
) -> (Arc<Links>, Option<SocketAddr>) {
    let transport = LinkTransportConfig::default();
    let socket = bind.map(|addr| {
        Arc::new(LinkEndpoint::bind(addr, Arc::clone(&key), &transport, true).unwrap())
    });
    let bound = socket.as_ref().map(|s| s.local_addr().unwrap());
    let links = Links::start(
        LinkSetup {
            peers,
            key,
            trust: Arc::new(trust),
            faces: Arc::new(EngineFaces(engine.clone())),
            paths: Arc::new(ConfiguredEndpoints),
            candidates: vec![Arc::new(HostCandidates {
                include_local: true,
            })],
            socket,
            transport,
            relays: Default::default(),
            service: Default::default(),
            direct: Default::default(),
            reliability: Default::default(),
        },
        cancel.clone(),
        &TaskTracker::new(),
    );
    (links, bound)
}

/// A participant on `engine` keeping contexts at `pib`, as a device runs one: every stored
/// version held, published (contexts and encryption packets) and its own certificates `own`
/// served.
fn participant(
    engine: &ForwarderEngine,
    mgr: &SecurityManager,
    pib: &Path,
    own: Vec<Bytes>,
    cas: Vec<Arc<ndn_cert::CaState>>,
    cancel: &CancellationToken,
) -> (Arc<Participant>, ndn_namespace::publish::PublishedContexts) {
    let tasks = TaskTracker::new();
    let store = PibContextStore::new(pib);
    let keyring = Arc::clone(mgr.keyring());
    let _ = ndn_cert::load_persisted_contexts(pib, &keyring);
    let face_id = engine.faces().alloc_id();
    let (face, publisher) = ndn_namespace::publish::prepare(&store, face_id);
    engine.add_face(face, cancel.child_token());
    let published = publisher.spawn(engine, cancel.child_token(), &tasks);
    let own_certs =
        OwnCertificates::spawn(engine, own, &[], &keyring, cancel.child_token(), &tasks);
    let p = Arc::new(Participant::new(ParticipantParts {
        engine: engine.clone(),
        keyring,
        store: Arc::new(store),
        publisher: Some(published.clone()),
        own_certs: Some(own_certs),
        sync: None,
        cas,
        words: Default::default(),
    }));
    (p, published)
}

/// Bob's root device: the PIB `root::init` made, running its CA, its participant and its
/// encryption duties on one engine, its links on its admin device's key, listening.
struct Root {
    pib: PathBuf,
    host: CaHost,
    p: Arc<Participant>,
    _enc: ndn_namespace::root::enc::RootEnc,
    links: Arc<Links>,
    addr: SocketAddr,
    cancel: CancellationToken,
    shutdown: ShutdownHandle,
}

impl Root {
    async fn start(
        pib: &Path,
        made: &ndn_namespace::root::init::Initialized,
        validating: bool,
    ) -> Root {
        let (engine, shutdown, mgr) = engine(validating).await;
        let cancel = CancellationToken::new();
        let cfg = CaHostConfig {
            identity: n("/home/bob/CA"),
            prefix: ns(),
            key: CaKey::Pib {
                pib_root: pib.to_path_buf(),
            },
            lifetimes: RoleLifetimes::uniform(Duration::from_secs(90 * 86_400)),
            renewable: vec![Role::Admin, Role::Member, Role::Node],
            approval: PolicyInput::default(),
            approval_request_ttl: Duration::from_secs(7 * 86_400),
            challenges: Vec::new(),
            require_attestation: None,
            emit_attestations: false,
            pairing: Default::default(),
            info: "bob".into(),
        };
        let prepared = PreparedCa::prepare(cfg, Arc::new(PibContextStore::new(pib)), None, None)
            .await
            .expect("CA prepares");
        let host = prepared.start(&engine, cancel.clone()).expect("CA starts");
        let persisted = &made.persisted;
        let chain: Vec<Bytes> = [
            &persisted.device_cert,
            &persisted.ca_cert,
            &persisted.init.anchor,
        ]
        .iter()
        .map(|c| c.data_wire().unwrap())
        .collect();
        let (p, published) = participant(
            &engine,
            &mgr,
            pib,
            chain.clone(),
            vec![Arc::clone(host.state())],
            &cancel,
        );
        let enc = host.run_enc(published);
        enc.started().await;
        let ca_keys: Vec<OwnMembership> = host
            .own_membership()
            .map(|m| OwnMembership {
                namespace: m.namespace.clone(),
                chain: m.chain.clone(),
                signer: Arc::clone(&m.signer),
            })
            .into_iter()
            .collect();
        let signer = FilePib::open(pib, None)
            .unwrap()
            .get_signer(&persisted.device_key)
            .unwrap();
        let (links, addr) = links(
            &engine,
            Arc::new(LinkKey::from_signer(signer).unwrap()),
            Trust {
                keyring: Arc::clone(mgr.keyring()),
                chain,
                ca_keys,
            },
            Vec::new(),
            Some(loopback()),
            &cancel,
        );
        Root {
            pib: pib.to_path_buf(),
            host,
            p,
            _enc: enc,
            links,
            addr: addr.expect("the root listens"),
            cancel,
            shutdown,
        }
    }

    fn invite(&self, role: &str) -> String {
        let request = ndn_cert::InviteRequest {
            role: role.into(),
            ..Default::default()
        };
        self.host
            .invites()
            .create(&request, "test")
            .expect("invite")
            .link
    }

    fn held(&self) -> SignedTrustContext {
        ndn_cert::read_stored_context(&self.pib, &ns())
            .unwrap()
            .unwrap()
            .0
    }

    async fn stop(self) {
        self.host.stop().await;
        let _ = self.links.shutdown().await;
        self.cancel.cancel();
        self.shutdown.shutdown().await;
    }
}

/// Bob's Hub: a node of `/home/bob`, enrolled by an invite, keeping what the root serves on a
/// participant of its own and relaying over its links, listening.
struct Hub {
    pib: PathBuf,
    p: Arc<Participant>,
    links: Arc<Links>,
    addr: SocketAddr,
    _cancel: CancellationToken,
    _shutdown: ShutdownHandle,
}

/// Join `a` to `b` by an in-process face, `a` routing `to_b` toward `b`; `a`'s face.
fn join(a: &ForwarderEngine, to_b: &[Name], b: &ForwarderEngine) -> ndn_transport::FaceId {
    let cancel = CancellationToken::new();
    let a_id = a.faces().alloc_id();
    let (a_face, a_handle) = InProcFace::new(a_id, 256);
    a.add_face(a_face, cancel.clone());
    let b_id = b.faces().alloc_id();
    let (b_face, b_handle) = InProcFace::new(b_id, 256);
    b.add_face(b_face, cancel.clone());
    tokio::spawn(async move {
        loop {
            tokio::select! {
                Some(pkt) = a_handle.recv() => { let _ = b_handle.send(pkt).await; }
                Some(pkt) = b_handle.recv() => { let _ = a_handle.send(pkt).await; }
                else => return,
            }
        }
    });
    for name in to_b {
        a.fib().add_nexthop(name, a_id, 0);
    }
    a_id
}

impl Hub {
    /// The Hub enrolls as `/home/bob/node/hub` by an invite of `root` (over an in-process face
    /// taken away once enrolled), then links to the root over ndn-link by its key, routing
    /// `routes` (none: the link's own); its forwarder validates Data when `validating`.
    async fn start(
        dir: &Path,
        root: &Root,
        link: &ndn_cert::AnchorLink,
        routes: Vec<Name>,
        validating: bool,
    ) -> Hub {
        let pib = dir.join("pib");
        let (engine, shutdown, mgr) = engine(validating).await;
        let cancel = CancellationToken::new();
        let (p, _) = participant(&engine, &mgr, &pib, Vec::new(), Vec::new(), &cancel);
        let vault = Vault { root: pib.clone() };
        let enrolling = join(&engine, &[ns()], root.p.engine());
        ndn_namespace::keep::adopt_link(&p, link)
            .await
            .expect("the hub adopts /home/bob");
        let outcome = ndn_namespace::enroll::enroll(
            &p,
            &vault,
            ndn_cert::report::EnrollRequest {
                link_uri: root.invite("node"),
                identity: n("/home/bob/node/hub"),
                force: false,
            },
        )
        .await
        .expect("the hub enrolls");
        let key = match outcome {
            ndn_cert::report::EnrollOutcome::Enrolled(enrolled) => n(&enrolled.key),
            // A node's request waits for the person, who approves it on the root device.
            ndn_cert::report::EnrollOutcome::Pending(pending) => {
                root.host
                    .approvals()
                    .expect("nodes by approval")
                    .decide_locally(&pending.code, ndn_cert::Decision::Approve, "test")
                    .expect("approved");
                let waited = ndn_namespace::approval_wait::wait_for_decision(
                    &p,
                    &vault,
                    &pending.key,
                    Some(std::time::Instant::now() + Duration::from_secs(15)),
                    &CancellationToken::new(),
                )
                .await;
                assert!(
                    matches!(waited, ndn_namespace::approval_wait::Waited::Ended(_)),
                    "the hub's request ended"
                );
                n(&pending.key)
            }
        };
        engine.fib().remove_nexthop(&ns(), enrolling);
        let mut chain = vec![
            vault
                .issued_certificate(&key)
                .unwrap()
                .expect("the hub keeps its certificate"),
        ];
        chain.extend(vault.issuers());
        let signer = vault.pib().unwrap().get_signer(&key).unwrap();
        let (links, addr) = links(
            &engine,
            Arc::new(LinkKey::from_signer(signer).unwrap()),
            Trust {
                keyring: Arc::clone(mgr.keyring()),
                chain,
                ca_keys: Vec::new(),
            },
            Vec::new(),
            Some(loopback()),
            &cancel,
        );
        let root_key = root
            .links
            .key_fingerprint()
            .expect("the root has a link key");
        links
            .dial_by_key(
                root_key,
                Some(n("/home/bob/admin/desk")),
                vec![root.addr],
                Duration::from_secs(20),
                routes,
            )
            .await
            .expect("the hub links to the root over ndn-link");
        Hub {
            pib,
            p,
            links,
            addr: addr.expect("the hub listens"),
            _cancel: cancel,
            _shutdown: shutdown,
        }
    }
}

// ── the new computer ───────────────────────────────────────────────────────

/// The new computer: an empty PIB, its own engine and participant, links on a fresh link key
/// that no certificate names. A recovery's first contact dials `hub` by
/// [`Links::dial_first`], routing the recovery's prefixes, until the recovery unroutes it.
struct NewComputer {
    pib: PathBuf,
    p: Arc<Participant>,
    links: Arc<Links>,
    hub: SocketAddr,
    dialled: Arc<Mutex<Vec<KeyFingerprint>>>,
    _cancel: CancellationToken,
    _shutdown: ShutdownHandle,
}

impl NewComputer {
    async fn new(pib: &Path, hub: SocketAddr, validating: bool) -> NewComputer {
        let (engine, shutdown, mgr) = engine(validating).await;
        let cancel = CancellationToken::new();
        let (p, _) = participant(&engine, &mgr, pib, Vec::new(), Vec::new(), &cancel);
        let keys = SecurityManager::new();
        let link_key = keys
            .generate_ed25519(n("/laptop2/link/KEY/1"))
            .expect("a link key");
        let key: Arc<dyn LinkKeySource> =
            Arc::new(LinkKey::from_signer(keys.get_signer_sync(&link_key).unwrap()).unwrap());
        let (links, _) = links(
            &engine,
            key,
            Trust {
                keyring: Arc::clone(mgr.keyring()),
                chain: Vec::new(),
                ca_keys: Vec::new(),
            },
            Vec::new(),
            None,
            &cancel,
        );
        NewComputer {
            pib: pib.to_path_buf(),
            p,
            links,
            hub,
            dialled: Default::default(),
            _cancel: cancel,
            _shutdown: shutdown,
        }
    }

    fn session(&self) -> Session {
        Session {
            pib: self.pib.clone(),
            p: Arc::clone(&self.p),
            links: Arc::clone(&self.links),
            hub: self.hub,
            dialled: Arc::clone(&self.dialled),
        }
    }
}

#[async_trait::async_trait]
impl RunningDevice for NewComputer {
    fn address(&self) -> String {
        "in-process".into()
    }

    async fn collections(
        &self,
        _: &[LostKey],
        _: Option<&Certificate>,
    ) -> Result<Vec<KeptOfKey>, RootError> {
        Ok(Vec::new())
    }

    fn collections_done(&self, _: bool) {}

    async fn reach(&self) -> Result<Reach, RootError> {
        Ok(Reach::Running(Box::new(self.session())))
    }
}

struct Session {
    pib: PathBuf,
    p: Arc<Participant>,
    links: Arc<Links>,
    hub: SocketAddr,
    dialled: Arc<Mutex<Vec<KeyFingerprint>>>,
}

fn refused(refusal: TrustRefusal) -> RootError {
    let mut e = RootError::new(code::DEVICE_FAILED, refusal.reason.clone());
    e.refusal = refusal;
    e
}

#[async_trait::async_trait]
impl DeviceSession for Session {
    async fn pib(&self) -> Result<PathBuf, RootError> {
        Ok(self.pib.clone())
    }

    async fn take(&self, data: &Data) -> Result<ContextRefreshInfo, SinkError<RootError>> {
        ndn_namespace::keep::apply_update(&self.p, data.raw().clone())
            .await
            .map_err(SinkError::Refused)
    }

    async fn refresh(&self, namespace: &Name) -> Result<Option<ContextRefreshInfo>, RootError> {
        if self.p.keyring().version_of(namespace).is_none() {
            return Ok(None);
        }
        let mut results =
            ndn_namespace::refresh::refresh_contexts(&self.p, Some(namespace.clone()))
                .await
                .map_err(refused)?;
        Ok(results.pop())
    }

    async fn adopt(&self, adoption: &Adoption<'_>) -> Result<u64, RootError> {
        let link = ndn_cert::AnchorLink::from_envelope(&adoption.link())
            .map_err(|e| RootError::new(code::LINK_INVALID, "no link").with("error", e))?;
        let adopted = match adoption.introduced() {
            Some(lineage) => ndn_namespace::keep::adopt_introduced(&self.p, &link, &lineage).await,
            None => ndn_namespace::keep::adopt_link(&self.p, &link).await,
        };
        adopted.map(|info| info.version).map_err(refused)
    }

    async fn forget(&self, namespace: &Name) -> Result<(), RootError> {
        ndn_namespace::keep::forget(&self.p, namespace, &[])
            .await
            .map(drop)
            .map_err(refused)
    }

    /// As a daemon's `dial-recovery`: a first contact with the Hub's endpoint, routing
    /// `ndn_cert::recovery_prefixes(namespace)`.
    async fn route(
        &self,
        namespace: &Name,
        _endpoints: &[SocketAddr],
    ) -> Result<Vec<RecoveryLink>, RootError> {
        let reached = self
            .links
            .dial_first(
                namespace.clone(),
                self.hub,
                Duration::from_secs(10),
                ndn_cert::recovery_prefixes(namespace),
            )
            .await
            .map_err(|e| RootError::new(code::DEVICE_FAILED, e.text))?;
        self.dialled.lock().push(reached.key);
        Ok(vec![RecoveryLink(self.hub.to_string())])
    }

    async fn unroute(&self, _namespace: &Name, _links: &[RecoveryLink]) {
        for key in self.dialled.lock().drain(..) {
            self.links
                .undial_by_key(key, "a recovery's first contact is taken down");
        }
    }
}

// ── what is kept, what agree answers ───────────────────────────────────────

/// The encryption packets `pib` keeps of `/home/bob`, by name, a grant set only in its newest
/// version (a fetch gets that one).
fn kept_enc_names(pib: &Path) -> std::collections::BTreeSet<Name> {
    let mut newest: std::collections::BTreeMap<Name, Name> = Default::default();
    for wire in PibContextStore::new(pib)
        .stored_enc_packets(&ns())
        .unwrap_or_default()
    {
        let name = (*Data::decode(wire).unwrap().name).clone();
        let set = name.len() >= 2 && name.components()[name.len() - 2].value.as_ref() == b"set";
        let key = if set {
            Name::from_components(name.components()[..name.len() - 1].iter().cloned())
        } else {
            name.clone()
        };
        let slot = newest.entry(key).or_insert_with(|| name.clone());
        if name > *slot {
            *slot = name;
        }
    }
    newest.into_values().collect()
}

/// What `agree` answers on the PIB at `pib` for `key` (a fixed ephemeral key, salt and info),
/// from the versions it holds.
fn agreed(pib: &Path, key: &Name) -> Result<[u8; 32], String> {
    let mut held: Vec<SignedTrustContext> = ndn_cert::read_stored_versions(pib, &ns())
        .unwrap()
        .into_iter()
        .filter_map(|(_, stored)| stored.ok().map(|(c, _)| c))
        .collect();
    held.extend(
        ndn_cert::read_stored_context(pib, &ns())
            .unwrap()
            .map(|(c, _)| c),
    );
    let history = ndn_security::EncHistory::from_contexts(&held);
    let eph = ndn_security::RecipientKey::from_bytes([7u8; 32]).public();
    EncKeys::open(Arc::new(FilePib::open(pib, None).unwrap()))
        .agree(
            ndn_security::AgreeKey::Named(key),
            &history,
            &eph,
            b"salt",
            b"info",
        )
        .map(|(_, out)| *out)
        .map_err(|r| r.why)
}

/// The running root device, for `root::kit`.
struct RootRunning {
    pib: PathBuf,
    p: Arc<Participant>,
}

struct RootSession {
    pib: PathBuf,
    p: Arc<Participant>,
}

#[async_trait::async_trait]
impl RunningDevice for RootRunning {
    fn address(&self) -> String {
        "in-process".into()
    }

    async fn collections(
        &self,
        _: &[LostKey],
        _: Option<&Certificate>,
    ) -> Result<Vec<KeptOfKey>, RootError> {
        Ok(Vec::new())
    }

    fn collections_done(&self, _: bool) {}

    async fn reach(&self) -> Result<Reach, RootError> {
        Ok(Reach::Running(Box::new(RootSession {
            pib: self.pib.clone(),
            p: Arc::clone(&self.p),
        })))
    }
}

#[async_trait::async_trait]
impl DeviceSession for RootSession {
    async fn pib(&self) -> Result<PathBuf, RootError> {
        Ok(self.pib.clone())
    }

    async fn take(&self, data: &Data) -> Result<ContextRefreshInfo, SinkError<RootError>> {
        ndn_namespace::keep::apply_update(&self.p, data.raw().clone())
            .await
            .map_err(SinkError::Refused)
    }

    async fn refresh(&self, namespace: &Name) -> Result<Option<ContextRefreshInfo>, RootError> {
        let mut results =
            ndn_namespace::refresh::refresh_contexts(&self.p, Some(namespace.clone()))
                .await
                .map_err(refused)?;
        Ok(results.pop())
    }

    async fn adopt(&self, _: &Adoption<'_>) -> Result<u64, RootError> {
        Err(RootError::new(
            code::DEVICE_FAILED,
            "the root adopts nothing here",
        ))
    }

    async fn forget(&self, _: &Name) -> Result<(), RootError> {
        Err(RootError::new(
            code::DEVICE_FAILED,
            "the root forgets nothing here",
        ))
    }

    async fn route(&self, _: &Name, _: &[SocketAddr]) -> Result<Vec<RecoveryLink>, RootError> {
        Ok(Vec::new())
    }

    async fn unroute(&self, _: &Name, _: &[RecoveryLink]) {}
}

/// R53: a word kit with escrow, every device lost with no rotation in between, recovered onto
/// an empty computer through the Hub over real ndn-link QUIC: the recovery succeeds and
/// `agree` with the old person key answers as on the root device before. The Hub links to the
/// root routing the whole namespace.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r53_an_escrow_word_kit_recovers_through_the_hub_over_real_links() {
    escrow_word_kit_recovers_through_the_hub(vec![ns()], false).await;
}

/// R54: as the person's agent runs it, every forwarder validating Data in its pipeline (with
/// its certificate fetcher), and the Hub linked to the root device as a paired device is (by
/// its key, the link's own routes). With the root device gone, the certificates that validate
/// the namespace's encryption material (the CA's, the root device's) come from the Hub.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r54_an_escrow_word_kit_recovers_through_the_hub_alone_after_the_root_device_is_gone() {
    escrow_word_kit_recovers_through_the_hub(Vec::new(), true).await;
}

/// The Hub links to the root routing `hub_routes` (none: the link's own); every forwarder
/// validates Data when `validating`.
async fn escrow_word_kit_recovers_through_the_hub(hub_routes: Vec<Name>, validating: bool) {
    let root_dir = tempfile::tempdir().unwrap();
    let made = ndn_namespace::root::init::init(
        InitRequest {
            pib_dir: root_dir.path().to_path_buf(),
            namespace: InitNamespace::Named(ns()),
            device: "desk".into(),
            force: false,
            stated: PolicyInput {
                approval_roles: Some(Vec::new()),
                ..Default::default()
            },
            root: RootStoreChoice::File,
            keeper: None,
            key_store: Some(KeyStore::File),
        },
        &Secrets::default(),
    )
    .await
    .expect("init");
    let root = Root::start(root_dir.path(), &made, validating).await;
    let link = ndn_cert::AnchorLink::from_envelope(&made.fingerprint_link).unwrap();
    let hub_dir = tempfile::tempdir().unwrap();
    let hub = Hub::start(hub_dir.path(), &root, &link, hub_routes, validating).await;
    let key = root
        .held()
        .keys_with_role(KeyRole::PERSON_ENCRYPTION)
        .next()
        .expect("the person key is listed")
        .clone();

    // 2. A word kit with escrow.
    let kit = ndn_namespace::root::kit::create(
        KitRequest {
            pib_dir: root_dir.path().to_path_buf(),
            keeper: None,
            namespace: Some(ns()),
            format: KitFormat::Words,
            out: None,
            yubikey: YubikeyKit {
                serial: None,
                slot: ndn_cert::recovery::DEFAULT_KIT_SLOT.to_string(),
                touch_policy: "always".to_string(),
            },
            replace_slot: false,
            escrow: true,
        },
        Ending::none(),
        &RootRunning {
            pib: root_dir.path().to_path_buf(),
            p: Arc::clone(&root.p),
        },
        &Secrets::default(),
    )
    .await
    .expect("an escrow kit");
    let escrow = kit.escrow.clone().expect("escrow listed");
    let words = kit
        .words
        .as_ref()
        .expect("a word kit")
        .to_words()
        .to_string();
    let before = agreed(root_dir.path(), &key);
    assert!(before.is_ok(), "the root device agrees: {before:?}");

    // 3. The Hub takes the kit's version over its link to the root, and keeps the escrow
    // certificate, the newest grant set the root serves for the listed key and every grant
    // (by state).
    ndn_namespace::refresh::refresh_contexts(&hub.p, Some(ns()))
        .await
        .expect("the hub refreshes over its link");
    let (root_pib, hub_pib) = (root_dir.path().to_path_buf(), hub.pib.clone());
    until(
        "the hub keeps the escrow certificate, the newest grant set the root serves and its grants",
        Duration::from_secs(30),
        || {
            let want = kept_enc_names(&root_pib);
            let have = kept_enc_names(&hub_pib);
            want.iter().any(|n| n.has_prefix(&escrow)) && want.is_subset(&have)
        },
        || {
            format!(
                "the root serves {:?}; the hub keeps {:?}",
                kept_enc_names(&root_pib),
                kept_enc_names(&hub_pib)
            )
        },
    )
    .await;

    // 4. Every device of Bob is lost but the Hub.
    root.stop().await;

    // 5. The new computer, an empty PIB, its only route the first contact with the Hub.
    let new_dir = tempfile::tempdir().unwrap();
    let new = NewComputer::new(new_dir.path(), hub.addr, validating).await;
    // An ordinary namespace's link is adopted first over the same first contact, as the
    // person's agent does.
    let session = new.session();
    let routed = session.route(&ns(), &[]).await.expect("the hub links");
    ndn_namespace::keep::adopt_link(&new.p, &link)
        .await
        .expect("the new computer adopts the link through the hub");
    session.unroute(&ns(), &routed).await;
    let secrets = Secrets::default();
    *secrets.words.lock() = Some(words);
    let recovered = ndn_namespace::root::recover::recover(
        RecoverRequest {
            pib_dir: new_dir.path().to_path_buf(),
            kit: KitSpec::Words,
            namespace: Some(ns()),
            device: "laptop2".into(),
            old_root: OldRoot::Destroyed,
            kept_kits: Vec::new(),
            cuts: Vec::new(),
            lost: None,
            from: RecoverFrom::Network {
                endpoints: vec![hub.addr],
            },
            from_held: false,
            root: RootStoreChoice::File,
            recertify: Recertify::No,
            keeper: None,
            key_store: Some(KeyStore::File),
            without_escrow: false,
        },
        &new,
        &secrets,
    )
    .await;

    // 6. It recovers, and agree with the old key answers as before.
    let recovered = match recovered {
        Ok(recovered) => recovered.recovered,
        Err(e) => panic!(
            "the recovery through the hub is refused: {} ({}); the hub keeps {:?}",
            e.refusal.code,
            e.refusal.reason,
            kept_enc_names(&hub.pib)
        ),
    };
    assert_eq!(
        agreed(new_dir.path(), &key),
        before,
        "agree answers as on the root device before the loss"
    );
    let _ = new.links.shutdown().await;

    // 7. The new computer runs as the person's root device and dials the Hub, as the trust context
    // has it. The Hub's certificate is of the revoked authority, the new computer's of one the Hub
    // doesn't know, and the Hub takes the newest version over their link all the same.
    let chain = [
        &recovered.device_cert,
        &recovered.ca_cert,
        &recovered.anchor,
    ];
    let signer = FilePib::open(new_dir.path(), None)
        .unwrap()
        .get_signer(&recovered.device_key)
        .unwrap();
    let cancel = CancellationToken::new();
    let new_key = LinkKey::from_signer(signer).unwrap();
    let fingerprint = new_key.fingerprint();
    let (links, at) = links(
        new.p.engine(),
        Arc::new(new_key),
        Trust {
            keyring: Arc::clone(new.p.keyring()),
            chain: chain.iter().map(|c| c.data_wire().unwrap()).collect(),
            ca_keys: Vec::new(),
        },
        vec![PeerSpec {
            label: "hub".into(),
            device: Some(n("/home/bob/node/hub")),
            endpoints: vec![hub.addr.to_string()],
            persistent: true,
            ..PeerSpec::default()
        }],
        Some(loopback()),
        &cancel,
    );
    let newest = recovered.root_version.context.version();
    let end = tokio::time::Instant::now() + Duration::from_secs(20);
    loop {
        let refreshed = ndn_namespace::refresh::refresh_contexts(&hub.p, Some(ns())).await;
        let held = hub.p.keyring().held(&ns()).expect("held").version();
        if held == newest {
            break;
        }
        assert!(
            tokio::time::Instant::now() < end,
            "the hub holds v{held}, not v{newest}: {refreshed:?}"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    // By that version the Hub knows the new computer, and the link it had for the news alone is made
    // again: the new computer, which dialled it, dials again.
    let desk = n("/home/bob/admin/laptop2");
    until(
        "the hub links with the new computer as the device it is",
        Duration::from_secs(20),
        || {
            let links = hub.links.report().links;
            (links.iter()).any(|l| l.key == Some(fingerprint) && l.device.as_ref() == Some(&desk))
        },
        || format!("{:?}", hub.links.report().links),
    )
    .await;
    // Paired again, the Hub dials by the code. The link the new computer has for the news alone is
    // no link to it for that.
    let dialled = hub.links.dial_first(
        desk,
        at.expect("the new computer listens"),
        Duration::from_secs(10),
        vec![n("/home/bob/CA")],
    );
    let _ = dialled.await.expect("the hub dials by the code");
    let _ = links.shutdown().await;
    let _ = hub.links.shutdown().await;
}
